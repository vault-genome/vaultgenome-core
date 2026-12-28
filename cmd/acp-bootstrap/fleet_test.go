// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// sentinelSeed is a fleet server's sentinel key and the seed it is of.
func sentinelSeed(t *testing.T) (*crypto.SigningKey, []byte) {
	t.Helper()
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, seed)
	if err != nil {
		t.Fatal(err)
	}
	return key, seed
}

// aFleet is a destination under custody that is a server of the policy's
// fleet — server 2 unless the test says another —: its sentinel's seed in
// a file of its own, the server pinned at this destination's simulated
// TEE under that seed's key; fleet server 3 under a sentinel key the test
// holds (asker), to ask with; the model as provisioned in a directory of
// its own.
type aFleet struct {
	*underCustody
	server      uint32
	own, asker  *crypto.SigningKey
	seed        string
	policy      string
	model       string
	measurement []byte
	edit        func(p *failover.Policy)
}

func newAFleet(t *testing.T, edit func(p *failover.Policy)) *aFleet {
	t.Helper()
	return newAFleetAs(t, 2, edit)
}

func newAFleetAs(t *testing.T, server uint32, edit func(p *failover.Policy)) *aFleet {
	t.Helper()
	f := &aFleet{underCustody: newUnderCustody(t), server: server}
	var seed []byte
	f.own, seed = sentinelSeed(t)
	f.asker, _ = sentinelSeed(t)
	f.seed = filepath.Join(f.dir, "sentinel.seed")
	writeFile(t, f.seed, seed)
	f.model = filepath.Join(f.dir, "model")
	if err := os.MkdirAll(f.model, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(f.model, "adapter.bin"), []byte("as provisioned"))
	producer := f.producer(t)
	f.measurement = producer.Measurement()
	f.edit = func(p *failover.Policy) {
		fleettest.Of(t, p)
		me := &p.Fleet.Servers[server-1]
		me.Sentinel.PublicKey, me.Sentinel.AttestorPublicKey = f.own.Public().Bytes, []byte(producer.PublicKey())
		p.Fleet.Servers[2].Sentinel.PublicKey = f.asker.Public().Bytes
	}
	f.policy = f.policyWith(t, "fleet.json", edit)
	return f
}

// policyWith signs the fleet's policy again under another name, with what
// else edit says.
func (f *aFleet) policyWith(t *testing.T, name string, edit func(p *failover.Policy)) string {
	t.Helper()
	return f.underCustody.policy(t, name, f.measurement, f.operator, func(p *failover.Policy) {
		f.edit(p)
		if edit != nil {
			edit(p)
		}
	})
}

// config is the fleet server's configuration under the fleet's policy: its
// model as provisioned, a training command that writes where the test
// reads it, the sentinel at a pace of a second.
func (f *aFleet) config() Config {
	c := f.underCustody.config(f.policy)
	c.Custody.InsecureSimulatedCustodians = true
	c.Genome.BundleDir = ""
	c.Genome.Gate = &GateConfig{Command: []string{"/bin/true"}, Required: true}
	c.Genome.Ring = &RingConfig{Server: f.server, SentinelKey: f.seed, ChainsDir: filepath.Join(f.dir, "chains"), EverySeconds: 1,
		ModelDir: f.model, Train: &RingCommandConfig{Command: []string{"sh", "-c", "echo trained > " + filepath.Join(f.dir, "trained") + "; exec sleep 30"}},
		Sentinel: RingSentinelConfig{IntervalSeconds: 1, SettleSeconds: 1, AskEverySeconds: 1}}
	return c
}

// carried takes a question to the daemon's own address, whichever
// endpoint of the fleet it was asked of: the daemon listens on a port of
// the test's.
type carried struct {
	to  string
	via *kms.HTTPTransport
}

func (c carried) FetchStatement(ctx context.Context, _ string, query []byte, limit int64) ([]byte, error) {
	return c.via.FetchStatement(ctx, c.to, query, limit)
}

// A fleet server's section is held to what it needs before anything is
// read: custody, a gate that is required, no bundle directory of one
// standby and no after_restore, its index and sentinel key, a chains
// directory apart from the restores, and the client side of mTLS whole.
func TestConfig_AFleetServersSection(t *testing.T) {
	f := newAFleet(t, nil)
	if err := f.config().Validate(); err != nil {
		t.Fatalf("a fleet server's section: %v", err)
	}
	for name, tc := range map[string]struct {
		edit func(c *Config)
		want string
	}{
		"no custody": {func(c *Config) {
			c.Custody = CustodyConfig{}
			c.SourceAuthority = f.destination.config().SourceAuthority
		}, "genome.ring needs custody"},
		"a bundle directory":     {func(c *Config) { c.Genome.BundleDir = filepath.Join(f.dir, "outbox") }, "genome.bundle_dir is a destination's of one standby"},
		"an after_restore":       {func(c *Config) { c.Genome.AfterRestore = &AfterRestoreConfig{Command: []string{"/bin/true"}} }, "on a fleet server the ring's hand takes its place"},
		"a gate not required":    {func(c *Config) { c.Genome.Gate.Required = false }, "genome.ring needs genome.gate with required set"},
		"no gate":                {func(c *Config) { c.Genome.Gate = nil }, "genome.ring needs genome.gate with required set"},
		"no index":               {func(c *Config) { c.Genome.Ring.Server = 0 }, "genome.ring.server"},
		"no sentinel key":        {func(c *Config) { c.Genome.Ring.SentinelKey = "" }, "genome.ring.sentinel_key required"},
		"no chains directory":    {func(c *Config) { c.Genome.Ring.ChainsDir = "" }, "genome.ring.chains_dir required"},
		"a relative chains dir":  {func(c *Config) { c.Genome.Ring.ChainsDir = "chains" }, "genome.ring.chains_dir \"chains\" must be an absolute path"},
		"chains inside restores": {func(c *Config) { c.Genome.Ring.ChainsDir = filepath.Join(c.Genome.RestoreDir, "chains") }, "genome.ring.chains_dir and genome.restore_dir must be separate"},
		"a negative pace":        {func(c *Config) { c.Genome.Ring.EverySeconds = -1 }, "must not be negative"},
		"a negative timeout":     {func(c *Config) { c.Genome.Ring.Transport.RequestTimeoutSeconds = -1 }, "must not be negative"},
		"half a client's TLS": {func(c *Config) {
			c.Genome.Ring.Transport.TLS = RingTLSConfig{Enabled: true, ClientCert: "/etc/fleet/client.crt"}
		}, "client_cert, client_key and ca_bundle required when enabled"},
		"no CA bundle": {func(c *Config) {
			c.Genome.Ring.Transport.TLS = RingTLSConfig{Enabled: true, ClientCert: "/etc/fleet/client.crt", ClientKey: "/etc/fleet/client.key"}
		}, "client_cert, client_key and ca_bundle required when enabled"},
		"no client key": {func(c *Config) {
			c.Genome.Ring.Transport.TLS = RingTLSConfig{Enabled: true, ClientCert: "/etc/fleet/client.crt", CABundle: "/etc/fleet/ca.crt"}
		}, "client_cert, client_key and ca_bundle required when enabled"},
		"no model directory":      {func(c *Config) { c.Genome.Ring.ModelDir = "" }, "genome.ring.model_dir required"},
		"a relative model dir":    {func(c *Config) { c.Genome.Ring.ModelDir = "model" }, "genome.ring.model_dir \"model\" must be an absolute path"},
		"the model in restores":   {func(c *Config) { c.Genome.Ring.ModelDir = filepath.Join(c.Genome.RestoreDir, "model") }, "genome.ring.model_dir and genome.restore_dir must be separate"},
		"the model in chains":     {func(c *Config) { c.Genome.Ring.ModelDir = filepath.Join(c.Genome.Ring.ChainsDir, "model") }, "genome.ring.model_dir and genome.ring.chains_dir must be separate"},
		"no command":              {func(c *Config) { c.Genome.Ring.Train = nil }, "train, answer or both required"},
		"an empty command":        {func(c *Config) { c.Genome.Ring.Train.Command = []string{" "} }, "genome.ring.train.command required"},
		"an answer of no command": {func(c *Config) { c.Genome.Ring.Answer = &RingCommandConfig{} }, "genome.ring.answer.command required"},
		"an env not KEY=VALUE":    {func(c *Config) { c.Genome.Ring.Train.Env = []string{"=x"} }, "genome.ring.train.env \"=x\" is not KEY=VALUE"},
		"a negative grace":        {func(c *Config) { c.Genome.Ring.GraceSeconds = -1 }, "grace_seconds and the sentinel's"},
		"a negative interval":     {func(c *Config) { c.Genome.Ring.Sentinel.IntervalSeconds = -1 }, "grace_seconds and the sentinel's"},
		"a negative settle":       {func(c *Config) { c.Genome.Ring.Sentinel.SettleSeconds = -1 }, "grace_seconds and the sentinel's"},
		"a negative asking":       {func(c *Config) { c.Genome.Ring.Sentinel.AskEverySeconds = -1 }, "grace_seconds and the sentinel's"},
		"a relative tripwire":     {func(c *Config) { c.Genome.Ring.Sentinel.Tripwires = []string{"canary"} }, "genome.ring.sentinel.tripwires: \"canary\" must be an absolute path"},
		"a probe of no command":   {func(c *Config) { c.Genome.Ring.Sentinel.Probes = []RingProbeConfig{{}} }, "genome.ring.sentinel.probes[0]"},
		"a negative probe timeout": {func(c *Config) {
			c.Genome.Ring.Sentinel.Probes = []RingProbeConfig{{Command: []string{"true"}, TimeoutSeconds: -1}}
		}, "genome.ring.sentinel.probes[0]"},
	} {
		c := f.config()
		tc.edit(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
	r := RingConfig{}
	if r.Every() != 2*time.Second || r.Transport.RequestTimeout() != 30*time.Second || r.Grace() != 0 ||
		r.Sentinel.Interval() != 3*time.Second || r.Sentinel.Settle() != 4*time.Second || r.Sentinel.AskEvery() != 2*time.Second ||
		(RingProbeConfig{}).Timeout() != 10*time.Second {
		t.Fatalf("the defaults: every %s, timeout %s, grace %s, the sentinel's %s %s %s, a probe's %s", r.Every(), r.Transport.RequestTimeout(),
			r.Grace(), r.Sentinel.Interval(), r.Sentinel.Settle(), r.Sentinel.AskEvery(), (RingProbeConfig{}).Timeout())
	}
	r = RingConfig{GraceSeconds: 7, Sentinel: RingSentinelConfig{IntervalSeconds: 1, SettleSeconds: 9, AskEverySeconds: 11}}
	if r.Grace() != 7*time.Second || r.Sentinel.Interval() != time.Second || r.Sentinel.Settle() != 9*time.Second ||
		r.Sentinel.AskEvery() != 11*time.Second || (RingProbeConfig{TimeoutSeconds: 1}).Timeout() != time.Second {
		t.Fatal("the seconds configured are not the ones taken")
	}
}

// The secret files of a fleet server are its sentinel's seed, and its
// mTLS client key and the fleet's token when it names them: seal-keys
// seals them, a Nitro enclave fetches them.
func TestSecretFiles_AFleetServersKeys(t *testing.T) {
	f := newAFleet(t, nil)
	c := f.config()
	c.Genome.Ring.Transport = RingTransportConfig{BearerTokenFile: "/etc/fleet/token", TLS: RingTLSConfig{Enabled: true, ClientKey: "/etc/fleet/client.key"}}
	names := map[string]string{}
	for _, e := range secretFiles(c) {
		names[e.Name] = e.Path
	}
	if names["genome.ring.sentinel_key"] != f.seed || names["genome.ring.transport.tls.client_key"] != "/etc/fleet/client.key" ||
		names["genome.ring.transport.bearer_token_file"] != "/etc/fleet/token" {
		t.Fatalf("the secret files: %v", names)
	}
}

// acp-bootstrap runs as fleet server 2: under the sentinel key the policy
// names for it, on the machine the policy pins for it, it says of itself
// to another server of the fleet that asks — standing by, under its
// sentinel's key and its TEE's report —, and stops when asked.
func TestNewDaemon_AFleetServer(t *testing.T) {
	f := newAFleet(t, nil)
	said := &lockedLog{}
	d, err := newDaemon(f.config(), slog.New(slog.NewTextHandler(said, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- d.serve(ctx) }()
	// Its view asks the other servers of the fleet, and its copier the
	// chain of turn 0 of them: neither is there, and the log says so.
	for deadline := time.Now().Add(10 * time.Second); !said.has("a fleet server gave this server no statement it takes") || !said.has("a file of a copy was given by no server") ||
		!said.has("this fleet server takes the move of the turn its view of the ring shows"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the view of the ring and the copies do not run; the log:\n%s", said.String())
		}
	}

	raw, err := os.ReadFile(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := failover.Parse(raw, crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: f.operator.Public().Bytes}, "operator-1")
	if err != nil {
		t.Fatal(err)
	}
	ask := failover.StatementAsk{Policy: policy, Asker: sentinel.Asker{Server: 3}, Key: f.asker.Public(), Sign: f.asker.Sign,
		Anchors: func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} },
		Via:     carried{to: "http://" + d.apiLn.Addr().String(), via: kms.NewHTTPTransport(kms.HTTPTransportConfig{})},
		Clock:   shared_time.NewSystemClock()}
	got, err := ask.Of(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if s := got.Statement; s.Role != sentinel.RoleStandingBy || s.Server != 2 || s.Sentinel != sentinel.KeyID(f.own.Public()) || s.Turn != nil {
		t.Fatalf("fleet server 2's statement: %+v", s)
	}
	if turn, primary := d.fleet.receive.Taking(); turn != 0 || primary != 1 {
		t.Fatalf("it takes the move of turn %d on fleet server %d; nothing has shown it more than the policy", turn, primary)
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the daemon did not stop")
	}
}

// A server of a fleet verifies the reports of every other. One that has nothing
// to do that with for a server of another kind says so when it starts, and not
// when the ring goes there.
func TestNewDaemon_AFleetServerVerifiesEveryOther(t *testing.T) {
	f := newAFleet(t, func(p *failover.Policy) {
		s := &p.Fleet.Servers[2]
		of := strings.Repeat("ab", 48)
		s.Kind, s.Measurements = string(tee.ProviderGCPSEVSNP), []string{of}
		s.Sentinel.Measurements, s.Sentinel.AttestorPublicKey = []string{of}, nil
		s.Pin.ChipID = strings.Repeat("ab", 64)
	})
	_, err := newDaemon(f.config(), quietLog)
	for _, want := range []string{"fleet server 3 on gcp-sev-snp, and nothing was given to verify a gcp-sev-snp report with",
		"custody.custodian_verifiers needs an entry of each server's kind"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("a fleet with a server whose reports nothing here verifies: %v; want %q", err, want)
		}
	}
}

// A server that is reached and gives no answer — its port takes the
// connection still, and nobody is at work behind it — is waited for as long as
// the lease of the policy's rule, and no longer: the transport's own time for a
// request is thirty seconds.
func TestNewDaemon_WaitsForACopyNoLongerThanTheLease(t *testing.T) {
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gone.Close() })
	f := newAFleet(t, func(p *failover.Policy) {
		p.Fleet.Servers[0].Endpoint = "https://" + gone.Addr().String()
		p.Fleet.Rule.LeaseSeconds = 4 // the least the sentinel's pace of a second allows
	})
	said := &lockedLog{}
	d, err := newDaemon(f.config(), slog.New(slog.NewTextHandler(said, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- d.serve(ctx) }()
	for deadline := time.Now().Add(20 * time.Second); !said.has("copies: fleet server 1 did not begin to answer within 4s"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the server that is gone is waited for still; the log:\n%s", said.String())
		}
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatalf("serve: %v", err)
	}
}

// A restore on a fleet server is held to the verdict the policy releases on,
// and under a policy that names none to EQUIVALENT: what the server cannot
// go on from is a restore that failed.
func TestLeastVerdict(t *testing.T) {
	for names, want := range map[string]string{"": receipt.GateEquivalent, receipt.GateEquivalent: receipt.GateEquivalent, receipt.GateExact: receipt.GateExact} {
		if got := leastVerdict(failover.Policy{RequireGate: names}); got != want {
			t.Errorf("under a policy whose require_gate is %q: %q, want %q", names, got, want)
		}
	}
}

// A fleet server is held to the policy before it serves: the sentinel key
// the policy names for its index, the machine the policy pins for it, an
// index the fleet has; a policy of a fleet with no genome.ring, and
// genome.ring under a policy of one standby, are refused.
func TestNewDaemon_AFleetServerIsHeldToThePolicy(t *testing.T) {
	_, otherSeed := sentinelSeed(t)
	for name, tc := range map[string]struct {
		policy func(p *failover.Policy)
		config func(f *aFleet, c *Config)
		want   func(f *aFleet) string
	}{
		"another sentinel key": {nil, func(f *aFleet, c *Config) {
			path := filepath.Join(f.dir, "other.seed")
			writeFile(t, path, otherSeed)
			c.Genome.Ring.SentinelKey = path
		}, func(f *aFleet) string {
			return "the policy names " + sentinel.KeyID(f.own.Public()) + " for fleet server 2"
		}},
		"another machine": {func(p *failover.Policy) { p.Fleet.Servers[1].Sentinel.AttestorPublicKey = bytes.Repeat([]byte{7}, 32) }, nil,
			func(*aFleet) string { return "this machine is not fleet server 2 as policy serial 9 pins it" }},
		"an index the fleet has not": {nil, func(_ *aFleet, c *Config) { c.Genome.Ring.Server = 9 },
			func(*aFleet) string { return "policy serial 9 names no fleet server of index 9" }},
		"no seed": {nil, func(f *aFleet, c *Config) { c.Genome.Ring.SentinelKey = filepath.Join(f.dir, "absent.seed") },
			func(*aFleet) string { return "genome.ring.sentinel_key" }},
		"a fleet and no genome.ring": {nil, func(_ *aFleet, c *Config) {
			c.Genome.Ring, c.Genome.BundleDir = nil, c.Genome.RestoreDir+"-outbox"
		}, func(*aFleet) string { return "names a fleet; genome.ring says which of its servers this is" }},
		"a heartbeat slower than the lease asks": {nil, func(_ *aFleet, c *Config) { c.Genome.Ring.Sentinel.IntervalSeconds = 6 },
			func(*aFleet) string { return "genome.ring.sentinel: sentinel: a heartbeat every 6s" }},
		"custodians asked slower than the lease asks": {nil, func(_ *aFleet, c *Config) { c.Genome.Ring.Sentinel.AskEverySeconds = 6 },
			func(*aFleet) string { return "the custodians asked every 6s under a lease of 20s" }},
		"a grace past the window the policy leaves": {nil, func(_ *aFleet, c *Config) { c.Genome.Ring.GraceSeconds = 39 },
			func(*aFleet) string { return "a grace of 39s, and policy serial 9 leaves 40s" }},
		"genome.ring under one standby": {nil, func(f *aFleet, c *Config) {
			c.Custody.PolicyPath = f.underCustody.policy(t, "one.json", f.producer(t).Measurement(), f.operator, nil)
		}, func(*aFleet) string { return "genome.ring is a server's of a fleet, and the custody policy names none" }},
	} {
		f := newAFleet(t, tc.policy)
		c := f.config()
		if tc.config != nil {
			tc.config(f, &c)
		}
		d, err := newDaemon(c, quietLog)
		if err == nil {
			_ = d.apiLn.Close()
			if d.fleet != nil {
				d.fleet.receive.Close()
			}
			t.Errorf("%s: the daemon started", name)
			continue
		}
		if want := tc.want(f); !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", name, err, want)
		}
	}
}

// Under a heartbeat timeout of a few seconds the hand looks more often than
// each second: eight times in it.
func TestNewDaemon_AFleetServerUnderAShortTimeout(t *testing.T) {
	f := newAFleet(t, func(p *failover.Policy) { p.Fleet.Rule.LeaseSeconds, p.Triggers.HeartbeatTimeoutSeconds = 4, 6 })
	c := f.config()
	c.Genome.Ring.Sentinel.IntervalSeconds, c.Genome.Ring.Sentinel.AskEverySeconds = 1, 1
	d, err := newDaemon(c, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.apiLn.Close()
	d.fleet.receive.Close()
}

// fleetPolicy is the fleet's policy as the daemon reads it.
func (f *aFleet) fleetPolicy(t *testing.T) failover.Policy {
	t.Helper()
	raw, err := os.ReadFile(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	p, err := failover.Parse(raw, crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: f.operator.Public().Bytes}, "operator-1")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func simulatedOnly(kind tee.Provider) *tee.VerifierSpec {
	if kind != tee.ProviderSimulated {
		return nil
	}
	return &tee.VerifierSpec{Provider: kind}
}

// after is the operator's next policy after p, which goes on with p's ring in
// the turn given, on the server given.
func after(p failover.Policy, turn uint64, primary uint32) failover.Policy {
	next, fleet := p, *p.Fleet
	next.Serial++
	fleet.Primary = primary
	fleet.GoesOn = &failover.GoesOn{PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()), Turn: turn}
	next.Fleet = &fleet
	return next
}

// A fleet server keeps each chain of the ring in a directory of its own
// under chains_dir, by the name a custodian's copies give it, and holds a
// chain once that directory is there. The next policy, which goes on with the
// ring, has the same directories.
func TestChainsIn(t *testing.T) {
	f := newAFleet(t, nil)
	p := f.fleetPolicy(t)
	root := t.TempDir()
	dir, held := chainsIn(root, p)
	want := filepath.Join(root, sentinel.KeyID(f.own.Public())+"-p9-t3")
	if got := dir(sentinel.KeyID(f.own.Public()), 3); got != want {
		t.Fatalf("the chain of turn 3 is kept in %s, want %s", got, want)
	}
	if d, ok := held(sentinel.KeyID(f.own.Public()), 3); ok || d != want {
		t.Fatalf("a chain not kept is held: %s %v", d, ok)
	}
	if err := os.MkdirAll(want, 0o700); err != nil {
		t.Fatal(err)
	}
	if d, ok := held(sentinel.KeyID(f.own.Public()), 3); !ok || d != want {
		t.Fatalf("a chain kept is not held: %s %v", d, ok)
	}
	_, heldAfter := chainsIn(root, after(p, 3, 2))
	if d, ok := heldAfter(sentinel.KeyID(f.own.Public()), 3); !ok || d != want {
		t.Fatalf("under the next policy the chain kept is not held: %s %v", d, ok)
	}
	// A file where the chain of turn 4 would be kept is no chain.
	if err := os.WriteFile(dir(sentinel.KeyID(f.own.Public()), 4), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if d, ok := held(sentinel.KeyID(f.own.Public()), 4); ok {
		t.Fatalf("a file is held as a chain: %s", d)
	}
}

// A fleet server copies the chain of the turn its view shows — from that
// turn's primary first, and from the other servers, not from itself, with
// the bundles —, and nothing when it is that turn's primary itself.
func TestRingChains(t *testing.T) {
	f := newAFleet(t, nil)
	p := f.fleetPolicy(t)
	dir, _ := chainsIn("/var/lib/acp/chains", p)
	others, err := chainsOfOthers(p, 2, simulatedOnly)
	if err != nil {
		t.Fatal(err)
	}
	chains := ringChains(p, others, failover.Shown{Turn: 0, Primary: 1}, dir)
	one, _ := p.FleetServer(1)
	oneKey, _ := one.SentinelKey()
	if len(chains) != 1 {
		t.Fatalf("chains %+v", chains)
	}
	ch := chains[0]
	if ch.Server != 1 || ch.Of != p.RingChain(0) || !ch.Bundles || ch.Dir != dir(sentinel.KeyID(oneKey), 0) ||
		len(ch.Sources) != 2 || ch.Sources[0].Server != 1 || ch.Sources[1].Server != 3 {
		t.Fatalf("the chain of turn 0: %+v", ch)
	}
	// Under the next policy it is a chain of the same ring, in the same place,
	// held to that policy.
	next := after(p, 3, 1)
	dir, _ = chainsIn("/var/lib/acp/chains", next)
	othersNext, err := chainsOfOthers(next, 2, simulatedOnly)
	if err != nil {
		t.Fatal(err)
	}
	chains = ringChains(next, othersNext, failover.Shown{Turn: 3, Primary: 1}, dir)
	if len(chains) != 1 || chains[0].Of != next.RingChain(3) || chains[0].Of.Policy.Serial != p.Serial+1 || chains[0].Of.Began.Serial != p.Serial ||
		chains[0].Dir != filepath.Join("/var/lib/acp/chains", sentinel.KeyID(oneKey)+"-p9-t3") {
		t.Fatalf("the chain of turn 3 under the next policy: %+v", chains)
	}
	// One turn after another, of whichever server: each from its own primary
	// first, and nothing of the chains made at the start is another's by then.
	three := ringChains(p, others, failover.Shown{Turn: 1, Primary: 3}, dir)
	again := ringChains(p, others, failover.Shown{Turn: 2, Primary: 1}, dir)
	if len(three) != 1 || three[0].Of != p.RingChain(1) || three[0].Sources[0].Server != 3 || three[0].Sources[1].Server != 1 || len(three[0].Sources) != 2 ||
		len(again) != 1 || again[0].Of != p.RingChain(2) || again[0].Dir != dir(sentinel.KeyID(oneKey), 2) || again[0].Sources[0].Server != 1 {
		t.Fatalf("the chains of turns 1 and 2: %+v, %+v", three, again)
	}
	if own := ringChains(p, others, failover.Shown{Turn: 1, Primary: 2}, dir); len(own) != 0 {
		t.Fatalf("the server's own chain: %+v", own)
	}
	if of := ringChains(p, others, failover.Shown{Turn: 1, Primary: 9}, dir); len(of) != 0 {
		t.Fatalf("a chain of a server the fleet has not: %+v", of)
	}
}

// fleetPKI is a CA of the fleet, a server certificate for 127.0.0.1 and a
// client certificate it signed, in PEM files under dir; and a second CA.
func fleetPKI(t *testing.T, dir string) (serverCert tls.Certificate, ca *x509.CertPool, clientCert, clientKey, caFile, otherCA string) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	write := func(name, typ string, der []byte) string {
		path := filepath.Join(dir, name)
		writeFile(t, path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
		return path
	}
	mkCA := func(name string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		k := newKey()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, k, der
	}
	caCert, caKey, caDER := mkCA("fleet-ca")
	_, _, otherDER := mkCA("another-ca")
	issue := func(serial int64, usage x509.ExtKeyUsage) ([]byte, *ecdsa.PrivateKey) {
		k := newKey()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fleet"}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(2 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, k
	}
	sDER, sKey := issue(2, x509.ExtKeyUsageServerAuth)
	cDER, cKey := issue(3, x509.ExtKeyUsageClientAuth)
	sKeyDER, err := x509.MarshalECPrivateKey(sKey)
	if err != nil {
		t.Fatal(err)
	}
	cKeyDER, err := x509.MarshalECPrivateKey(cKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err = tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sDER}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sKeyDER}))
	if err != nil {
		t.Fatal(err)
	}
	ca = x509.NewCertPool()
	ca.AddCert(caCert)
	return serverCert, ca, write("client.crt", "CERTIFICATE", cDER), write("client.key", "EC PRIVATE KEY", cKeyDER),
		write("ca.crt", "CERTIFICATE", caDER), write("other-ca.crt", "CERTIFICATE", otherDER)
}

// A fleet server starts under no policy that outlives a certificate it
// presents (ADR 0044, decision 2): the one it answers under, or the one it
// comes to the others with.
func TestNewDaemon_ACertificateEndsBeforeTheFleetsPolicy(t *testing.T) {
	f := newAFleet(t, func(p *failover.Policy) { p.NotAfter = time.Now().Add(3 * time.Hour).UTC() })
	own, _, clientCert, clientKey, ca, _ := fleetPKI(t, f.dir)
	serverCert := filepath.Join(f.dir, "server.crt")
	writeFile(t, serverCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: own.Certificate[0]}))
	for what, edit := range map[string]func(c *Config){
		"http.tls.server_cert " + serverCert: func(c *Config) {
			c.HTTP.TLS = TLSServerConfig{Enabled: true, ServerCert: serverCert, ServerKey: clientKey}
		},
		"genome.ring.transport.tls.client_cert " + clientCert: func(c *Config) {
			c.Genome.Ring.Transport.TLS = RingTLSConfig{Enabled: true, ClientCert: clientCert, ClientKey: clientKey, CABundle: ca}
		},
	} {
		c := f.config()
		edit(&c)
		if _, err := newDaemon(c, quietLog); err == nil || !strings.Contains(err.Error(), what+": the certificate of CN=fleet ends at ") {
			t.Errorf("a daemon whose certificate ends before its policy: %v; want %q", err, what)
		}
	}
}

// A fleet server asks the others with the fleet's token, presenting its
// client certificate and holding theirs to the fleet's CA: a server that
// requires both answers it; the daemon's own token, another CA, or no TLS
// at all, and it does not. A file the section names that is not there is
// said by its name.
func TestRingTransport(t *testing.T) {
	dir := t.TempDir()
	serverCert, ca, clientCert, clientKey, caFile, otherCA := fleetPKI(t, dir)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fleet-token" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("the statement"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	token := filepath.Join(dir, "fleet.token")
	writeFile(t, token, []byte("fleet-token\n"))

	base := func() Config {
		c := DefaultConfig()
		c.HTTP.BearerToken = "own-token"
		c.Genome.Ring = &RingConfig{Transport: RingTransportConfig{BearerTokenFile: token,
			TLS: RingTLSConfig{Enabled: true, ClientCert: clientCert, ClientKey: clientKey, CABundle: caFile}}}
		return c
	}
	ask := func(c Config) ([]byte, error) {
		tr, err := ringTransport(c)
		if err != nil {
			return nil, err
		}
		return tr.FetchStatement(context.Background(), srv.URL, []byte("a question"), 1<<10)
	}
	if got, err := ask(base()); err != nil || string(got) != "the statement" {
		t.Fatalf("the fleet's token, its client certificate and its CA: %q, %v", got, err)
	}
	for name, edit := range map[string]func(c *Config){
		"the daemon's own token": func(c *Config) { c.Genome.Ring.Transport.BearerTokenFile = "" },
		"another CA":             func(c *Config) { c.Genome.Ring.Transport.TLS.CABundle = otherCA },
		"no TLS":                 func(c *Config) { c.Genome.Ring.Transport.TLS = RingTLSConfig{} },
	} {
		c := base()
		edit(&c)
		if got, err := ask(c); err == nil {
			t.Errorf("%s: answered %q", name, got)
		}
	}
	for name, tc := range map[string]struct {
		edit func(c *Config)
		want string
	}{
		"no certificate": {func(c *Config) { c.Genome.Ring.Transport.TLS.ClientCert = filepath.Join(dir, "absent.crt") }, "genome.ring.transport.tls.client_cert"},
		"no key":         {func(c *Config) { c.Genome.Ring.Transport.TLS.ClientKey = filepath.Join(dir, "absent.key") }, "genome.ring.transport.tls.client_key"},
		"no CA bundle":   {func(c *Config) { c.Genome.Ring.Transport.TLS.CABundle = filepath.Join(dir, "absent.crt") }, "genome.ring.transport.tls.ca_bundle"},
		"no token":       {func(c *Config) { c.Genome.Ring.Transport.BearerTokenFile = filepath.Join(dir, "absent.token") }, "genome.ring.transport.bearer_token_file"},
		"another's key":  {func(c *Config) { c.Genome.Ring.Transport.TLS.ClientKey = filepath.Join(dir, "other.key") }, "genome.ring.transport.tls"},
	} {
		c := base()
		if name == "another's key" {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalECPrivateKey(k)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "other.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
		}
		tc.edit(&c)
		if _, err := ringTransport(c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

// lockedLog is a log the daemon writes to from its goroutines.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedLog) has(s string) bool { return strings.Contains(l.String(), s) }

// The server the ring starts on runs its hand (ADR 0045, decision 1): the
// sentinel of turn 0, in this server's outbox of turn 0 under chains_dir,
// standing on the arming the server was armed with — its tripwire and its
// probe —, beating, asking the custodians the policy names for their
// words; the model waits for them, and the server stands by until its
// sentinel went on. Stopped, the sentinel says so in its last heartbeat.
func TestNewDaemon_TheServerTheRingStartsOnRunsItsHand(t *testing.T) {
	f := newAFleetAs(t, 1, nil)
	canary := filepath.Join(f.dir, "canary")
	writeFile(t, canary, []byte("do not touch"))
	probe := []string{"sh", "-c", "exit 0"}
	if _, err := sentinel.Arm(sentinel.Config{Outbox: filepath.Join(f.dir, "armed"), Key: f.own, Clock: time.Now,
		Wires: []sentinel.Wire{&sentinel.PathWire{Path: canary}, &sentinel.ProbeWire{Argv: probe, Timeout: 10 * time.Second}}}); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(filepath.Join(f.dir, "armed", sentinel.ArmingFile))
	if err != nil {
		t.Fatal(err)
	}
	c := f.config()
	c.Genome.Ring.Sentinel.Arming = filepath.Join(f.dir, "armed", sentinel.ArmingFile)
	c.Genome.Ring.Sentinel.Tripwires, c.Genome.Ring.Sentinel.Probes = []string{canary}, []RingProbeConfig{{Command: probe}}
	said := &lockedLog{}
	d, err := newDaemon(c, slog.New(slog.NewTextHandler(said, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- d.serve(ctx) }()
	policy := f.fleetPolicy(t)
	outbox := filepath.Join(f.dir, "chains", policy.RingChain(0).Name(sentinel.KeyID(f.own.Public())))
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		_, armErr := os.Stat(filepath.Join(outbox, sentinel.ArmingFile))
		_, beatErr := os.Stat(filepath.Join(outbox, sentinel.HeartbeatFile))
		if armErr == nil && beatErr == nil && said.has("the ring's hand runs the turn") &&
			said.has("a custodian's word was not taken") && said.has("custodian-1.example") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the hand of turn 0 does not run (arming %v, heartbeat %v); the log:\n%s", armErr, beatErr, said.String())
		}
	}
	ask := failover.StatementAsk{Policy: policy, Asker: sentinel.Asker{Server: 3}, Key: f.asker.Public(), Sign: f.asker.Sign,
		Anchors: func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} },
		Via:     carried{to: "http://" + d.apiLn.Addr().String(), via: kms.NewHTTPTransport(kms.HTTPTransportConfig{})},
		Clock:   shared_time.NewSystemClock()}
	got, err := ask.Of(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if s := got.Statement; s.Role != sentinel.RoleStandingBy || s.Server != 1 {
		t.Fatalf("fleet server 1, its sentinel holding no word: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "trained")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the model started with no custodian's word: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(outbox, sentinel.ArmingFile)); err != nil || !bytes.Equal(got, record) {
		t.Fatalf("the sentinel of turn 0 does not stand on the arming it was given: %v", err)
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the daemon did not stop")
	}
	h, _, err := sentinel.ReadHeartbeat(outbox, f.own.Public())
	if err != nil || h.Status != sentinel.StatusStopped {
		t.Fatalf("the sentinel's last heartbeat: %+v, %v", h, err)
	}
}

// Under the operator's next policy the server it names as the ring's takes the
// ring up in the turn it names, in the outbox of that turn. This one's holds
// no generation: the ring is not here. The server says so in its log, and is
// halted to whoever asks.
func TestNewDaemon_TheServerTakesTheRingUpInThePolicysTurn(t *testing.T) {
	f := newAFleetAs(t, 1, nil)
	next := after(f.fleetPolicy(t), 2, 1)
	f.policy = f.policyWith(t, "next.json", func(p *failover.Policy) { *p = next })
	said := &lockedLog{}
	d, err := newDaemon(f.config(), slog.New(slog.NewTextHandler(said, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- d.serve(ctx) }()
	defer func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	want := fmt.Sprintf("policy serial %d goes on with the ring in turn 2, and %s holds no generation this sentinel sealed in that turn",
		next.Serial, filepath.Join(f.dir, "chains", sentinel.KeyID(f.own.Public())+"-p9-t2"))
	for deadline := time.Now().Add(15 * time.Second); !said.has(want); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the server does not say that the ring is not here; the log:\n%s", said.String())
		}
	}
	ask := failover.StatementAsk{Policy: f.fleetPolicy(t), Asker: sentinel.Asker{Server: 3}, Key: f.asker.Public(), Sign: f.asker.Sign,
		Anchors: func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} },
		Via:     carried{to: "http://" + d.apiLn.Addr().String(), via: kms.NewHTTPTransport(kms.HTTPTransportConfig{})},
		Clock:   shared_time.NewSystemClock()}
	got, err := ask.Of(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if s := got.Statement; s.Role != sentinel.RoleHalted {
		t.Fatalf("fleet server 1, with nothing to take the ring up from: %+v", s)
	}
}

// A fleet server stands, in every turn's outbox, on the arming record
// genome.ring.sentinel.arming names, and is held to it when it starts —
// not first at a move: a record its policy names, of its own sentinel
// key, of the tripwires it is configured with. With none it starts when
// the policy names no arming, and not when it names one. The custodians'
// CA bundle is read when it starts too.
func TestNewDaemon_AFleetServersArming(t *testing.T) {
	f := newAFleet(t, nil)
	canary := filepath.Join(f.dir, "canary")
	writeFile(t, canary, []byte("do not touch"))
	arm := func(key *crypto.SigningKey, dir string) (sentinel.Arming, string) {
		t.Helper()
		a, err := sentinel.Arm(sentinel.Config{Outbox: filepath.Join(f.dir, dir), Key: key, Wires: []sentinel.Wire{&sentinel.PathWire{Path: canary}}, Clock: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		return a, filepath.Join(f.dir, dir, sentinel.ArmingFile)
	}
	armed, record := arm(f.own, "armed")
	other, _ := sentinelSeed(t)
	_, otherRecord := arm(other, "other")
	pinned := func(digest string) string {
		return f.policyWith(t, "pinned-"+digest[:8]+".json", func(p *failover.Policy) { p.Fleet.Servers[1].Sentinel.Arming = digest })
	}
	noCert := filepath.Join(f.dir, "no-cert.pem")
	writeFile(t, noCert, []byte("no certificate"))
	for name, tc := range map[string]struct {
		policy    string
		arming    string
		tripwires []string
		ca        string
		want      string
	}{
		"the policy names it, none given":    {pinned(armed.Digest()), "", nil, "", "genome.ring.sentinel.arming required"},
		"another sentinel's":                 {pinned(armed.Digest()), otherRecord, []string{canary}, "", "signed by"},
		"not the one the policy names":       {pinned(strings.Repeat("ab", 32)), record, []string{canary}, "", "the policy names abababababab for fleet server 2"},
		"other tripwires than its own":       {pinned(armed.Digest()), record, nil, "", "are not those of the arming"},
		"a record that is not there":         {f.policy, filepath.Join(f.dir, "absent.json"), nil, "", "genome.ring.sentinel.arming"},
		"a custodians' CA that is not there": {f.policy, "", nil, filepath.Join(f.dir, "absent.pem"), "genome.ring.sentinel.custodian_ca"},
		"a custodians' CA of no certificate": {f.policy, "", nil, noCert, "holds no certificate"},
		"the one the policy names":           {pinned(armed.Digest()), record, []string{canary}, "", ""},
		"one the policy does not name":       {f.policy, record, []string{canary}, "", ""},
	} {
		c := f.config()
		c.Custody.PolicyPath = tc.policy
		c.Genome.Ring.Sentinel.Arming, c.Genome.Ring.Sentinel.Tripwires, c.Genome.Ring.Sentinel.CustodianCA = tc.arming, tc.tripwires, tc.ca
		d, err := newDaemon(c, quietLog)
		if err == nil {
			_ = d.apiLn.Close()
			d.fleet.receive.Close()
		}
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

// The sentinel of a turn on a fleet server deals by the policy's custody
// of that turn, on this server — the operator's key, the rule's lease and
// this server's index, so that only words naming this server the primary
// hold its lease (ADR 0045, decision 5) —, and asks its custodians at the
// pace configured.
func TestRingCustody_IsOfThisServer(t *testing.T) {
	for _, server := range []uint32{1, 2} {
		f := newAFleetAs(t, server, nil)
		c := f.config()
		policy := f.fleetPolicy(t)
		machines, err := policy.MachineVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
		if err != nil {
			t.Fatal(err)
		}
		custody, err := ringCustody(policy, machines, c.Genome.Ring, http.DefaultClient, 3)
		if err != nil {
			t.Fatalf("fleet server %d: %v", server, err)
		}
		if custody.Server != server || custody.Turn == nil || *custody.Turn != 3 || !custody.Continues || custody.Lease != policy.Fleet.Rule.Lease() ||
			custody.OperatorKey != policy.SigningKeyID || !bytes.Equal(custody.Operator.Bytes, f.operator.Public().Bytes) ||
			custody.AskEvery != c.Genome.Ring.Sentinel.AskEvery() || custody.Ask == nil || custody.Lineage == nil {
			t.Fatalf("the custody of the sentinel of turn 3 on fleet server %d: %+v", server, custody)
		}
	}
}
