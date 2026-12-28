// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/fleet"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/hand"
	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/copies"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/machine"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tlsclient"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// fleetSide is what a server of a fleet runs beside its API (ADR 0044):
// its view of the ring, the receiving side of the move of the turn that
// view shows, and the copies of that turn's primary's chain.
type fleetSide struct {
	server  uint32
	view    *failover.RingView
	receive *fleet.Server
	copier  *copies.Copier
}

// leastVerdict is the least verdict of its gate a fleet server's restore is
// done with: the one the policy releases on, and EQUIVALENT under a policy
// that names none — a server goes on only on a model proven here, and a
// restore it could not go on from is one that failed.
func leastVerdict(p failover.Policy) string {
	return cmp.Or(p.RequireGate, receipt.GateEquivalent)
}

// newFleetSide makes a fleet server of this destination: the one of index
// genome.ring.server in the policy's fleet, under the sentinel key the
// policy names for it, on a machine the policy pins for it.
func newFleetSide(cfg Config, policy failover.Policy, signers keys.Resolver, custody *crosscloud.Custody, keystore *keys.InMemoryStore,
	producer tee.Producer, kind tee.Provider, suites kms.SuitePolicy, clock shared_time.Clock, logger *slog.Logger) (*fleetSide, error) {
	ring := cfg.Genome.Ring
	at, ok := policy.FleetServer(ring.Server)
	if !ok {
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.server: policy serial %d names no fleet server of index %d", policy.Serial, ring.Server)
	}
	pinned, _ := at.SentinelKey()
	key, err := ringSentinelKey(cfg, pinned)
	if err != nil {
		return nil, err
	}
	anchors, err := cfg.Custody.anchors()
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: %w", err)
	}
	if err := isFleetServer(policy, ring.Server, anchors, producer); err != nil {
		return nil, err
	}
	others, err := chainsOfOthers(policy, ring.Server, anchors)
	if err != nil {
		return nil, err
	}
	if err := policy.CheckPresented(presentedBy(cfg)...); err != nil {
		return nil, fmt.Errorf("acp-bootstrap: %w", err)
	}
	transport, err := ringTransport(cfg)
	if err != nil {
		return nil, err
	}
	ringsHand, err := ringHand(cfg, policy, at, key, anchors, producer, kind, clock, logger)
	if err != nil {
		return nil, err
	}
	machines, err := policy.MachineVerifiers(anchors)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: %w", err)
	}

	// The view takes this server for the primary of the turn its hand's
	// sentinel went on in (fleet.Server.Own); receive is made below, and
	// the view does not look before it runs.
	var receive *fleet.Server
	view, err := failover.NewRingView(failover.RingViewConfig{
		Policy: policy, Server: ring.Server,
		Ask: failover.StatementAsk{Policy: policy, Asker: sentinel.Asker{Server: ring.Server}, Key: key.Public(), Sign: key.Sign,
			Anchors: anchors, Via: transport, Clock: clock,
			Set: func() ([]failover.Custodian, failover.CustodianVerifiers) { return heardSet(policy, machines, receive) }},
		Own:   func() (uint64, bool) { return receive.Own() },
		Every: ring.Every(), Clock: clock, Log: logger,
	})
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: %w", err)
	}

	sentinelOf := func(i uint32) (crypto.SuitePublicKey, bool) {
		s, ok := policy.FleetServer(i)
		if !ok {
			return crypto.SuitePublicKey{}, false
		}
		k, _ := s.SentinelKey()
		return k, true
	}
	digest := hex.EncodeToString(policy.Digest())
	chainDir, chainHeld := chainsIn(ring.ChainsDir, policy)
	receive, err = fleet.New(fleet.Config{
		PolicySerial: policy.Serial, PolicySHA256: digest, From: policy.RingFrom(), Began: policy.RingBegan(),
		Threshold: custody.Threshold, Custodians: custody.Custodians,
		SetOf: custody.SetOf, Signers: signers, ShareLife: custody.ShareLife, Suites: suites,
		Index: ring.Server, SentinelKey: key,
		FleetServer: func(i uint32) (crypto.SuitePublicKey, bool) {
			if i == ring.Server {
				return crypto.SuitePublicKey{}, false
			}
			return sentinelOf(i)
		},
		View: func() (uint64, uint32) {
			shown := view.Primary()
			return shown.Turn, shown.Primary
		},
		SentinelOf: sentinelOf,
		ChainDir: func(server uint32, turn uint64) string {
			k, _ := sentinelOf(server)
			return chainDir(sentinel.KeyID(k), turn)
		},
		Copies:      chainHeld,
		RestoreRoot: cfg.Genome.RestoreDir, Keys: keystore, TEE: producer, Kind: kind,
		Machine: func() (machine.Resources, error) { return machine.Read(cfg.Genome.RestoreDir) },
		// A move goes on here on the verdict the policy asks for; where it asks
		// for none, on a model the gate passed (ADR 0045, decision 1).
		Gate: gateConfig(cfg.Genome.Gate), RequireGate: leastVerdict(policy),
		Retention: func() sentinel.Retention { return policy.Retention() }, MaxBundleBytes: cfg.Genome.MaxBundleBytes,
		BodyReadTimeout: cfg.HTTP.WriteTimeout(), Rescan: time.Duration(cfg.Genome.RescanSeconds) * time.Second,
		BearerToken: cfg.HTTP.BearerToken, Hand: ringsHand, Every: ring.Every(), Clock: clock, Logger: logger,
	})
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: %w", err)
	}

	// What it copies: the chain of the turn its view shows, from that
	// turn's primary first and then from the other servers of the fleet —
	// not from itself; its own chain it seals, and does not copy.
	copier, err := copies.New(copies.Config{
		PolicySerial: policy.Serial, PolicySHA256: digest, Asker: sentinel.Asker{Server: ring.Server},
		SigningKey: key.Public(), Sign: key.Sign,
		Chains: func() []copies.Chain { return ringChains(policy, others, view.Primary(), chainDir) },
		Open:   transport, Clock: clock.Now, Every: ring.Every(), Silent: policy.Fleet.Rule.Lease(), Logger: logger,
	})
	if err != nil {
		receive.Close()
		return nil, fmt.Errorf("acp-bootstrap: %w", err)
	}
	return &fleetSide{server: ring.Server, view: view, receive: receive, copier: copier}, nil
}

// ringCustody is the custody the sentinel of a turn deals by on this fleet
// server: the policy's for the turn (Policy.RingSentinelCustody) — the
// operator's key the policy was read under, its key ID, the rule's lease,
// and this server's index, so that only words naming this server the
// primary hold its lease (ADR 0045, decision 5) —, asking the custodians
// over client at the configured pace.
func ringCustody(policy failover.Policy, machines failover.MachineVerifiers, ring *RingConfig, client *http.Client, turn uint64) (*sentinel.CustodyConfig, error) {
	custody, err := policy.RingSentinelCustody(machines, turn, ring.Server)
	if err != nil {
		return nil, err
	}
	custody.Ask, custody.AskEvery, custody.Lineage = sentinel.HTTPWords{Client: client}, ring.Sentinel.AskEvery(), sentinel.HTTPLineage{Client: client}
	return custody, nil
}

// ringHand is the ring's hand of this server (ADR 0045, decision 1): the
// model's directory and the operator's commands; the sentinel of each
// turn, made under the policy — the custodians of that turn, asked for
// their words over TLS; the model's directory watched under this server's
// sentinel key and chip; its tripwires, standing on the arming the policy
// names —; and the policy's heartbeat timeout, past which a sentinel not
// heard has its model stopped.
func ringHand(cfg Config, policy failover.Policy, at failover.FleetServer, key *crypto.SigningKey, anchors func(tee.Provider) *tee.VerifierSpec,
	producer tee.Producer, kind tee.Provider, clock shared_time.Clock, logger *slog.Logger) (*fleet.Hand, error) {
	ring := cfg.Genome.Ring
	sc := ring.Sentinel
	var caPEM []byte
	if sc.CustodianCA != "" {
		var err error
		if caPEM, err = os.ReadFile(sc.CustodianCA); err != nil {
			return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel.custodian_ca: %w", err)
		}
	}
	client, err := sentinel.CustodianClient(caPEM)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel.custodian_ca %s: %w", sc.CustodianCA, err)
	}
	arming, err := ringArming(sc, key, at.Sentinel.Arming, ring.Server)
	if err != nil {
		return nil, err
	}
	machines, err := policy.MachineVerifiers(anchors)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: %w", err)
	}
	// The pace of the ring's sentinel and the pause of its hand are held to
	// the policy at the start (ADR 0045, decisions 4 and 5): a daemon whose
	// sentinel would lose its lease between two heartbeats, or whose model
	// would answer past the heartbeat timeout, does not start.
	if err := sentinel.CheckPace(sc.Interval(), sc.AskEvery(), policy.Fleet.Rule.Lease()); err != nil {
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel: %w", err)
	}
	deaf := time.Duration(policy.Triggers.HeartbeatTimeoutSeconds) * time.Second
	every := min(time.Second, deaf/8)
	grace, err := handPause(ring, policy, every)
	if err != nil {
		return nil, err
	}
	return &fleet.Hand{ModelDir: ring.ModelDir, Start: policy.Fleet.Primary,
		Sentinel: func(turn uint64, outbox string, parent *bundle.Identity) (fleet.HandSentinel, error) {
			custody, err := ringCustody(policy, machines, ring, client, turn)
			if err != nil {
				return nil, err
			}
			sn, err := sentinel.New(sentinel.Config{Source: contentdir.Source{Dir: ring.ModelDir}, Outbox: outbox, Custody: custody,
				Key: key, Attestor: producer, AttestorKind: kind, Parent: parent, Wires: ringWires(sc), Arming: arming,
				Interval: sc.Interval(), Settle: sc.Settle(), Clock: clock.Now, Log: logger})
			if err != nil {
				return nil, err
			}
			return sn, nil
		},
		Train: handCommand(ring.Train), Answer: handCommand(ring.Answer), Grace: grace,
		Deaf: deaf, Every: every, Out: os.Stderr}, nil
}

// handPause is the grace of the ring's hand — how long a command asked to
// stop is given before it is killed —, held to the window the policy
// leaves (ADR 0045, decision 4). A primary its custodians do not hear
// halts once its lease runs out, and the move is decided a heartbeat
// timeout after it was last heard: the model has stopped by then when the
// sentinel's heartbeat that says it halted, the hand's look every every,
// and the grace fit in the window between the two. A grace configured that
// does not fit is refused; none configured is what the window leaves,
// thirty seconds at the most.
func handPause(ring *RingConfig, policy failover.Policy, every time.Duration) (time.Duration, error) {
	deaf := time.Duration(policy.Triggers.HeartbeatTimeoutSeconds) * time.Second
	lease := policy.Fleet.Rule.Lease()
	left := deaf - lease - ring.Sentinel.Interval() - every
	if ring.GraceSeconds == 0 {
		if left <= 0 {
			return 0, fmt.Errorf("acp-bootstrap: genome.ring: policy serial %d leaves %s between a lease that ran out (%s) and the heartbeat timeout (%s), and the sentinel's heartbeat (%s) and the hand's look (%s) take it all: no grace is left to stop the model in",
				policy.Serial, deaf-lease, lease, deaf, ring.Sentinel.Interval(), every)
		}
		return min(30*time.Second, left), nil
	}
	if g := ring.Grace(); g > left {
		return 0, fmt.Errorf("acp-bootstrap: genome.ring.grace_seconds: a grace of %s, and policy serial %d leaves %s between a lease that ran out (%s) and the heartbeat timeout (%s): with the sentinel's heartbeat (%s) and the hand's look (%s) the model would answer past it; %s at the most",
			g, policy.Serial, deaf-lease, lease, deaf, ring.Sentinel.Interval(), every, max(0, left))
	}
	return ring.Grace(), nil
}

// ringArming is the arming record genome.ring.sentinel.arming names, held
// to this server's sentinel key, to the arming the policy names for the
// server — a policy that names one counts nothing said on another (ADR
// 0044, decision 1) — and to the tripwires configured: every turn's outbox
// stands on the record, and a sentinel started with other tripwires than
// it was armed with does not start, which is said here and not first at a
// move. A policy that names an arming needs the record: a sentinel armed
// anew in each turn's outbox would stand on another.
func ringArming(sc RingSentinelConfig, key *crypto.SigningKey, pinned string, server uint32) ([]byte, error) {
	path := sc.Arming
	if path == "" {
		if pinned != "" {
			return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel.arming required: the policy names the arming %.12s for fleet server %d, and a sentinel armed anew in each turn's outbox would stand on another", pinned, server)
		}
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel.arming: %w", err)
	}
	a, err := sentinel.ParseArming(raw, key.Public())
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel.arming %s: %w", path, err)
	}
	if pinned != "" && a.Digest() != pinned {
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel.arming %s is the arming %.12s; the policy names %.12s for fleet server %d", path, a.Digest(), pinned, server)
	}
	if err := a.Fits(ringWires(sc)); err != nil {
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel: the tripwires and probes configured are not those of the arming %s: %w", path, err)
	}
	return raw, nil
}

// ringWires are the sentinel's tripwires, made anew for each sentinel: a
// wire keeps what it was armed with.
func ringWires(sc RingSentinelConfig) []sentinel.Wire {
	var wires []sentinel.Wire
	for _, path := range sc.Tripwires {
		wires = append(wires, &sentinel.PathWire{Path: path})
	}
	for _, pr := range sc.Probes {
		wires = append(wires, &sentinel.ProbeWire{Argv: pr.Command, Timeout: pr.Timeout()})
	}
	return wires
}

// handCommand is a command of genome.ring as the ring's hand runs it.
func handCommand(c *RingCommandConfig) *hand.Command {
	if c == nil {
		return nil
	}
	return &hand.Command{Argv: c.Command, Env: c.Env}
}

// chainsIn is where a fleet server keeps the chains of the ring under
// root: each in a directory of its own, by the name a custodian's copies
// give it (sentinel.RingChain.Name), which is one and the same under every
// policy the ring goes round under; and whether it holds one — what it gives
// of its chains (crosscloud.CopiesConfig.Chain).
func chainsIn(root string, policy failover.Policy) (dir func(sentinelID string, turn uint64) string, held func(sentinelID string, turn uint64) (string, bool)) {
	dir = func(sentinelID string, turn uint64) string {
		return filepath.Join(root, policy.RingChain(turn).Name(sentinelID))
	}
	held = func(sentinelID string, turn uint64) (string, bool) {
		d := dir(sentinelID, turn)
		info, err := os.Stat(d)
		return d, err == nil && info.IsDir()
	}
	return dir, held
}

// chainsOfOthers are the chains of the other servers of a fleet, as this one
// copies them in whichever turn one of them is the primary (ringChains): from
// that server first and then from the others, not from itself, with the bundles
// a failover may restore. A server for whose reports nothing was given to verify
// them with is found out here, when this one starts, and not when the ring goes
// there.
func chainsOfOthers(policy failover.Policy, server uint32, anchors func(tee.Provider) *tee.VerifierSpec) (map[uint32]copies.Chain, error) {
	others := map[uint32]copies.Chain{}
	for _, s := range policy.Fleet.Servers {
		if s.Index == server {
			continue
		}
		ch, err := policy.CopyChain(s.Index, policy.RingFrom(), anchors)
		if err != nil {
			return nil, fmt.Errorf("acp-bootstrap: %w (a server of a fleet verifies the report of every other: custody.custodian_verifiers needs an entry of each server's kind)", err)
		}
		ch.Bundles = true
		ch.Sources = slices.DeleteFunc(ch.Sources, func(s copies.Source) bool { return s.Server == server })
		others[s.Index] = ch
	}
	return others, nil
}

// ringChains is what a fleet server copies (ADR 0044, decision 7): the chain of
// the turn its view shows; nothing when it is that turn's primary itself — its
// own chain it seals, and does not copy.
func ringChains(policy failover.Policy, others map[uint32]copies.Chain, shown failover.Shown, dir func(sentinelID string, turn uint64) string) []copies.Chain {
	ch, another := others[shown.Primary]
	if !another {
		return nil
	}
	ch.Of, ch.Dir = policy.RingChain(shown.Turn), dir(sentinel.KeyID(ch.Key), shown.Turn)
	return []copies.Chain{ch}
}

// ringSentinelKey is this server's sentinel key, from genome.ring's seed:
// bare, or sealed to this host under its field's name. Its public key is
// the one the policy names for the server.
func ringSentinelKey(cfg Config, pinned crypto.SuitePublicKey) (*crypto.SigningKey, error) {
	key, err := ringSentinelKeyOf(cfg, pinned.Suite)
	if err != nil {
		return nil, err
	}
	if got := key.Public(); got.Suite != pinned.Suite || !slices.Equal(got.Bytes, pinned.Bytes) {
		key.Zeroize()
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel_key (%q) is the key %s; the policy names %s for fleet server %d",
			cfg.Genome.Ring.SentinelKey, sentinel.KeyID(got), sentinel.KeyID(pinned), cfg.Genome.Ring.Server)
	}
	return key, nil
}

// ringSentinelKeyOf is the key genome.ring's seed gives under suite: what
// the server signs with as its sentinel, and what `identity -fleet`
// prints for the policy to name.
func ringSentinelKeyOf(cfg Config, suite crypto.SignatureSuite) (*crypto.SigningKey, error) {
	ring := cfg.Genome.Ring
	seed, err := readSecret(cfg.TEE, ring.SentinelKey, 0, "genome.ring.sentinel_key")
	if err != nil {
		return nil, err
	}
	defer zero(seed)
	key, err := crypto.LoadSigningKey(suite, seed)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: genome.ring.sentinel_key (%q): %w", ring.SentinelKey, err)
	}
	return key, nil
}

// isFleetServer holds this machine to the policy's fleet server of that
// index as the others hold it: its TEE's report over a number of its own,
// verified by what the policy pins for that server.
func isFleetServer(policy failover.Policy, server uint32, anchors func(tee.Provider) *tee.VerifierSpec, producer tee.Producer) error {
	pinned, _, err := policy.FleetVerifiers(server, anchors)
	if err != nil {
		return fmt.Errorf("acp-bootstrap: %w", err)
	}
	nonce := make([]byte, tee.NonceMinBytes)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("acp-bootstrap: %w", err)
	}
	ev, err := producer.Quote(nonce)
	if err != nil {
		return fmt.Errorf("acp-bootstrap: this machine's TEE gave no report: %w", err)
	}
	if _, err := pinned.Verify(ev, nonce); err != nil {
		return fmt.Errorf("acp-bootstrap: this machine is not fleet server %d as policy serial %d pins it: %w", server, policy.Serial, err)
	}
	return nil
}

// presentedBy are the certificates a fleet server presents: the one it answers
// under, and the one it comes to the others of its fleet with.
func presentedBy(cfg Config) []failover.Presented {
	var out []failover.Presented
	if t := cfg.HTTP.TLS; t.Enabled {
		out = append(out, failover.Presented{Setting: "http.tls.server_cert", File: t.ServerCert})
	}
	if t := cfg.Genome.Ring.Transport.TLS; t.Enabled {
		out = append(out, failover.Presented{Setting: "genome.ring.transport.tls.client_cert", File: t.ClientCert})
	}
	return out
}

// ringTransport is how this server asks the other servers of its fleet:
// with the fleet's token, and, when it is on, the client side of the
// fleet's mTLS (tlsclient).
func ringTransport(cfg Config) (*kms.HTTPTransport, error) {
	t := cfg.Genome.Ring.Transport
	token := cfg.HTTP.BearerToken
	if t.BearerTokenFile != "" {
		raw, err := readSecret(cfg.TEE, t.BearerTokenFile, 0, "genome.ring.transport.bearer_token_file")
		if err != nil {
			return nil, err
		}
		token = strings.TrimSpace(string(raw))
		zero(raw)
	}
	client := &http.Client{}
	if t.TLS.Enabled {
		certPEM, err := os.ReadFile(t.TLS.ClientCert)
		if err != nil {
			return nil, fmt.Errorf("acp-bootstrap: genome.ring.transport.tls.client_cert: %w", err)
		}
		keyPEM, err := readSecret(cfg.TEE, t.TLS.ClientKey, 0, "genome.ring.transport.tls.client_key")
		if err != nil {
			return nil, err
		}
		defer zero(keyPEM)
		caPEM, err := os.ReadFile(t.TLS.CABundle)
		if err != nil {
			return nil, fmt.Errorf("acp-bootstrap: genome.ring.transport.tls.ca_bundle: %w", err)
		}
		tc, err := tlsclient.Build(tlsclient.Config{CertPEM: certPEM, KeyPEM: keyPEM, CABundlePEM: caPEM, ServerName: t.TLS.ServerName})
		if err != nil {
			return nil, fmt.Errorf("acp-bootstrap: genome.ring.transport.tls: %w", err)
		}
		client.Transport = &http.Transport{TLSClientConfig: tc, IdleConnTimeout: idle.Asker}
	}
	return kms.NewHTTPTransport(kms.HTTPTransportConfig{HTTPClient: client, BearerToken: token, RequestTimeout: t.RequestTimeout()}), nil
}

// run runs the view of the ring, the copies and the receiving side until
// ctx ends; the channel it returns is closed when all three have.
func (f *fleetSide) run(ctx context.Context) <-chan struct{} {
	var wg sync.WaitGroup
	copying := func(ctx context.Context) { _ = f.copier.Run(ctx) } // it ends with ctx
	for _, run := range []func(context.Context){f.view.Run, copying, f.receive.Run} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run(ctx)
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	return done
}

// heardSet is the set in force as this fleet server hears it now — by the
// lineage its copy of the turn's primary's chain keeps (fleet.Server's
// Restorer) —, with the verifiers of the machines of that set: the set the
// custodians' words in a primary's statement are held to. The policy's own
// set while the server holds no lineage under this policy, or one it
// cannot hold: a word of a machine of the reserve is then refused.
func heardSet(policy failover.Policy, machines failover.MachineVerifiers, receive *fleet.Server) ([]failover.Custodian, failover.CustodianVerifiers) {
	var lineage []byte
	if receive != nil {
		if rest := receive.Restorer(); rest != nil {
			lineage, _ = rest.Lineage(policy.Serial)
		}
	}
	set, verifiers, _ := policy.HeardSet(machines, lineage)
	return set, verifiers
}
