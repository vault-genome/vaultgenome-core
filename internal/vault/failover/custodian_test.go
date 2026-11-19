// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel/sentineltest"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/validation/equivalence"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// quorum is the drill under custody: a primary whose sentinel deals every
// generation's key to three custodians, two of whom give it back; a
// standby that takes the key only in their shares; and the three
// custodians, each a release authority of its own — its own escrow key,
// signing key, audit log and copy of the outbox.
type quorum struct {
	t        *testing.T
	state    string
	outbox   string // the primary's outbox, and the standby's copy of it
	restores string
	canary   string

	sentinelKey *crypto.SigningKey
	operator    *crypto.SigningKey
	standby     *tee.Simulated
	srv         *httptest.Server
	receiver    *crosscloud.Receiver
	pol         Policy
	custodians  []*custodian
	// verifiers verify the reports of the custodians' chips on their words.
	verifiers CustodianVerifiers
	// chip, when set before the sentinel starts, is the primary's TEE:
	// every record carries its report.
	chip *tee.Simulated
	// down makes the standby answer nothing but 503.
	down atomic.Bool
	// words, when set before the sentinel starts, are what the custodians
	// answer when the sentinel asks: it then deals by the policy and
	// their words, and not to the escrow keys of the policy alone.
	// primaryClock, when set, is the primary's clock.
	words        sentinel.WordSource
	primaryClock func() time.Time
	// dealTo, when set before a sentinel with no words starts, is how many
	// of the policy's custodians it deals to: a primary that does not deal
	// as the policy says.
	dealTo int
	// rest is the standby's restorer, and holder what the standby answers
	// a custodian that asks what it holds whole (keeper_test.go).
	rest   *restorer.Restorer
	holder *holder
}

type custodian struct {
	index uint32
	kid   ids.KeyID
	// escrow is the custodian's escrow key in the policy; chip its TEE,
	// which seals its keys and quotes its words; stores its keys, by the
	// escrow key they stand behind (store).
	escrow    *escrow.PrivateKey
	chip      *tee.Simulated
	stores    map[string]*sharekeys.Store
	dirs      map[string]string // where each store stands: escrow.key and share-keys under it
	vk        keys.VerifyingKey
	signer    *keys.InMemoryStore
	audit     *memAudit
	outbox    string // its copy of the primary's outbox
	transport *kms.HTTPTransport
	stop      revocation.List
}

// custodianKeys resolves the custodians' signing keys, as a standby
// that was given the policy does.
type custodianKeys map[ids.KeyID]keys.VerifyingKey

func (c custodianKeys) Resolve(kid ids.KeyID, want keys.Purpose) (keys.VerifyingKey, error) {
	vk, ok := c[kid]
	if !ok || vk.Purpose != want {
		return keys.VerifyingKey{}, fmt.Errorf("no key %q for purpose %d", kid, want)
	}
	return vk, nil
}

func newQuorum(t *testing.T, gateVals ...float32) *quorum {
	t.Helper()
	q := &quorum{t: t, state: t.TempDir(), outbox: filepath.Join(t.TempDir(), "outbox"), restores: t.TempDir()}
	must(t, os.MkdirAll(q.outbox, 0o755))
	writeModel(t, q.state, "weights v1", 1.5, -2)
	q.canary = filepath.Join(t.TempDir(), "canary")
	must(t, os.WriteFile(q.canary, []byte("no process reads this"), 0o600))
	var err error
	q.sentinelKey, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	q.operator, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	clock := shared_time.NewSystemClock()

	resolver := custodianKeys{}
	indices := map[ids.KeyID]uint32{}
	custody := &Custody{Threshold: 2}
	for i := uint32(1); i <= 3; i++ {
		c := &custodian{index: i, kid: ids.KeyID(fmt.Sprintf("custodian-%d", i)), signer: keys.NewInMemoryStore(clock), audit: &memAudit{}, outbox: q.outbox, stop: revocation.List{Serial: 1}}
		c.escrow, err = escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		must(t, err)
		c.chip, err = tee.NewSimulated([]byte("custodian-image-v1"), bytes.Repeat([]byte{byte(0x70 + i)}, 32))
		must(t, err)
		vk, err := c.signer.GenerateSigning(c.kid, keys.PurposeSigningAuthority)
		must(t, err)
		resolver[c.kid], indices[c.kid], c.vk = vk, i, vk
		pemBytes, err := escrow.PublicPEM(c.escrow.PublicKey())
		must(t, err)
		custody.Custodians = append(custody.Custodians, Custodian{
			Index: i, SigningKeyID: string(c.kid), SigningPublicKey: vk.PublicKey, EscrowPublicKeyPEM: string(pemBytes),
			Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(c.chip.Measurement())},
			AttestorPublicKey: c.chip.PublicKey(), Endpoint: fmt.Sprintf("https://custodian-%d.example:8443", i), Place: fmt.Sprintf("site-%d", i),
		})
		q.custodians = append(q.custodians, c)
	}

	// The standby: its bundle directory is a copy of the primary's outbox,
	// records and shares with the bundles; it is given the custodians of
	// the policy, and names the newest generation it holds whole.
	q.standby, err = tee.NewSimulated([]byte("standby-v1"), bytes.Repeat([]byte{4}, 32))
	must(t, err)
	keystore := keys.NewInMemoryStore(clock)
	var gate *restorer.GateConfig
	if len(gateVals) > 0 {
		gate = &restorer.GateConfig{Command: door(t, gateVals...), Tolerance: equivalence.Tolerance{Atol: 1e-2, Rtol: 1e-3}, Timeout: 30 * time.Second, Required: true}
	}
	rest, err := restorer.New(restorer.Config{BundleDir: q.outbox, RestoreDir: q.restores, Keys: keystore, Erase: keystore.EraseSealing,
		TEE: q.standby, Kind: tee.ProviderSimulated, Clock: clock, Rescan: 20 * time.Millisecond, Gate: gate, Logger: slog.New(slog.DiscardHandler),
		RefusedShares: func(kid ids.KeyID) []receipt.RefusedShare { return q.receiver.Refused(kid) }})
	must(t, err)
	q.rest, q.holder = rest, &holder{q: q}
	sentinelPub := q.sentinelKey.Public()
	q.receiver, err = crosscloud.NewReceiver(crosscloud.Config{SourceAuthorityKeys: resolver, LocalTEE: q.standby, Kind: tee.ProviderSimulated,
		Registrar: keystore, Clock: clock, OnDelivery: rest.Delivered,
		Custody: &crosscloud.Custody{Threshold: 2, Custodians: indices, Assembling: func() (ids.KeyID, error) { return rest.Assembling(sentinelPub) }}})
	must(t, err)
	handler, err := crosscloud.NewHTTPHandler(crosscloud.HTTPHandlerConfig{Receiver: q.receiver, BearerToken: "drill-token", Logger: slog.New(slog.DiscardHandler)})
	must(t, err)
	mux := http.NewServeMux()
	for path, h := range handler.Routes() {
		mux.HandleFunc(path, h)
	}
	for path, h := range rest.Routes("drill-token") {
		mux.HandleFunc(path, h)
	}
	q.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q.down.Load() {
			http.Error(w, "the standby is not reachable", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(q.srv.Close)
	// The standby's restore loop ends with the test, and the test waits
	// for it: a restore it began is not left writing into a directory the
	// test is taking away.
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { rest.Run(ctx); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })

	m := q.standby.Measurement()
	require := "EQUIVALENT"
	if gate == nil {
		require = ""
	}
	q.pol, err = Sign(Policy{
		Serial: 7, IssuedAt: time.Now().Add(-time.Minute).UTC(), NotAfter: time.Now().Add(time.Hour).UTC(),
		SentinelPublicKey: sentinelPub.Bytes,
		Standby:           Standby{Kind: string(tee.ProviderSimulated), Endpoint: q.srv.URL, Measurements: []string{hex.EncodeToString(m[:])}},
		Triggers:          Triggers{CompromiseReport: true, HeartbeatTimeoutSeconds: 1},
		RequireGate:       require, SigningKeyID: "operator-1", Custody: custody,
	}, q.operator)
	must(t, err)
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	for _, c := range q.custodians {
		c.transport = kms.NewHTTPTransport(kms.HTTPTransportConfig{HTTPClient: q.srv.Client(), BearerToken: "drill-token", RequestTimeout: 10 * time.Second})
	}
	return q
}

// executor wires custodian i (from 1) as `sagvd failover` would on its
// host; wait is how long it waits for the standby's receipt.
func (q *quorum) executor(i int, wait time.Duration) (*Executor, error) {
	return q.executorWith(i, wait, nil)
}

// resign signs the quorum's policy again with an edit.
func (q *quorum) resign(edit func(p *Policy)) {
	q.t.Helper()
	p := q.pol
	p.Schema, p.Signature = "", nil
	edit(&p)
	var err error
	q.pol, err = Sign(p, q.operator)
	must(q.t, err)
}

// executorWith is executor with the wiring edited first.
func (q *quorum) executorWith(i int, wait time.Duration, edit func(*Config)) (*Executor, error) {
	return New(q.config(i, wait, edit))
}

// config is custodian i's wiring as `sagvd failover` would make it on its
// host, with edit applied.
func (q *quorum) config(i int, wait time.Duration, edit func(*Config)) Config {
	c := q.custodians[i-1]
	registry, err := tee.NewRegistry([]tee.RegistrySpec{{Provider: tee.ProviderSimulated, Spec: tee.VerifierSpec{
		Provider: tee.ProviderSimulated, ExpectedMeasurement: q.standby.Measurement(), AttestorPubKey: q.standby.PublicKey()}}})
	must(q.t, err)
	allow, err := kms.NewAllowListPolicy("allow-v1", map[tee.Provider][][]byte{tee.ProviderSimulated: {q.standby.Measurement()[:]}})
	must(q.t, err)
	coord, err := kms.NewCoordinator(kms.Config{
		AuditChain: c.audit, Signer: c.signer, Verifiers: registry,
		Policy:      revocation.NewGate(NewGate(allow, q.pol), c.stop),
		Transport:   c.transport,
		IDGenerator: &prefixIDs{prefix: string(c.kid)},
		NonceSource: func(n int) ([]byte, error) { b := make([]byte, n); _, err := rand.Read(b); return b, err },
		Clock:       shared_time.NewSystemClock(), SigningKeyID: c.kid, Receipts: c.transport,
	})
	must(q.t, err)
	cfg := Config{
		Policy: q.pol, Outbox: c.outbox, Coordinator: coord, Audit: c.audit, Events: c.audit.Events,
		IDs: &prefixIDs{prefix: string(c.kid) + "-d"}, Clock: shared_time.NewSystemClock(), Poll: 20 * time.Millisecond, ConfirmWait: wait,
		Standby: c.transport, Custodian: &CustodianKeys{Keys: q.store(c), Verifiers: q.verifiers},
	}
	if q.chip != nil {
		cfg.Primary = tee.NewSimulatedVerifier(q.chip.PublicKey(), q.chip.Measurement())
	}
	if edit != nil {
		edit(&cfg)
	}
	return cfg
}

// store is the custodian's keys behind the escrow key it has now: a
// directory of its own, the escrow key its key 0, sealed by its chip.
func (q *quorum) store(c *custodian) *sharekeys.Store {
	q.t.Helper()
	tag := escrow.KeyTag(c.escrow.PublicKey())
	if s, ok := c.stores[tag]; ok {
		return s
	}
	dir := q.t.TempDir()
	standing := filepath.Join(dir, "escrow.key")
	must(q.t, os.WriteFile(standing, escrow.PrivatePEM(c.escrow), 0o600))
	s, err := sharekeys.Open(filepath.Join(dir, "share-keys"), sharekeys.Sealing{Sealer: c.chip, Provider: tee.ProviderSimulated, Measurement: c.chip.Measurement()}, standing)
	must(q.t, err)
	if c.stores == nil {
		c.stores, c.dirs = map[string]*sharekeys.Store{}, map[string]string{}
	}
	c.stores[tag], c.dirs[tag] = s, dir
	return s
}

// prefixIDs hands out IDs no other custodian's generator gives.
type prefixIDs struct {
	prefix string
	seqIDs
}

func (p *prefixIDs) NewRequestID() (ids.RequestID, error) {
	return ids.RequestID(fmt.Sprintf("%s-req-%d", p.prefix, p.n.Add(1))), nil
}
func (p *prefixIDs) NewDecisionID() (ids.DecisionID, error) {
	return ids.DecisionID(fmt.Sprintf("%s-dec-%d", p.prefix, p.n.Add(1))), nil
}

// sentinel starts the primary's sentinel, dealing to the three custodians.
func (q *quorum) sentinel(ctx context.Context) <-chan sentinel.Result {
	q.t.Helper()
	pubs := make([]escrow.PublicKey, len(q.custodians))
	for i, c := range q.custodians {
		pubs[i] = c.escrow.PublicKey()
	}
	if q.dealTo > 0 {
		pubs = pubs[:q.dealTo]
	}
	cfg := sentinel.Config{
		Source: dirSource{q.state}, Outbox: q.outbox, Key: q.sentinelKey, Custody: sentineltest.SilentCustody(q.t, 2, pubs),
		Wires: []sentinel.Wire{&sentinel.PathWire{Path: q.canary}}, Interval: 20 * time.Millisecond, Settle: 40 * time.Millisecond,
		Clock: q.primaryClock,
	}
	if q.words != nil {
		custody, err := q.pol.SentinelCustody(q.verifiers)
		must(q.t, err)
		custody.Ask, custody.AskEvery = q.words, 5*time.Millisecond
		cfg.Custody = custody
	}
	if q.chip != nil {
		cfg.Attestor, cfg.AttestorKind = q.chip, tee.ProviderSimulated
	}
	s, err := sentinel.New(cfg)
	must(q.t, err)
	ctx, cancel := context.WithCancel(ctx)
	out := make(chan sentinel.Result, 1)
	done := make(chan struct{})
	q.t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		res, err := s.Run(ctx)
		if err != nil {
			q.t.Errorf("sentinel: %v", err)
		}
		out <- res
	}()
	return out
}

func (q *quorum) waitChain(n int) []sentinel.SealRecord {
	q.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		chain, _, err := sentinel.ReadChain(q.outbox, q.sentinelKey.Public())
		must(q.t, err)
		if len(chain) >= n {
			return chain
		}
		time.Sleep(10 * time.Millisecond)
	}
	q.t.Fatalf("the chain did not reach %d generations", n)
	return nil
}

// compromised runs the primary to two generations and then has an
// intruder touch the canary: the sentinel's last word names generation 1.
func (q *quorum) compromised() []sentinel.SealRecord {
	q.t.Helper()
	results := q.sentinel(context.Background())
	q.waitChain(1)
	writeModel(q.t, q.state, "weights v2", 1.5, -2)
	chain := q.waitChain(2)
	must(q.t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised || res.Last == nil || res.Last.Generation != 1 {
		q.t.Fatalf("sentinel %+v", res)
	}
	return chain
}

// run has the custodians named fail over, each by its own watch and its
// own decision, at once; it returns their reports and errors in order.
func (q *quorum) run(wait time.Duration, which ...int) ([]Report, []error) {
	q.t.Helper()
	reports, errs := make([]Report, len(which)), make([]error, len(which))
	done := make(chan int, len(which))
	for n, i := range which {
		ex, err := q.executor(i, wait)
		must(q.t, err)
		go func(n int) {
			reports[n], errs[n] = ex.Run(context.Background())
			done <- n
		}(n)
	}
	for range which {
		<-done
	}
	return reports, errs
}

func (q *quorum) restored(kid string) string {
	q.t.Helper()
	b, err := os.ReadFile(filepath.Join(q.restores, kid, "adapter", "adapter_model.safetensors"))
	must(q.t, err)
	return string(b)
}

// The plan's acceptance, in one process: the primary is lost and a
// custodian with it; the two custodians that remain each decide by
// themselves and each release their own share; the standby assembles the
// key from the two, restores the last generation sealed before the
// intrusion, gates it and signs for it by naming both releases; each
// custodian confirms its own. No custodian held the key at any time.
func TestCustodians_TwoOfThreeFailOverWithACustodianLost(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	writeModel(t, q.state, "weights planted by the intruder", 9, 9)

	reports, errs := q.run(20*time.Second, 1, 3) // custodian two is lost with the primary
	for n, rep := range reports {
		must(t, errs[n])
		if rep.Status != StatusRestored || rep.Genome == nil || rep.Genome.Generation != 1 || rep.Genome.KeyID != chain[1].KeyID {
			t.Fatalf("custodian's report %+v", rep)
		}
		c := rep.Custody
		if c == nil || c.Threshold != 2 || c.Custodians != 3 || c.ShareUsed == nil || !*c.ShareUsed || c.Sharing != chain[1].Custody.Commitments.ID() {
			t.Fatalf("custody %+v", c)
		}
		if len(c.Releases) != 2 || c.Releases[0].Index != 1 || c.Releases[1].Index != 3 || c.Releases[0].Custodian != "custodian-1" || c.Releases[1].Custodian != "custodian-3" {
			t.Fatalf("the receipt's releases %+v", c.Releases)
		}
		if len(c.Released) != 1 || string(c.Released[0]) != chain[1].KeyID || len(c.Refused) != 0 {
			t.Fatalf("released %v, refused %v", c.Released, c.Refused)
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != receipt.GateExact || rep.Restore.TreeSHA256 != rep.Genome.TreeSHA256 {
			t.Fatalf("restore %+v", rep.Restore)
		}
	}
	if reports[0].Custody.Index != 1 || reports[1].Custody.Index != 3 {
		t.Fatalf("indices %d, %d", reports[0].Custody.Index, reports[1].Custody.Index)
	}
	if got := q.restored(chain[1].KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
	for _, i := range []int{1, 3} {
		want := []audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindCrossCloudHandshakeInitiated,
			audit_event.KindCrossCloudAttestationVerified, audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted}
		if got := q.custodians[i-1].audit.kinds(); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("custodian %d's audit log %v", i, got)
		}
		for _, e := range q.custodians[i-1].audit.Events() {
			if bytes.Contains(e.Payload, []byte("weights")) {
				t.Fatalf("custodian %d's log holds genome material", i)
			}
		}
	}
	// One policy serial performs one failover, for a custodian as for one authority.
	if _, err := q.executor(1, time.Second); err == nil || !strings.Contains(err.Error(), "already carried out a failover") {
		t.Fatalf("a second failover under the same serial: %v", err)
	}
}

// One custodian alone releases its share, and nothing comes of it: the
// standby holds one share, restores nothing and signs for nothing, and
// the custodian's run ends failed on its record.
func TestCustodians_OneAloneGivesNoKey(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	reports, errs := q.run(400*time.Millisecond, 2)
	if errs[0] == nil || reports[0].Status != StatusFailed || !strings.Contains(reports[0].Error, "custodian 2: no confirmed restore within 400ms") {
		t.Fatalf("report %+v, err %v", reports[0], errs[0])
	}
	if len(reports[0].Custody.Released) != 1 || string(reports[0].Custody.Released[0]) != chain[1].KeyID {
		t.Fatalf("released %v", reports[0].Custody.Released)
	}
	if entries, err := os.ReadDir(q.restores); err != nil || len(entries) != 0 {
		t.Fatalf("the standby restored %v (%v)", entries, err)
	}
	view, _ := q.receiver.CustodyView()
	if len(view.Keys) != 1 || view.Keys[0].State != "collecting" || len(view.Keys[0].Held) != 1 || view.Keys[0].Held[0].Index != 2 {
		t.Fatalf("the standby's view %+v", view)
	}
	got := q.custodians[1].audit.kinds()
	if got[0] != audit_event.KindFailoverDecided || got[len(got)-1] != audit_event.KindKeyReleaseAuthorized {
		t.Fatalf("audit %v", got)
	}
}

// With all three alive each releases its share; the key needs two. The
// third finds a receipt of the other two's releases, of the sharing its
// own share was of, and records the restore, saying its share was not
// needed.
func TestCustodians_ThreeAliveOneShareIsNotNeeded(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	reports, errs := q.run(20*time.Second, 1, 2, 3)
	used := 0
	for n, rep := range reports {
		must(t, errs[n])
		if rep.Status != StatusRestored || rep.Genome.KeyID != chain[1].KeyID || len(rep.Custody.Releases) != 2 {
			t.Fatalf("report %+v", rep)
		}
		if *rep.Custody.ShareUsed {
			used++
		}
	}
	if used != 2 {
		t.Fatalf("%d custodians' shares were used; a key is assembled from exactly two", used)
	}
	if entries, err := os.ReadDir(q.restores); err != nil || len(entries) != 2 { // the tree and its receipt
		t.Fatalf("restored %v (%v)", entries, err)
	}
}

// A custodian whose copy of the outbox has lost its oldest records, and a
// standby that is behind: the standby names a generation the custodian's
// copy no longer begins at. The custodian takes the records before its
// first from the standby, as it takes those after its last — each under
// the sentinel's key and named as its parent by the record that follows
// it in the custodian's own chain — and releases its share. The key it
// kept for that generation is of use.
func TestCustodians_ACopyThatLostItsOldestRecordsTakesThemFromTheStandby(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	results := q.sentinel(context.Background())
	q.waitChain(1)
	writeModel(t, q.state, "weights v2", 1.5, -2)
	chain := q.waitChain(2)
	deadline := time.Now().Add(10 * time.Second)
	for {
		h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
		if err == nil && h.Last != nil && h.Last.Generation == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no heartbeat that names generation 1: %+v, %v", h, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	<-results

	// Custodian three's copy is whole; custodian two's has lost the record
	// of generation 0. Neither holds a bundle.
	whole, cut := t.TempDir(), t.TempDir()
	copyOutbox(t, q.outbox, whole)
	copyOutbox(t, q.outbox, cut)
	must(t, os.Remove(filepath.Join(cut, sentinel.RecordName(0))))
	q.custodians[1].outbox, q.custodians[2].outbox = cut, whole
	// The standby is behind: generation 1's bundle has not reached it, and
	// generation 0 is the newest it holds whole.
	must(t, os.Remove(filepath.Join(q.outbox, chain[1].Bundle)))

	reports, errs := q.run(20*time.Second, 2, 3)
	for i, err := range errs {
		rep := reports[i]
		if err != nil || rep.Status != StatusRestored || rep.Genome.Generation != 0 || rep.Genome.KeyID != chain[0].KeyID || !*rep.Custody.ShareUsed {
			t.Fatalf("custodian %d: %+v custody %+v: %v", []int{2, 3}[i], rep, rep.Custody, err)
		}
	}
	if _, err := os.Stat(filepath.Join(cut, sentinel.RecordName(0))); err != nil {
		t.Fatalf("the copy that had lost generation 0's record did not take it in: %v", err)
	}
	if got := q.restored(chain[0].KeyID); got != "weights v1" {
		t.Fatalf("the standby restored %q", got)
	}
}

// A file of a custodian's copy that does not verify never was the
// sentinel's, and does not keep the sentinel's out: a seal record written
// over, or a shares file that is not the sharing its record commits to,
// gives way to the standby's, and the custodian releases its share. A
// record that verifies and differs is another matter — the sentinel
// writes a record once — and stays.
func TestCustodians_AFileThatDoesNotVerifyGivesWayToTheStandbys(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, copy string, gen0 sentinel.SealRecord){
		"a record written over": func(t *testing.T, copy string, _ sentinel.SealRecord) {
			must(t, os.WriteFile(filepath.Join(copy, sentinel.RecordName(0)), []byte(`{"schema":"vault-genome/seal-record/v2"}`), 0o644))
		},
		"a shares file that is not the record's sharing": func(t *testing.T, copy string, gen0 sentinel.SealRecord) {
			must(t, os.WriteFile(filepath.Join(copy, gen0.Custody.Shares), []byte("not a shares file"), 0o644))
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := newQuorum(t, 1.5, -2)
			results := q.sentinel(context.Background())
			chain := q.waitChain(1)
			deadline := time.Now().Add(10 * time.Second)
			for {
				h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
				if err == nil && h.Last != nil && h.Last.Generation == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("no heartbeat that names generation 0: %+v, %v", h, err)
				}
				time.Sleep(5 * time.Millisecond)
			}
			must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
			<-results
			whole, spoiled := t.TempDir(), t.TempDir()
			copyOutbox(t, q.outbox, whole)
			copyOutbox(t, q.outbox, spoiled)
			spoil(t, spoiled, chain[0])
			q.custodians[1].outbox, q.custodians[2].outbox = spoiled, whole
			reports, errs := q.run(20*time.Second, 2, 3)
			for i, err := range errs {
				rep := reports[i]
				if err != nil || rep.Status != StatusRestored || rep.Genome.KeyID != chain[0].KeyID || !*rep.Custody.ShareUsed {
					t.Fatalf("custodian %d: %+v custody %+v: %v", []int{2, 3}[i], rep, rep.Custody, err)
				}
			}
			for _, file := range []string{sentinel.RecordName(0), chain[0].Custody.Shares} {
				mine, err := os.ReadFile(filepath.Join(spoiled, file))
				must(t, err)
				theirs, err := os.ReadFile(filepath.Join(q.outbox, file))
				must(t, err)
				if !bytes.Equal(mine, theirs) {
					t.Fatalf("%s in the copy is not the sentinel's after the failover", file)
				}
			}
		})
	}
}

// A custodian whose copy of the outbox is a generation behind: the
// standby names the newer generation, the custodian takes the records it
// lacks from the standby, holds them to the sentinel's key as it holds
// its own, and releases its share of that generation. No bundle travels
// to it and it needs none.
func TestCustodians_ACopyThatIsBehindCatchesUpFromTheStandby(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	results := q.sentinel(context.Background())
	q.waitChain(1)
	// Custodian two's copy is taken now: generation 0 and the sentinel's
	// word of that moment — a heartbeat that names generation 0 as the
	// last — records only.
	deadline := time.Now().Add(10 * time.Second)
	for {
		h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
		if err == nil && h.Last != nil && h.Last.Generation == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no heartbeat that names generation 0: %+v, %v", h, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	behind := t.TempDir()
	for _, name := range []string{sentinel.RecordName(0), sentinel.SharesName(0), sentinel.HeartbeatFile} {
		raw, err := os.ReadFile(filepath.Join(q.outbox, name))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(behind, name), raw, 0o644))
	}
	q.custodians[1].outbox = behind
	writeModel(t, q.state, "weights v2", 1.5, -2)
	chain := q.waitChain(2)
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	<-results

	// Its trigger is the heartbeat it last saw going silent.
	ex2, err := q.executor(2, 20*time.Second)
	must(t, err)
	ex3, err := q.executor(3, 20*time.Second)
	must(t, err)
	reports := make(chan Report, 2)
	for _, ex := range []*Executor{ex2, ex3} {
		go func(ex *Executor) {
			rep, err := ex.Run(context.Background())
			if err != nil {
				t.Errorf("executor: %v", err)
			}
			reports <- rep
		}(ex)
	}
	for range 2 {
		rep := <-reports
		if rep.Status != StatusRestored || rep.Genome.Generation != 1 || rep.Genome.KeyID != chain[1].KeyID || !*rep.Custody.ShareUsed {
			t.Fatalf("report %+v custody %+v", rep, rep.Custody)
		}
		if rep.Custody.Index == 2 {
			if rep.Trigger.Kind != TriggerHeartbeatTimeout || rep.Trigger.ReportedLast.Generation != 0 {
				t.Fatalf("the trigger of the custodian that was behind %+v", rep.Trigger)
			}
			if rep.Genome.TreeSHA256 != "" || rep.Restore.TreeSHA256 == "" {
				t.Fatalf("a custodian without the bundle expects no tree and records the one restored: %+v / %+v", rep.Genome, rep.Restore)
			}
		}
	}
	for _, name := range []string{sentinel.RecordName(1), sentinel.SharesName(1)} {
		if _, err := os.Stat(filepath.Join(behind, name)); err != nil {
			t.Fatalf("the copy that was behind did not take in %s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(behind, chain[1].Bundle)); err == nil {
		t.Fatal("a bundle travelled to a custodian")
	}
	if got := q.restored(chain[1].KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
}

// Only a person stops it: a stop that has reached two of the three
// custodians stops every release, whatever the third does.
func TestCustodians_TheOperatorsStopAtTwoOfThreeStopsTheRelease(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.compromised()
	for _, i := range []int{1, 2} {
		q.custodians[i-1].stop = revocation.List{Serial: 2, StopAll: true, Reason: "incident review"}
	}
	reports, errs := q.run(400*time.Millisecond, 1, 2, 3)
	for n := range []int{0, 1} {
		if errs[n] == nil || reports[n].Status != StatusFailed || !strings.Contains(reports[n].Error, "operator stop") {
			t.Fatalf("custodian %d under the stop: %+v, %v", n+1, reports[n], errs[n])
		}
		got := q.custodians[n].audit.kinds()
		if got[len(got)-1] != audit_event.KindKeyReleaseDenied {
			t.Fatalf("custodian %d's audit %v", n+1, got)
		}
	}
	if errs[2] == nil || !strings.Contains(reports[2].Error, "no confirmed restore") {
		t.Fatalf("the custodian the stop did not reach: %+v, %v", reports[2], errs[2])
	}
	if entries, err := os.ReadDir(q.restores); err != nil || len(entries) != 0 {
		t.Fatalf("the standby restored %v (%v)", entries, err)
	}
}

// A custodian whose own share does not open releases nothing and puts
// the fault on its record; the other two still give the key.
func TestCustodians_AShareThatDoesNotCheckIsReportedAndTheOthersGiveTheKey(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	// Custodian two's copy of the newest shares holds an envelope that
	// its key does not open: another custodian's, under its name.
	spoiled := t.TempDir()
	entries, err := os.ReadDir(q.outbox)
	must(t, err)
	for _, e := range entries {
		if !sentinel.IsPublicFile(e.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(q.outbox, e.Name()))
		must(t, err)
		if e.Name() == sentinel.SharesName(1) {
			doc, err := escrow.ParseShares(raw)
			must(t, err)
			doc.Shares[1].Ciphertext = doc.Shares[0].Ciphertext
			raw, err = doc.Marshal()
			must(t, err)
		}
		must(t, os.WriteFile(filepath.Join(spoiled, e.Name()), raw, 0o644))
	}
	q.custodians[1].outbox = spoiled

	reports, errs := q.run(2*time.Second, 1, 2, 3)
	for _, n := range []int{0, 2} {
		must(t, errs[n])
		if reports[n].Status != StatusRestored || !*reports[n].Custody.ShareUsed || reports[n].Genome.KeyID != chain[1].KeyID {
			t.Fatalf("report %+v", reports[n])
		}
	}
	if errs[1] == nil || reports[1].Status != StatusFailed || !strings.Contains(reports[1].Error, "does not vouch for key "+chain[1].KeyID) || len(reports[1].Custody.Released) != 0 {
		t.Fatalf("the custodian with the spoiled share: %+v, %v", reports[1], errs[1])
	}
	kinds := q.custodians[1].audit.kinds()
	if fmt.Sprint(kinds) != fmt.Sprint([]audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindCrossCloudHandshakeInitiated,
		audit_event.KindCrossCloudAttestationVerified, audit_event.KindCustodyFault, audit_event.KindKeyReleaseDenied}) {
		t.Fatalf("its audit log %v: one handshake, the fault, the refusal, and it does not come again for the same key", kinds)
	}
	var fault custodyFaultPayload
	for _, e := range q.custodians[1].audit.Events() {
		if e.Kind == audit_event.KindCustodyFault {
			must(t, json.Unmarshal(e.Payload, &fault))
		}
	}
	if fault.Index != 2 || fault.Generation != 1 || string(fault.KeyID) != chain[1].KeyID || fault.Sharing != chain[1].Custody.Commitments.ID() || !strings.Contains(fault.Reason, "open share 2") {
		t.Fatalf("the fault on record %+v", fault)
	}
}

// What an executor is held to before it watches anything under a policy
// that names custodians.
func TestCustodians_WhoMayCarryOutACustodyPolicy(t *testing.T) {
	q := newQuorum(t)
	ex, err := q.executor(2, time.Second)
	must(t, err)
	if ex.me == nil || ex.me.Index != 2 {
		t.Fatalf("custodian two is wired as %+v", ex.me)
	}

	// An authority whose escrow key is none of the custodians'.
	stranger, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	mine := q.custodians[0].escrow
	q.custodians[0].escrow = stranger
	if _, err := q.executor(1, time.Second); err == nil || !strings.Contains(err.Error(), "names 3 custodians, and this authority's escrow key") {
		t.Fatalf("an authority that is no custodian: %v", err)
	}
	// A custodian's escrow key on an authority that signs under another's key.
	q.custodians[0].escrow = q.custodians[1].escrow
	if _, err := q.executor(1, time.Second); err == nil || !strings.Contains(err.Error(), `as custodian 2's, who signs under "custodian-2"; this authority signs under "custodian-1"`) {
		t.Fatalf("a custodian's escrow key under another's signing key: %v", err)
	}
	q.custodians[0].escrow = mine

	// Without a way to read the standby there is no knowing what it
	// assembles (custodian two's own keys and its own coordinator).
	c := q.custodians[1]
	if _, err := New(Config{Policy: q.pol, Outbox: c.outbox, Custodian: &CustodianKeys{Keys: q.store(c), Verifiers: q.verifiers}, Coordinator: ex.cfg.Coordinator, Audit: c.audit, Events: c.audit.Events,
		IDs: &seqIDs{}, Clock: shared_time.NewSystemClock(), Poll: time.Second, ConfirmWait: time.Second}); err == nil || !strings.Contains(err.Error(), "the standby is read as well as released to") {
		t.Fatalf("a custodian without a reader of the standby: %v", err)
	}

	// A policy that names the standby's own sentinel beside the custodians
	// is a custodian's to carry out as well: after the failover it records
	// the chain the standby continues (step 9a, custodian_continue_test.go).
	p := q.pol
	p.Schema, p.Signature = "", nil
	standbySentinel, _ := operatorKey(t)
	p.Standby.Sentinel = &StandbySentinel{PublicKey: standbySentinel.Bytes, Measurements: p.Standby.Measurements, AttestorPublicKey: standbySentinel.Bytes}
	q.pol, err = Sign(p, q.operator)
	must(t, err)
	ex, err = q.executor(2, time.Second)
	must(t, err)
	if ex.me == nil || ex.me.Index != 2 || !ex.cfg.Policy.ContinuesChain() {
		t.Fatalf("custodian two under a policy that names the standby's sentinel is wired as %+v", ex.me)
	}
	for _, c := range q.custodians {
		if n := len(c.audit.Events()); n != 0 {
			t.Fatalf("%d audit events: wiring an executor recorded something", n)
		}
	}
}
