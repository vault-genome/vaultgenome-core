// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	// reserve are the machines of the policy's reserve, in the operator's
	// order, when a test gave the policy one (withReserve).
	reserve []*custodian
	// dealing, when set, changes whom a sentinel started after it deals to:
	// the set a re-dealing left in force, in place of the policy's.
	dealing func(*sentinel.CustodyConfig)
	// lineages, when set, is where the sentinel asks a custodian how its set
	// came to be; where it is not, no custodian answers (lineageOf).
	lineages sentinel.LineageSource
	// beat, when set before the sentinel starts, is its interval — how often
	// it looks at the state and says its word in a heartbeat —; 20 ms when
	// not. Each heartbeat is written to disk and synced.
	beat time.Duration
	// verifiers verify the reports of the custodians' chips on their words.
	verifiers CustodianVerifiers
	// standbyNoCutoff has the standby count no cutoff of the policy's
	// quarantine, as one whose copy of the outbox holds no word of the
	// sentinel's does: it names the newest generation it holds whole.
	standbyNoCutoff atomic.Bool
	// chip, when set before the sentinel starts, is the primary's TEE:
	// every record carries its report.
	chip *tee.Simulated
	// down makes the standby answer nothing but 503; noReceipt makes it
	// answer that to whoever asks for a receipt, and to nobody else: a
	// standby that has the key and is not done restoring.
	down      atomic.Bool
	noReceipt atomic.Bool
	// refusalsLost is how many more of the custodians' refusals do not
	// reach the standby: it answers 503 to each, and counts nothing.
	refusalsLost atomic.Int64
	// answersLost is how many more of the standby's answers to a token do
	// not come back: it takes the token, and the connection ends.
	answersLost atomic.Int64
	// tokensLost is how many more of the custodians' tokens do not come to
	// the standby.
	tokensLost atomic.Int64
	// holdView, once set, has the standby hold a custodian's look at what
	// it is assembling until the drill's clock has been moved on, and say
	// on viewHeld that it holds one: the end of a decision then falls
	// between the custodian's look at its decision and its word to the
	// standby.
	holdView atomic.Bool
	viewHeld chan struct{}
	// answerLate, when not zero, is how long the standby's answer to a
	// custodian's handshake takes to reach the custodian after the
	// standby gave it. The standby counts what the custodian then gives
	// it from its answer, for what the decision had left when the
	// custodian gave it: its count so ends that much before the
	// custodian's decision does.
	answerLate atomic.Int64
	// wordsClosed, when not zero, is the HTTP status the standby answers
	// whoever asks it for a word of the sentinel's — the heartbeat or the
	// report of a compromise in its copy of the outbox — and for nothing
	// else; wordsAre, when set, is what it answers in their place.
	wordsClosed atomic.Int64
	wordsAre    atomic.Pointer[[]byte]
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
	// keystore is the standby's store of keys; routes is what it answers
	// at, and taking its receiver, which takes what the custodians release
	// (serve).
	keystore *keys.InMemoryStore
	routes   atomic.Pointer[http.ServeMux]
	taking   atomic.Pointer[crosscloud.Receiver]
	// came is the tokens that came to the standby whole, in the order they
	// came, and which of them it took: a release is on its custodian's
	// record before its token leaves, and the record does not say what
	// arrived (tookToken, tokensCame).
	came tokensTaken
	// clock is the custodians' clock and the standby's: the system's, and
	// ahead of it by what the drill has let pass.
	clock *drillClock
}

// tokensTaken keeps the IDs of the tokens that came to the standby whole:
// those it took, and those it refused; and how many are on their way in.
type tokensTaken struct {
	mu       sync.Mutex
	took     []string
	refused  []string
	inFlight atomic.Int64
}

// tookToken passes a token to the standby, and keeps its ID by what the
// standby did with it. A token whose request was cut off before its body
// was whole did not come.
func (q *quorum) tookToken(w http.ResponseWriter, r *http.Request) {
	q.came.inFlight.Add(1)
	defer q.came.inFlight.Add(-1)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "the token did not come whole", http.StatusBadRequest)
		return
	}
	if q.tokensLost.Add(-1) >= 0 {
		panic(http.ErrAbortHandler)
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var tok struct {
		TokenID string `json:"token_id"`
	}
	_ = json.Unmarshal(raw, &tok)
	lost := q.answersLost.Add(-1) >= 0
	if lost {
		w = httptest.NewRecorder()
	}
	took := &statusKept{ResponseWriter: w, status: http.StatusOK}
	q.routes.Load().ServeHTTP(took, r)
	q.came.mu.Lock()
	defer q.came.mu.Unlock()
	if took.status == http.StatusOK {
		q.came.took = append(q.came.took, tok.TokenID)
	} else {
		q.came.refused = append(q.came.refused, tok.TokenID)
	}
	if lost {
		panic(http.ErrAbortHandler)
	}
}

// tokensCame is the IDs of the tokens that came to the standby whole, once
// none is on its way in any more: those it took, in the order it took
// them, and those it refused.
func (q *quorum) tokensCame() (took, refused []string) {
	q.t.Helper()
	q.until("the standby's end of every token on its way in", func() bool { return q.came.inFlight.Load() == 0 })
	q.came.mu.Lock()
	defer q.came.mu.Unlock()
	return slices.Clone(q.came.took), slices.Clone(q.came.refused)
}

// statusKept passes a response on and keeps its status.
type statusKept struct {
	http.ResponseWriter
	status int
}

func (s *statusKept) WriteHeader(status int) {
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusKept) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// cameAsReleased holds what came to the standby to what the custodian's
// record says it released (newest first, as releasesOf gives it): the
// standby took every token that came to it whole, and those are the
// tokens of the record in its order — but for the newest release on the
// record, which a run cut off after the record and before the token left
// has, and the standby has not. It returns the token that came last.
func cameAsReleased(t *testing.T, rels []kms.AuthorizedRelease, took, refused []string) string {
	t.Helper()
	if len(refused) != 0 {
		t.Fatalf("the standby refused the tokens %v of those the custodian released", refused)
	}
	recorded := make([]string, len(rels))
	for i, r := range rels {
		recorded[len(rels)-1-i] = string(r.TokenID)
	}
	if len(recorded) == 0 || len(took) == 0 || (!slices.Equal(took, recorded) && !slices.Equal(took, recorded[:len(recorded)-1])) {
		t.Fatalf("the tokens the standby took, %v, are not those the custodian recorded, %v, nor all of them but the newest", took, recorded)
	}
	return took[len(took)-1]
}

// drillClock is the clock of a drill: the system's, moved forward by what
// the drill lets pass. The custodians and the standby read the same one,
// so the life of a decision passes for all of them at once, and no drill
// waits it out.
type drillClock struct{ ahead atomic.Int64 }

func (c *drillClock) Now() time.Time                  { return time.Now().Add(time.Duration(c.ahead.Load())) }
func (c *drillClock) Since(t time.Time) time.Duration { return c.Now().Sub(t) }
func (c *drillClock) pass(d time.Duration)            { c.ahead.Add(int64(d)) }

// pass lets that much time pass for the custodians and the standby.
func (q *quorum) pass(d time.Duration) { q.clock.pass(d) }

// until waits for what a drill is waiting on. What did not come is told
// with the end of every custodian's log, which says what each was doing.
func (q *quorum) until(what string, come func() bool) {
	q.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !come(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			for i, c := range q.custodians {
				q.t.Logf("custodian %d's log, to its end:\n%s", i+1, logEnd(c.log.String()))
			}
			if entries, err := os.ReadDir(q.restores); err == nil {
				var names []string
				for _, e := range entries {
					names = append(names, e.Name())
				}
				q.t.Logf("what the standby restored: %v", names)
			}
			q.t.Fatalf("%s did not come", what)
		}
	}
}

// logEnd is the end of a custodian's log, as a failure tells it.
func logEnd(log string) string {
	if len(log) > 4096 {
		return "…" + log[len(log)-4096:]
	}
	return log
}

// kindsIn are the kinds of the events, in their order.
func kindsIn(events []audit_event.AuditEvent) []audit_event.Kind {
	out := make([]audit_event.Kind, 0, len(events))
	for _, e := range events {
		out = append(out, e.Kind)
	}
	return out
}

// overtaken is what a custodian did while its decision was open: its acts
// less a release the decision's end overtook. A drill passes a decision's
// life at once, and a custodian may then be between a look at the standby
// that told it to come — with its first word, or again: a key it has not
// answered for, or a share or a refusal the standby lost before the end of
// its count (heldUntil) — and its word, which the coordinator refuses under
// a decision that has run out. Such a release is a handshake, its
// attestation and a denial that names no refusal and says the decision has
// run out: nothing is released or refused under it. Only those that stand
// just before the decision's close are taken out; one anywhere else stays,
// and fails the test that holds the acts. What the standby lets go at the
// end of its count brings no custodian again
// (TestCustodians_WhatTheStandbyLetsGoAtTheEndOfItsCountIsNotGivenAgain).
func overtaken(t *testing.T, acts []audit_event.AuditEvent) []audit_event.AuditEvent {
	t.Helper()
	n := len(acts)
	if n == 0 || acts[n-1].Kind != audit_event.KindFailoverNotCompleted {
		return acts
	}
	end := n - 1
	for end >= 3 && acts[end-3].Kind == audit_event.KindCrossCloudHandshakeInitiated &&
		acts[end-2].Kind == audit_event.KindCrossCloudAttestationVerified &&
		acts[end-1].Kind == audit_event.KindKeyReleaseDenied && ranOut(t, acts[end-1]) {
		end -= 3
	}
	return append(slices.Clone(acts[:end]), acts[n-1])
}

// ranOut says whether a denial is the coordinator's under a decision that
// has run out: it names no refusal, and says that the decision has run out.
func ranOut(t *testing.T, e audit_event.AuditEvent) bool {
	t.Helper()
	var d struct {
		Reason    string `json:"reason"`
		RefusalID string `json:"refusal_id"`
	}
	must(t, json.Unmarshal(e.Payload, &d))
	return d.RefusalID == "" && strings.Contains(d.Reason, "has run out")
}

// overtaken takes out a come-again the decision's end overtook — a
// handshake, its attestation and a denial under a decision that has run
// out, of a refusal or of a release — only where it stands: just before
// the close. A refusal that was counted, or a come-again anywhere else,
// stays.
func TestOvertaken_TakesOutOnlyWhatADecisionsEndOvertook(t *testing.T) {
	ev := func(kind audit_event.Kind, payload string) audit_event.AuditEvent {
		return audit_event.AuditEvent{Kind: kind, Payload: []byte(payload)}
	}
	decided, hs, av := ev(audit_event.KindFailoverDecided, "{}"), ev(audit_event.KindCrossCloudHandshakeInitiated, "{}"), ev(audit_event.KindCrossCloudAttestationVerified, "{}")
	fault, closed := ev(audit_event.KindCustodyFault, "{}"), ev(audit_event.KindFailoverNotCompleted, "{}")
	refused := ev(audit_event.KindKeyReleaseDenied, `{"reason":"custodian does not vouch for key k","refusal_id":"custodian-2-dec-2"}`)
	outRefusal := ev(audit_event.KindKeyReleaseDenied, `{"reason":"operational[resource_exhausted]: kms.CoordinateRestore: the decision has run out: key \"k\" is neither released nor refused under it"}`)
	outRelease := ev(audit_event.KindKeyReleaseDenied, `{"reason":"operational[resource_exhausted]: kms.CoordinateRestore: the decision this share would be released under has run out: no share is released under it"}`)
	open := []audit_event.AuditEvent{decided, hs, av, fault, refused}
	with := func(tail ...audit_event.AuditEvent) []audit_event.AuditEvent {
		return append(slices.Clone(open), tail...)
	}
	for name, c := range map[string]struct{ acts, want []audit_event.AuditEvent }{
		"nothing overtaken":                        {with(closed), with(closed)},
		"a refusal's come-again overtaken":         {with(hs, av, outRefusal, closed), with(closed)},
		"a release's come-again, twice":            {with(hs, av, outRelease, hs, av, outRelease, closed), with(closed)},
		"a come-again refused and counted":         {with(hs, av, refused, closed), with(hs, av, refused, closed)},
		"overtaken, and not just before the close": {with(hs, av, outRefusal, fault, closed), with(hs, av, outRefusal, fault, closed)},
		"no close": {with(hs, av, outRefusal), with(hs, av, outRefusal)},
	} {
		if got := overtaken(t, c.acts); fmt.Sprint(kindsIn(got)) != fmt.Sprint(kindsIn(c.want)) {
			t.Errorf("%s: %v, want %v", name, kindsIn(got), kindsIn(c.want))
		}
	}
}

// did reports whether custodian i's log holds a record of that kind.
func (q *quorum) did(i int, kind audit_event.Kind) bool { return kindsOf(q.custodians[i-1])[kind] > 0 }

// counts reports whether the standby counts custodian i's refusal of the
// generation whose key is kid. A refusal is on the custodian's record
// before it leaves for the standby, so the record does not say that it
// arrived: a drill that lets time pass waits for this, or the refusal is
// still on its way when the handshake it answers has run out.
func (q *quorum) counts(kid string, i int) bool {
	view, _ := q.receiver.CustodyView()
	for _, r := range view.Refused {
		if r.KeyID != kid {
			continue
		}
		for _, f := range r.Refusals {
			if f.Index == uint32(i) {
				return true
			}
		}
	}
	return false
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
	// made hands out this custodian's IDs: one generator for each prefix,
	// kept from one executor of the custodian to the next, as a host's
	// source of IDs gives none twice.
	made map[string]*prefixIDs
	// log is what this custodian's executors said in their log.
	log logged
}

// logged is a log a test reads while what writes it runs.
type logged struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logged) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (c *custodian) ids(prefix string) *prefixIDs {
	if c.made == nil {
		c.made = map[string]*prefixIDs{}
	}
	if c.made[prefix] == nil {
		c.made[prefix] = &prefixIDs{prefix: prefix}
	}
	return c.made[prefix]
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
	return newQuorumOf(t, 2, gateVals...)
}

// newQuorumOf is newQuorum with the number of shares, of the three
// custodians', that give the key.
func newQuorumOf(t *testing.T, threshold int, gateVals ...float32) *quorum {
	t.Helper()
	q := &quorum{t: t, state: t.TempDir(), outbox: filepath.Join(t.TempDir(), "outbox"), restores: t.TempDir(), clock: &drillClock{}, viewHeld: make(chan struct{}, 1)}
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
	custody := &Custody{Threshold: threshold}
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
		TEE: q.standby, Kind: tee.ProviderSimulated, Clock: q.clock, Rescan: 20 * time.Millisecond, Gate: gate, Logger: slog.New(slog.DiscardHandler),
		// The rule of the policy the rig stands under now: a test signs it
		// anew after the rig is made.
		Retention: func() sentinel.Retention {
			if q.standbyNoCutoff.Load() {
				return sentinel.Retention{}
			}
			return q.pol.Retention()
		},
		RefusedShares: func(kid ids.KeyID) []receipt.RefusedShare { return q.taking.Load().Refused(kid) },
		// The releases that came after the key was assembled, named in the
		// receipt as acp-bootstrap wires the standby.
		LateReleases: func(kid ids.KeyID) []receipt.Release { return q.taking.Load().Late(kid) }})
	must(t, err)
	q.rest, q.holder, q.keystore = rest, &holder{q: q}, keystore
	q.serve(resolver, &crosscloud.Custody{Threshold: threshold, Custodians: indices})
	q.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q.down.Load() || (q.noReceipt.Load() && strings.HasSuffix(r.URL.Path, "/receipt")) ||
			(strings.HasSuffix(r.URL.Path, "/refusal") && q.refusalsLost.Add(-1) >= 0) {
			http.Error(w, "the standby is not reachable", http.StatusServiceUnavailable)
			return
		}
		if name := r.URL.Query().Get("name"); strings.HasSuffix(r.URL.Path, "/outbox") && (name == sentinel.HeartbeatFile || name == sentinel.CompromiseFile) {
			if code := q.wordsClosed.Load(); code != 0 {
				http.Error(w, "nothing of the sentinel's words comes from the standby", int(code))
				return
			}
			if other := q.wordsAre.Load(); other != nil {
				_, _ = w.Write(*other)
				return
			}
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/crosscloud/token" {
			q.tookToken(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/v1/crosscloud/custody") && q.holdView.Load() && q.clock.ahead.Load() == 0 {
			select {
			case q.viewHeld <- struct{}{}:
			default:
			}
			for held := time.Now(); q.clock.ahead.Load() == 0 && time.Since(held) < 30*time.Second; {
				time.Sleep(time.Millisecond)
			}
		}
		if late := time.Duration(q.answerLate.Load()); late > 0 && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v1/crosscloud/handshake") {
			answer := httptest.NewRecorder()
			q.routes.Load().ServeHTTP(answer, r)
			time.Sleep(late)
			for k, v := range answer.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(answer.Code)
			_, _ = w.Write(answer.Body.Bytes())
			return
		}
		q.routes.Load().ServeHTTP(w, r)
	}))
	t.Cleanup(q.srv.Close)
	beside(t, rest.Run)

	m := q.standby.Measurement()
	require := "EQUIVALENT"
	if gate == nil {
		require = ""
	}
	q.pol, err = Sign(Policy{
		Serial: 7, IssuedAt: time.Now().Add(-time.Minute).UTC(), NotAfter: time.Now().Add(time.Hour).UTC(),
		SentinelPublicKey: q.sentinelKey.Public().Bytes,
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

// serve has the standby take what the custodians release by a receiver
// over custody, and answer at its endpoint by that receiver and its
// restorer: the newest generation it holds whole, and its words.
func (q *quorum) serve(resolver custodianKeys, custody *crosscloud.Custody) {
	q.t.Helper()
	sentinelPub := q.sentinelKey.Public()
	custody.Assembling = func(setAside func(ids.KeyID) bool) (ids.KeyID, error) {
		return q.rest.Assembling(sentinelPub, setAside)
	}
	custody.Words = func() ([]kms.OutboxWord, error) { return q.rest.Words(sentinelPub) }
	receiver, err := crosscloud.NewReceiver(crosscloud.Config{SourceAuthorityKeys: resolver, LocalTEE: q.standby, Kind: tee.ProviderSimulated,
		Registrar: q.keystore, Clock: q.clock, OnDelivery: q.rest.Delivered, OnLate: q.rest.LateCame, Custody: custody})
	must(q.t, err)
	handler, err := crosscloud.NewHTTPHandler(crosscloud.HTTPHandlerConfig{Receiver: receiver, BearerToken: "drill-token", Logger: slog.New(slog.DiscardHandler)})
	must(q.t, err)
	mux := http.NewServeMux()
	for path, h := range handler.Routes() {
		mux.HandleFunc(path, h)
	}
	for path, h := range q.rest.Routes("drill-token") {
		mux.HandleFunc(path, h)
	}
	q.receiver = receiver
	q.taking.Store(receiver)
	q.routes.Store(mux)
}

// executor wires custodian i (from 1) as `sagvd failover` would on its
// host.
func (q *quorum) executor(i int) (*Executor, error) {
	return q.executorWith(i, nil)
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
func (q *quorum) executorWith(i int, edit func(*Config)) (*Executor, error) {
	return New(q.config(i, edit))
}

// config is custodian i's wiring as `sagvd failover` would make it on its
// host, with edit applied.
func (q *quorum) config(i int, edit func(*Config)) Config {
	return q.configOf(q.custodians[i-1], edit)
}

// configOf is config for a machine of the rig: a custodian, or a machine
// of the reserve.
func (q *quorum) configOf(c *custodian, edit func(*Config)) Config {
	registry, err := tee.NewRegistry([]tee.RegistrySpec{{Provider: tee.ProviderSimulated, Spec: tee.VerifierSpec{
		Provider: tee.ProviderSimulated, ExpectedMeasurement: q.standby.Measurement(), AttestorPubKey: q.standby.PublicKey()}}})
	must(q.t, err)
	allow, err := kms.NewAllowListPolicy("allow-v1", map[tee.Provider][][]byte{tee.ProviderSimulated: {q.standby.Measurement()[:]}})
	must(q.t, err)
	coord, err := kms.NewCoordinator(kms.Config{
		AuditChain: c.audit, Signer: c.signer, Verifiers: registry,
		Policy:      revocation.NewGate(NewGate(allow, q.pol), c.stop),
		Transport:   c.transport,
		IDGenerator: c.ids(string(c.kid)),
		NonceSource: func(n int) ([]byte, error) { b := make([]byte, n); _, err := rand.Read(b); return b, err },
		Clock:       q.clock, SigningKeyID: c.kid, Receipts: c.transport,
	})
	must(q.t, err)
	cfg := Config{
		Policy: q.pol, Outbox: c.outbox, Coordinator: coord, Audit: c.audit, Events: c.audit.read,
		IDs: c.ids(string(c.kid) + "-d"), Clock: q.clock, Poll: 20 * time.Millisecond,
		Standby: c.transport, Custodian: &CustodianKeys{Keys: q.store(c), Verifiers: q.verifiers},
		Log: slog.New(slog.NewTextHandler(&c.log, nil)),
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

// machineVerifiers verifies the TEE of every machine the rig's policy
// names, as it stands: its custodians and its reserve.
func (q *quorum) machineVerifiers() MachineVerifiers {
	q.t.Helper()
	machines, err := q.pol.MachineVerifiers(simulatedAnchor)
	must(q.t, err)
	return machines
}

// lineageOf is where a sentinel of the rig asks a custodian how its set
// came to be: the rig's way, or one where nobody answers. A sentinel is
// told of a set in force as acpctl starts it — with a way to ask and the
// policy to hold the answer to —, and asks only when a word names a
// re-dealing it does not know.
func (q *quorum) lineageOf() sentinel.LineageSource {
	if q.lineages != nil {
		return q.lineages
	}
	return noLineage{}
}

// noLineage is a way to the custodians' lineages where none answers.
type noLineage struct{}

func (noLineage) Lineage(context.Context, string) ([]byte, error) {
	return nil, errors.New("no custodian of this rig gives a lineage")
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
	beat := q.beat
	if beat == 0 {
		beat = 20 * time.Millisecond
	}
	silent := sentineltest.SilentCustody(q.t, 2, pubs)
	// It deals under the custodians' policy, as a sentinel the policy
	// configures does (Policy.SentinelCustody).
	silent.PolicySerial, silent.PolicySHA256 = q.pol.Serial, hex.EncodeToString(q.pol.Digest())
	cfg := sentinel.Config{
		Source: dirSource{q.state}, Outbox: q.outbox, Key: q.sentinelKey, Custody: silent,
		Wires: []sentinel.Wire{&sentinel.PathWire{Path: q.canary}}, Interval: beat, Settle: 2 * beat,
		Clock: q.primaryClock,
	}
	if q.words != nil {
		custody, err := q.pol.SentinelCustody(q.machineVerifiers())
		must(q.t, err)
		custody.Ask, custody.AskEvery, custody.Lineage = q.words, 5*time.Millisecond, q.lineageOf()
		// The sentinel seals what it finds as it starts, and asks the
		// custodians for their words in the same moment. A custodian whose
		// keeper has its word by then is one whose share of the first
		// generation the test means to go to the key of that word: the
		// sentinel waits for those words before it seals first, as an
		// operator's does (CustodyConfig.WordsBeforeFirstSeal). Without it
		// the first generation went to an escrow key of the policy whenever
		// the seal came before a word did: to the custodian asked last, on
		// a machine busy with the other packages' tests, in one run of many.
		if said, ok := q.words.(*keeperWords); ok {
			custody.WordsBeforeFirstSeal = said.said(custody.Custodians)
		}
		if q.dealing != nil {
			q.dealing(custody)
		}
		cfg.Custody = custody
	}
	if q.chip != nil {
		cfg.Attestor, cfg.AttestorKind = q.chip, tee.ProviderSimulated
	}
	// What the sentinel says goes to a buffer, and a test that fails
	// prints it once the sentinel has stopped, as the integration tests
	// print each daemon's output: a failure that turns on what the
	// sentinel did — a state sealed anew, a word not taken — is read from
	// it, a rare one too.
	said := &logged{}
	cfg.Log = slog.New(slog.NewTextHandler(said, nil))
	q.t.Cleanup(func() {
		if q.t.Failed() {
			q.t.Logf("---- the rig's sentinel said ----\n%s", said.String())
		}
	})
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
func (q *quorum) run(which ...int) ([]Report, []error) {
	q.t.Helper()
	return q.runThen(nil, which...)
}

// runThen is run with something the drill does while the custodians are
// at it: wait for what they do, and let the life of a decision pass.
func (q *quorum) runThen(then func(), which ...int) ([]Report, []error) {
	q.t.Helper()
	reports, errs := make([]Report, len(which)), make([]error, len(which))
	done := make(chan int, len(which))
	for n, i := range which {
		ex, err := q.executor(i)
		must(q.t, err)
		go func(n int) {
			reports[n], errs[n] = ex.Run(context.Background())
			done <- n
		}(n)
	}
	if then != nil {
		then()
	}
	for range which {
		<-done
	}
	return reports, errs
}

// life is how long a decision of the drill's policy is open.
func (q *quorum) life() time.Duration { return q.pol.Custody.DecisionLife() }

func (q *quorum) restored(kid string) string {
	q.t.Helper()
	b, err := os.ReadFile(filepath.Join(q.restores, kid, "adapter", "adapter_model.safetensors"))
	must(q.t, err)
	return string(b)
}

// A failover under custodians, in one process: the primary is lost and a
// custodian with it; the two custodians that remain each decide by
// themselves and each release their own share; the standby assembles the
// key from the two, restores the last generation sealed before the
// intrusion, gates it and signs for it by naming both releases; each
// custodian confirms its own. No custodian held the key at any time.
func TestCustodians_TwoOfThreeFailOverWithACustodianLost(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	writeModel(t, q.state, "weights planted by the intruder", 9, 9)

	reports, errs := q.run(1, 3) // custodian two is lost with the primary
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
		if got := q.custodians[i-1].audit.actKinds(); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("custodian %d's audit log %v", i, got)
		}
		for _, e := range q.custodians[i-1].audit.Events() {
			if bytes.Contains(e.Payload, []byte("weights")) {
				t.Fatalf("custodian %d's log holds genome material", i)
			}
		}
	}
	// One policy serial performs one failover, for a custodian as for one authority.
	if _, err := q.executor(1); err == nil || !strings.Contains(err.Error(), "already carried out a failover") {
		t.Fatalf("a second failover under the same serial: %v", err)
	}
}

// One custodian alone releases its share, and nothing comes of it: the
// standby holds one share, restores nothing and signs for nothing. The
// custodian's decision runs out its life and is closed on its record, and
// the standby is done with the share when the decision is: a second
// custodian that decides by itself afterwards gives no key either — two
// decisions that were not open at once are about two events. The policy
// is spent by none of this: both are custodians still, and when they
// decide together the two give the key (ADR 0042, decisions 5 and 6).
func TestCustodians_OneAloneGivesNoKeyAndIsStillACustodian(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	held := func() []uint32 {
		var out []uint32
		view, _ := q.receiver.CustodyView()
		for _, k := range view.Keys {
			if k.State != "collecting" {
				t.Fatalf("the standby's view %+v", view)
			}
			for _, h := range k.Held {
				out = append(out, h.Index)
			}
		}
		return out
	}
	alone := func(i int) Report {
		t.Helper()
		reports, errs := q.runThen(func() {
			q.until(fmt.Sprintf("custodian %d's release", i), func() bool { return len(held()) == 1 })
			if got := held(); got[0] != uint32(i) {
				t.Errorf("while custodian %d's decision is open the standby holds the shares of %v", i, got)
			}
			q.pass(q.life())
		}, i)
		want := fmt.Sprintf("custodian %d: no confirmed restore within 15m0s of the decision", i)
		if errs[0] != nil || reports[0].Status != StatusNotCompleted || !strings.Contains(reports[0].Error, want) {
			t.Fatalf("custodian %d alone: report %+v, err %v", i, reports[0], errs[0])
		}
		if len(reports[0].Custody.Released) != 1 || string(reports[0].Custody.Released[0]) != chain[1].KeyID {
			t.Fatalf("released %v", reports[0].Custody.Released)
		}
		if entries, err := os.ReadDir(q.restores); err != nil || len(entries) != 0 {
			t.Fatalf("the standby restored %v (%v)", entries, err)
		}
		if got := held(); len(got) != 0 {
			t.Fatalf("with custodian %d's decision closed the standby still holds the shares of %v", i, got)
		}
		return reports[0]
	}

	first := alone(2)
	c2 := q.custodians[1]
	acts := overtaken(t, c2.audit.acts())
	got := kindsIn(acts)
	if got[0] != audit_event.KindFailoverDecided || got[len(got)-2] != audit_event.KindKeyReleaseAuthorized || got[len(got)-1] != audit_event.KindFailoverNotCompleted {
		t.Fatalf("audit %v", c2.audit.actKinds())
	}
	var closed notCompletedPayload
	must(t, json.Unmarshal(acts[len(acts)-1].Payload, &closed))
	if closed.DecisionID != first.Decision.DecisionID || closed.Index != 2 || closed.PolicySerial != q.pol.Serial || closed.ClosedAt.Sub(closed.DecidedAt) < q.life() ||
		!strings.Contains(closed.Reason, "no confirmed restore within 15m0s") {
		t.Fatalf("the record that closes the decision: %+v", closed)
	}
	must(t, CheckNotSpent(q.pol, c2.audit.Events()))

	// Custodian three decides by itself when custodian two's decision is
	// closed: its share meets none at the standby.
	alone(3)
	must(t, CheckNotSpent(q.pol, q.custodians[2].audit.Events()))

	// The primary is still silent. Custodian two decides again, on what it
	// sees now, and this time custodian three decides with it.
	reports, errs := q.run(2, 3)
	for i, err := range errs {
		if err != nil || reports[i].Status != StatusRestored || reports[i].Genome.KeyID != chain[1].KeyID || !*reports[i].Custody.ShareUsed {
			t.Fatalf("custodian %d in the last act: %+v %v", []int{2, 3}[i], reports[i], err)
		}
	}
	if reports[0].Decision.DecisionID == first.Decision.DecisionID || reports[0].Custody.TakenUp {
		t.Fatalf("custodian two's second decision is its first: %+v", reports[0].Decision)
	}
	if got := q.restored(chain[1].KeyID); got != "weights v2" {
		t.Fatalf("restored %q", got)
	}
	kinds := kindsOf(c2)
	if kinds[audit_event.KindFailoverDecided] != 2 || kinds[audit_event.KindFailoverNotCompleted] != 1 || kinds[audit_event.KindKeyReleaseAuthorized] != 2 || kinds[audit_event.KindCrossCloudRestoreCompleted] != 1 {
		t.Fatalf("custodian two's log after its two decisions: %v", kinds)
	}
	if err := CheckNotSpent(q.pol, c2.audit.Events()); err == nil || !strings.Contains(err.Error(), "already carried out a failover") {
		t.Fatalf("a policy whose restore custodian two confirmed: %v", err)
	}
}

// With all three alive each releases its share; the key needs two. The
// third finds a receipt of the other two's releases, of the sharing its
// own share was of, and records the restore, saying its share was not
// needed.
func TestCustodians_ThreeAliveOneShareIsNotNeeded(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	reports, errs := q.run(1, 2, 3)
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

	reports, errs := q.run(2, 3)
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
			reports, errs := q.run(2, 3)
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
	ex2, err := q.executor(2)
	must(t, err)
	ex3, err := q.executor(3)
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
	// The third releases its share and waits for as long as its decision
	// is open. The life of a decision is let pass once the two under the
	// stop have refused too: a decision that runs out first is closed for
	// that, and not for the stop.
	reports, errs := q.runThen(func() {
		q.until("the release of the custodian the stop did not reach, and the refusals of the two it did", func() bool {
			return q.did(3, audit_event.KindKeyReleaseAuthorized) && q.did(1, audit_event.KindKeyReleaseDenied) && q.did(2, audit_event.KindKeyReleaseDenied)
		})
		q.pass(q.life())
	}, 1, 2, 3)
	for n := range []int{0, 1} {
		if errs[n] == nil || reports[n].Status != StatusFailed || !strings.Contains(reports[n].Error, "operator stop") {
			t.Fatalf("custodian %d under the stop: %+v, %v", n+1, reports[n], errs[n])
		}
		got := q.custodians[n].audit.kinds()
		if got[len(got)-1] != audit_event.KindKeyReleaseDenied {
			t.Fatalf("custodian %d's audit %v", n+1, got)
		}
	}
	if errs[2] != nil || reports[2].Status != StatusNotCompleted || !strings.Contains(reports[2].Error, "no confirmed restore") {
		t.Fatalf("the custodian the stop did not reach: %+v, %v", reports[2], errs[2])
	}
	if entries, err := os.ReadDir(q.restores); err != nil || len(entries) != 0 {
		t.Fatalf("the standby restored %v (%v)", entries, err)
	}
}

// A custodian that refused the generation, and whose look at the standby
// the end of its decision overtakes, sees the standby forget the key at the
// decision's end — its count of what it was given has ended — and does not
// come again: its decision closes on its refusal, and nothing more is on
// its record. The standby holds the custodian's look until the drill has
// passed the decision's life, so that the end falls there every time. It
// may also fall between the end of the standby's count and the end of the
// custodian's decision
// (TestCustodians_WhatTheStandbyLetsGoAtTheEndOfItsCountIsNotGivenAgain).
func TestCustodians_AStandbyThatForgetsAtTheDecisionsEndIsNotComeToAgain(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	q.spoiledCopy(2, 1)
	reports, errs := q.runThen(func() {
		q.until("the restore by the two whose shares check", func() bool {
			return q.did(1, audit_event.KindCrossCloudRestoreCompleted) && q.did(3, audit_event.KindCrossCloudRestoreCompleted) && q.counts(chain[1].KeyID, 2)
		})
		q.holdView.Store(true)
		<-q.viewHeld
		q.pass(q.life())
	}, 1, 2, 3)
	if errs[1] != nil || reports[1].Status != StatusNotCompleted || len(reports[1].Custody.Released) != 0 || !strings.Contains(reports[1].Error, "does not vouch for key") {
		t.Fatalf("the custodian with the spoiled share: %+v, %v", reports[1], errs[1])
	}
	if got := kindsIn(q.custodians[1].audit.acts()); fmt.Sprint(got) != fmt.Sprint([]audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindCrossCloudHandshakeInitiated,
		audit_event.KindCrossCloudAttestationVerified, audit_event.KindCustodyFault, audit_event.KindKeyReleaseDenied, audit_event.KindFailoverNotCompleted}) {
		t.Fatalf("its audit log %v: the decision, its one handshake, the fault, the refusal and the close; its log, to its end:\n%s", got, logEnd(q.custodians[1].log.String()))
	}
	refused, err := kms.RecordedRefusals(q.custodians[1].audit.Events())
	must(t, err)
	if len(refused) != 1 || string(refused[0].KeyID) != chain[1].KeyID {
		t.Fatalf("custodian two's refusals on its record: %+v", refused)
	}
}

// A custodian whose copy of the outbox holds another shares file than the
// one the sentinel's record names — its own envelope put out by another's,
// which whoever carries the copy can do — finds nothing against the
// sentinel by it (ADR 0042, decision 1). It takes the file the record
// names from the standby, puts it in its copy, and gives its share with
// the others: no fault and no refusal is on its record.
func TestCustodians_ACopyThatHoldsAnotherSharesFileIsMendedFromTheStandby(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	name := sentinel.SharesName(1)
	dealt := read(t, filepath.Join(q.outbox, name))
	copied := copyRecords(t, q.outbox)
	doc, err := escrow.ParseShares(dealt)
	must(t, err)
	doc.Shares[1].Ciphertext = doc.Shares[0].Ciphertext
	other, err := doc.Marshal()
	must(t, err)
	must(t, os.WriteFile(filepath.Join(copied, name), other, 0o644))
	q.custodians[1].outbox = copied

	reports, errs := q.runThen(func() {
		q.until("the restore, confirmed by all three", func() bool {
			return q.did(1, audit_event.KindCrossCloudRestoreCompleted) && q.did(2, audit_event.KindCrossCloudRestoreCompleted) && q.did(3, audit_event.KindCrossCloudRestoreCompleted)
		})
	}, 1, 2, 3)
	for n := range reports {
		must(t, errs[n])
		if reports[n].Status != StatusRestored || reports[n].Genome.KeyID != chain[1].KeyID || len(reports[n].Custody.Released) != 1 {
			t.Fatalf("custodian %d: report %+v", n+1, reports[n])
		}
	}
	kinds := q.custodians[1].audit.kinds()
	if slices.Contains(kinds, audit_event.KindCustodyFault) || slices.Contains(kinds, audit_event.KindKeyReleaseDenied) || !slices.Contains(kinds, audit_event.KindKeyReleaseAuthorized) {
		t.Fatalf("custodian two's audit log %v: a shares file its record does not name is no fault of the sentinel's, and no reason to refuse", kinds)
	}
	if log := q.custodians[1].log.String(); !strings.Contains(log, "held another shares file than the one its record names; the one it names came from the standby") ||
		!strings.Contains(log, sentinel.SharesDigest(other)) || !strings.Contains(log, chain[1].Custody.SharesSHA256) {
		t.Fatalf("custodian two does not say that its copy held another shares file, by both digests:\n%s", log)
	}
	if has := read(t, filepath.Join(copied, name)); !bytes.Equal(has, dealt) || sentinel.SharesDigest(has) != chain[1].Custody.SharesSHA256 {
		t.Fatal("custodian two's copy does not hold the shares file its record names")
	}
}

// A custodian whose own share does not open releases nothing and puts
// the fault on its record; the other two still give the key.
func TestCustodians_AShareThatDoesNotCheckIsReportedAndTheOthersGiveTheKey(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	// Custodian two's copy of the newest shares holds an envelope that
	// its key does not open — another custodian's, under its name —, as
	// the sentinel dealt it: the record in that copy names the file.
	q.spoiledCopy(2, 1)

	// The two whose shares check restore; the third has nothing to wait
	// for but the end of its decision.
	reports, errs := q.runThen(func() {
		q.until("the restore by the two whose shares check", func() bool {
			return q.did(1, audit_event.KindCrossCloudRestoreCompleted) && q.did(3, audit_event.KindCrossCloudRestoreCompleted) && q.counts(chain[1].KeyID, 2)
		})
		q.pass(q.life())
	}, 1, 2, 3)
	for _, n := range []int{0, 2} {
		must(t, errs[n])
		if reports[n].Status != StatusRestored || !*reports[n].Custody.ShareUsed || reports[n].Genome.KeyID != chain[1].KeyID {
			t.Fatalf("report %+v", reports[n])
		}
	}
	if errs[1] != nil || reports[1].Status != StatusNotCompleted || !strings.Contains(reports[1].Error, "does not vouch for key "+chain[1].KeyID) || len(reports[1].Custody.Released) != 0 {
		t.Fatalf("the custodian with the spoiled share: %+v, %v", reports[1], errs[1])
	}
	kinds := kindsIn(overtaken(t, q.custodians[1].audit.acts()))
	if fmt.Sprint(kinds) != fmt.Sprint([]audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindCrossCloudHandshakeInitiated,
		audit_event.KindCrossCloudAttestationVerified, audit_event.KindCustodyFault, audit_event.KindKeyReleaseDenied, audit_event.KindFailoverNotCompleted}) {
		t.Fatalf("its audit log %v: one handshake, the fault, the refusal — it does not come again for the same key while its decision is open — and the decision closed; its log, to its end:\n%s",
			q.custodians[1].audit.actKinds(), logEnd(q.custodians[1].log.String()))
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
	// What it found it told the standby, under its signature (decision 6).
	// One custodian's refusal does not send the standby back: the newest
	// generation was restored, and the receipt names no step back.
	refused, err := kms.RecordedRefusals(q.custodians[1].audit.Events())
	must(t, err)
	if len(refused) != 1 || string(refused[0].KeyID) != chain[1].KeyID || !strings.Contains(refused[0].Reason, "open share 2") {
		t.Fatalf("custodian two's refusal on its record: %+v", refused)
	}
	for _, n := range []int{0, 2} {
		if len(reports[n].Custody.SteppedBack) != 0 || reports[n].Genome.Generation != 1 {
			t.Fatalf("one custodian sent the standby back: %+v, generation %d", reports[n].Custody.SteppedBack, reports[n].Genome.Generation)
		}
	}
	signed, _, ok := q.rest.Receipt(chain[1].KeyID)
	if !ok {
		t.Fatal("no receipt")
	}
	rc, err := receipt.Parse(signed.Receipt)
	must(t, err)
	if len(rc.Custody.SteppedBack) != 0 {
		t.Fatalf("the receipt names a step back: %+v", rc.Custody.SteppedBack)
	}
}

// What an executor is held to before it watches anything under a policy
// that names custodians.
func TestCustodians_WhoMayCarryOutACustodyPolicy(t *testing.T) {
	q := newQuorum(t)
	ex, err := q.executor(2)
	must(t, err)
	if ex.me == nil || ex.me.Index != 2 {
		t.Fatalf("custodian two is wired as %+v", ex.me)
	}

	// An authority whose escrow key is none of the custodians'.
	stranger, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	mine := q.custodians[0].escrow
	q.custodians[0].escrow = stranger
	if _, err := q.executor(1); err == nil || !strings.Contains(err.Error(), "names 3 custodians, and this authority's escrow key") {
		t.Fatalf("an authority that is no custodian: %v", err)
	}
	// A custodian's escrow key on an authority that signs under another's key.
	q.custodians[0].escrow = q.custodians[1].escrow
	if _, err := q.executor(1); err == nil || !strings.Contains(err.Error(), `as custodian 2's, who signs under "custodian-2"; this authority signs under "custodian-1"`) {
		t.Fatalf("a custodian's escrow key under another's signing key: %v", err)
	}
	q.custodians[0].escrow = mine

	// Without a way to read the standby there is no knowing what it
	// assembles (custodian two's own keys and its own coordinator).
	c := q.custodians[1]
	if _, err := New(Config{Policy: q.pol, Outbox: c.outbox, Custodian: &CustodianKeys{Keys: q.store(c), Verifiers: q.verifiers}, Coordinator: ex.cfg.Coordinator, Audit: c.audit, Events: c.audit.read,
		IDs: &seqIDs{}, Clock: shared_time.NewSystemClock(), Poll: time.Second, ConfirmWait: time.Second}); err == nil || !strings.Contains(err.Error(), "the standby is read as well as released to") {
		t.Fatalf("a custodian without a reader of the standby: %v", err)
	}

	// A policy that names the standby's own sentinel beside the custodians
	// is a custodian's to carry out as well: after the failover it records
	// the chain the standby continues (custodian_continue_test.go).
	p := q.pol
	p.Schema, p.Signature = "", nil
	standbySentinel, _ := operatorKey(t)
	p.Standby.Sentinel = &StandbySentinel{PublicKey: standbySentinel.Bytes, Measurements: p.Standby.Measurements, AttestorPublicKey: standbySentinel.Bytes}
	q.pol, err = Sign(p, q.operator)
	must(t, err)
	ex, err = q.executor(2)
	must(t, err)
	if ex.me == nil || ex.me.Index != 2 || !ex.cfg.Policy.ContinuesChain() {
		t.Fatalf("custodian two under a policy that names the standby's sentinel is wired as %+v", ex.me)
	}
	for _, c := range q.custodians {
		if n := len(c.audit.acts()); n != 0 {
			t.Fatalf("%d audit events: wiring an executor recorded something but its start under the policy", n)
		}
	}
}
