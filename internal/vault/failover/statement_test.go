// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// asksAs is custodian i of the ring as one that asks the fleet's servers
// what they say of themselves, from its own place (machineAsks).
func (r *ring) asksAs(i int) StatementAsk {
	m := r.pol.Custody.Custodians[i-1]
	return r.machineAsks(r.custodians[i-1], m, m.Index)
}

// machineAsks is a machine of the set in force as one that asks the fleet's
// servers what they say of themselves: under its signing key, from the
// place it holds — a custodian's own, or the one a re-dealing gave a
// machine of the reserve —, with its own anchors, over its own transport.
func (r *ring) machineAsks(c *custodian, named Custodian, place uint32) StatementAsk {
	return StatementAsk{Policy: r.pol, Asker: sentinel.Asker{Custodian: named.SigningKeyID, Index: place}, Key: named.SigningKey(),
		Sign:    func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) },
		Anchors: simulatedAnchor, Via: c.transport, Clock: r.clock}
}

// serverAsks is fleet server i as one that asks another server of the
// fleet: under its sentinel's key.
func (r *ring) serverAsks(i uint32) StatementAsk {
	key := r.servers[i-1].key
	return StatementAsk{Policy: r.pol, Asker: sentinel.Asker{Server: i}, Key: key.Public(), Sign: key.Sign,
		Anchors: simulatedAnchor, Via: r.custodians[0].transport, Clock: r.clock}
}

// atWork starts the ring's first turn: the three keepers of turn 0, the
// primary's sentinel on the state, and its first generation sealed. It
// returns the keepers, the canary of the primary's sentinel, what that
// sentinel ends with, and the record of generation 0.
func (r *ring) atWork() (map[int]*Keeper, string, <-chan sentinel.Result, sentinel.SealRecord) {
	r.t.Helper()
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := map[int]*Keeper{}
	for i := 1; i <= 3; i++ {
		ks[i] = r.turnKeeper(i, 0, 1)
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, ks[i])
	}
	tend(r.t, ks[1], ks[2], ks[3])
	canary, results := r.primary(1, 0, r.state, "", words)
	r.heard(1, 0, ks)
	gen0 := r.sealed(1, 0, 0)
	tend(r.t, ks[1], ks[2], ks[3])
	return ks, canary, results, gen0
}

// A server of a fleet says of itself to those the policy names: a
// custodian, under its signing key, and another server of the fleet, under
// its sentinel's key. Each asks for itself, with a number of its own, and
// holds the statement to the server as the policy pins it: the generation
// the server holds whole and when it was sealed, the turn it knows, and
// what its machine has where the system says it. Each asker is answered at
// its own pace.
func TestStatementAsk_AFleetServerSaysOfItselfToThoseThePolicyNames(t *testing.T) {
	r := newRing(t)
	ctx := context.Background()
	_, _, _, gen0 := r.atWork()
	r.receives(2, 0, 1)
	r.receives(3, 0, 1)

	first := r.asksAs(1)
	before := r.clock.Now()
	got, err := first.Of(ctx, 2)
	must(t, err)
	s := got.Statement
	if s.Server != 2 || s.Sentinel != r.servers[1].id() || s.Asker != first.Asker || s.PolicySerial != r.pol.Serial || s.Turn != nil || s.StopSerial != nil ||
		!bytes.Equal(got.Measurement, r.servers[1].chip.Measurement()) || got.AskedAt.Before(before.UTC()) || got.Took < 0 || got.Took > time.Minute || len(got.Raw) == 0 {
		t.Fatalf("fleet server 2's statement to custodian 1: %+v, asked at %s, took %s, at %x", s, got.AskedAt, got.Took, got.Measurement)
	}
	// What it holds whole is the primary's generation, with the time the
	// sentinel's record says it was sealed.
	if s.Whole == nil || s.Whole.Generation != gen0.Generation || s.Whole.KeyID != gen0.KeyID || s.Whole.BundleSHA256 != gen0.BundleSHA256 || !s.Whole.SealedAt.Equal(gen0.SealedAt) {
		t.Fatalf("fleet server 2 says it holds %+v whole; the primary sealed %+v", s.Whole, gen0)
	}
	// What its machine has is read from the system, where this package
	// reads it: on Linux, and nowhere else is a number said.
	switch {
	case runtime.GOOS == "linux" && (s.Machine == nil || s.Machine.Validate() != nil || s.Machine.Processors == 0):
		t.Fatalf("on Linux the statement says of the machine: %+v", s.Machine)
	case runtime.GOOS != "linux" && s.Machine != nil:
		t.Fatalf("on %s the statement says of the machine: %+v", runtime.GOOS, s.Machine)
	}

	// Another server of the fleet asks, under its sentinel's key.
	third := r.serverAsks(3)
	fromThird, err := third.Of(ctx, 2)
	must(t, err)
	if fromThird.Statement.Asker != (sentinel.Asker{Server: 3}) || fromThird.Statement.Server != 2 || bytes.Equal(fromThird.Statement.Nonce, s.Nonce) {
		t.Fatalf("fleet server 2's statement to fleet server 3: %+v", fromThird.Statement)
	}
	// And the other way: server 3 answers server 2's question.
	if back, err := r.serverAsks(2).Of(ctx, 3); err != nil || back.Statement.Server != 3 || back.Statement.Sentinel != r.servers[2].id() {
		t.Fatalf("fleet server 3's statement to fleet server 2: %+v, %v", back.Statement, err)
	}

	// The same custodian again at once is not answered: one asker, one
	// statement in a second. Another custodian is, meanwhile; and the
	// first again when its second has passed, to a number of its own.
	if _, err := first.Of(ctx, 2); err == nil || !strings.Contains(err.Error(), "fleet server 2 gave no statement") || !strings.Contains(err.Error(), "one asker is answered once in 1s") {
		t.Fatalf("a second question at once: %v", err)
	}
	if _, err := r.asksAs(2).Of(ctx, 2); err != nil {
		t.Fatalf("another custodian's question meanwhile: %v", err)
	}
	r.pass(2 * time.Second)
	again, err := first.Of(ctx, 2)
	must(t, err)
	if bytes.Equal(again.Statement.Nonce, s.Nonce) || len(again.Statement.Nonce) != tee.NonceMinBytes {
		t.Fatalf("two questions carry the numbers %x and %x", s.Nonce, again.Statement.Nonce)
	}

	// Who is not answered, and what is not asked.
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	q := newQuorum(t)
	for name, tc := range map[string]struct {
		ask    func(*StatementAsk)
		server uint32
		want   string
	}{
		"a custodian's name under another key": {func(a *StatementAsk) { a.Key, a.Sign = stranger.Public(), stranger.Sign }, 3, "fleet server 3 gave no statement"},
		"a name the policy has not": {func(a *StatementAsk) {
			a.Asker, a.Key, a.Sign = sentinel.Asker{Custodian: "stranger", Index: 1}, stranger.Public(), stranger.Sign
		}, 3, "fleet server 3 gave no statement"},
		"a server the fleet has not asks": {func(a *StatementAsk) {
			a.Asker, a.Key, a.Sign = sentinel.Asker{Server: 9}, stranger.Public(), stranger.Sign
		}, 3, "fleet server 3 gave no statement"},
		"a server under another key": {func(a *StatementAsk) {
			a.Asker, a.Key, a.Sign = sentinel.Asker{Server: 2}, stranger.Public(), stranger.Sign
		}, 3, "fleet server 3 gave no statement"},
		"a server asks itself":                {func(a *StatementAsk) { *a = r.serverAsks(3) }, 3, "fleet server 3 does not ask itself"},
		"a server the fleet has not is asked": {func(*StatementAsk) {}, 9, "names no fleet server of index 9"},
		"a server that does not answer":       {func(*StatementAsk) {}, 1, "fleet server 1 gave no statement"},
		"a policy with no fleet":              {func(a *StatementAsk) { a.Policy = q.pol }, 3, "names no fleet: there is no server to ask"},
		"nothing to sign with":                {func(a *StatementAsk) { a.Sign = nil }, 3, "the asker's key to sign under, a way to the server, what verifies its report, and a clock"},
		"no way to the server":                {func(a *StatementAsk) { a.Via = nil }, 3, "the asker's key to sign under"},
		"nothing to verify with":              {func(a *StatementAsk) { a.Anchors = nil }, 3, "the asker's key to sign under"},
		"no clock":                            {func(a *StatementAsk) { a.Clock = nil }, 3, "the asker's key to sign under"},
		"no anchors for the server's kind":    {func(a *StatementAsk) { a.Anchors = func(tee.Provider) *tee.VerifierSpec { return nil } }, 3, "nothing was given to verify a simulated report with"},
		"no number to be had":                 {func(a *StatementAsk) { a.Nonce = func(int) ([]byte, error) { return nil, errors.New("no randomness") } }, 3, "the number of a question to fleet server 3: no randomness"},
		"a number too short":                  {func(a *StatementAsk) { a.Nonce = func(int) ([]byte, error) { return []byte("short"), nil } }, 3, "a question's number is"},
	} {
		ask := r.asksAs(3)
		tc.ask(&ask)
		if got, err := ask.Of(ctx, tc.server); err == nil || !strings.Contains(err.Error(), tc.want) || len(got.Raw) != 0 {
			t.Errorf("%s: %+v, %v; want %q", name, got.Statement, err, tc.want)
		}
	}
	// None of those the server refused used custodian 3's turn.
	if _, err := r.asksAs(3).Of(ctx, 3); err != nil {
		t.Fatalf("custodian 3's own question after them: %v", err)
	}
}

// The primary says it is the primary of its turn, and shows the words of
// as many custodians as give a key back that its sentinel went on with: a
// custodian and another server of the fleet take it so, each holding every
// word to its custodian as the policy pins it. The same words said of
// another turn show nothing, and the statement is not taken.
func TestStatementAsk_APrimaryShowsTheWordsItWentOnWith(t *testing.T) {
	r := newRing(t)
	ctx := context.Background()
	r.atWork()
	outbox := r.outboxOf(1, 0)
	heldWords := func() [][]byte {
		var out [][]byte
		for i := 1; i <= len(r.pol.Custody.Custodians); i++ {
			if raw, err := os.ReadFile(filepath.Join(outbox, sentinel.WordFile(uint32(i)))); err == nil {
				out = append(out, raw)
			}
		}
		return out
	}
	if n := len(heldWords()); n < r.pol.Custody.Threshold {
		t.Fatalf("the primary's sentinel holds %d words", n)
	}
	of := uint64(0)
	r.roles.Store(uint32(1), func() (sentinel.ServerRole, uint64, [][]byte) { return sentinel.RolePrimary, of, heldWords() })
	r.receivesAs(1, 1, 0, 1)
	for _, ask := range []StatementAsk{r.asksAs(2), r.serverAsks(3)} {
		got, err := ask.Of(ctx, 1)
		if err != nil || got.Statement.Role != sentinel.RolePrimary || got.Statement.Turn == nil || *got.Statement.Turn != 0 ||
			len(got.Statement.Words) != r.pol.Custody.Threshold {
			t.Fatalf("the primary's statement to %s: %+v, %v", ask.Asker, got.Statement, err)
		}
	}
	// Each word is held to the machine in its place in the set in force
	// the asker reads (StatementAsk.Set): read as the policy's own set, the
	// statement is taken; with another machine in place 1, the word
	// custodian 1 gave holds there no more, and the statement is not taken.
	verifiers, err := r.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	elsewhere := slices.Clone(r.pol.Custody.Custodians)
	elsewhere[0].SigningKeyID = "reserve-1"
	held := r.asksAs(2)
	held.Set = func() ([]Custodian, CustodianVerifiers) { return r.pol.Custody.Custodians, verifiers }
	r.pass(2 * time.Second)
	if _, err := held.Of(ctx, 1); err != nil {
		t.Fatalf("the primary's statement held to the policy's own set, read as the set in force: %v", err)
	}
	held.Set = func() ([]Custodian, CustodianVerifiers) { return elsewhere, verifiers }
	r.pass(2 * time.Second)
	if got, err := held.Of(ctx, 1); err == nil || !strings.Contains(err.Error(), "word 1: ") {
		t.Fatalf("the primary's statement held to a set with another machine in place 1: %+v, %v", got.Statement, err)
	}
	// The same words, said to be of turn 1.
	of = 1
	r.pass(2 * time.Second)
	if got, err := r.asksAs(2).Of(ctx, 1); err == nil || !strings.Contains(err.Error(), "fleet server 1 says it is the primary of turn 1: word 1: ") {
		t.Fatalf("words of turn 0 said to be of turn 1: %+v, %v", got.Statement, err)
	}
}

// The turn a fleet server says is the latest a genome key was assembled on
// it in: none before a move has come to it, and the turn of the move once
// one has.
func TestStatementAsk_TheTurnAServerKnows(t *testing.T) {
	r := newRing(t)
	ctx := context.Background()
	_, canary, results, _ := r.atWork()
	r.receives(2, 0, 1)
	r.receives(3, 0, 1)
	for _, server := range []uint32{2, 3} {
		if got, err := r.asksAs(2).Of(ctx, server); err != nil || got.Statement.Turn != nil {
			t.Fatalf("fleet server %d before any move: turn %v, %v", server, got.Statement.Turn, err)
		}
	}
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of turn 0 ended %+v", res)
	}
	r.goes.Store(2)
	if _, released, genome := r.moved(ctx, 1, 3); len(released) != 2 || genome == nil {
		t.Fatalf("the move of turn 0 to fleet server 2: %+v, %+v", released, genome)
	}
	r.pass(2 * time.Second)
	moved, err := r.asksAs(2).Of(ctx, 2)
	must(t, err)
	if moved.Statement.Turn == nil || *moved.Statement.Turn != 0 {
		t.Fatalf("fleet server 2 after the move of turn 0 came to it says turn %v", moved.Statement.Turn)
	}
	if other, err := r.asksAs(2).Of(ctx, 3); err != nil || other.Statement.Turn != nil {
		t.Fatalf("fleet server 3, to which no move came, says turn %v: %v", other.Statement.Turn, err)
	}
	// Started again, it says the turn by the receipt of the restore it
	// keeps: no key assembled in this run, and the turn all the same.
	r.startedAgain(2)
	r.pass(2 * time.Second)
	again, err := r.asksAs(2).Of(ctx, 2)
	must(t, err)
	if again.Statement.Turn == nil || *again.Statement.Turn != 0 {
		t.Fatalf("fleet server 2, started again after the move of turn 0, says turn %v", again.Statement.Turn)
	}
}

// replays answers every question with the answer it was given to keep.
type replays struct {
	mu   sync.Mutex
	kept []byte
}

func (v *replays) FetchStatement(context.Context, string, []byte, int64) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.kept, nil
}

// elsewhere carries a question to another endpoint than the one asked for.
type elsewhere struct {
	inner    StatementAsker
	endpoint string
}

func (v elsewhere) FetchStatement(ctx context.Context, _ string, query []byte, limit int64) ([]byte, error) {
	return v.inner.FetchStatement(ctx, v.endpoint, query, limit)
}

// A statement is the server's own, to this question, or it is none. The
// fleet runs one image. Another machine of that image at the server's
// endpoint — here with the server's sentinel key in its hands — makes no
// statement of the server: its report is not the pinned chip's. An answer
// the server gave to an earlier question is no answer to this one; and a
// question carried to another server of the fleet is not answered there.
func TestStatementAsk_AnotherMachineOrAnotherAnswerIsNoStatement(t *testing.T) {
	r := newRingOf(t, func(uint32) string { return "one image for the whole fleet" })
	ctx := context.Background()
	r.atWork()
	r.receivesAs(2, 3, 0, 1)
	r.receives(3, 0, 1)

	ask := r.asksAs(1)
	if got, err := ask.Of(ctx, 2); err == nil || len(got.Raw) != 0 ||
		!strings.Contains(err.Error(), "what fleet server 2 answered is no statement of its own to this question") || !strings.Contains(err.Error(), "attestation does not verify") {
		t.Fatalf("the statement of another machine of the image, under the server's sentinel key: %+v, %v", got.Statement, err)
	}
	// The server's own chip at its endpoint: its statement holds.
	r.receives(2, 0, 1)
	own, err := ask.Of(ctx, 2)
	must(t, err)

	// That statement again, to the next question.
	replayed := ask
	replayed.Via = &replays{kept: own.Raw}
	if _, err := replayed.Of(ctx, 2); err == nil || !strings.Contains(err.Error(), "does not carry this question's number") {
		t.Fatalf("an earlier statement given to a later question: %v", err)
	}
	// Nothing at all in the place of a statement.
	replayed.Via = &replays{}
	if _, err := replayed.Of(ctx, 2); err == nil || !strings.Contains(err.Error(), "is no statement of its own to this question") {
		t.Fatalf("an empty answer: %v", err)
	}
	// The question for server 2 carried to server 3: it is not server 3's
	// to answer.
	carried := r.asksAs(2)
	carried.Via = elsewhere{inner: ask.Via, endpoint: r.pol.Fleet.Servers[2].Endpoint}
	if _, err := carried.Of(ctx, 2); err == nil || !strings.Contains(err.Error(), "fleet server 2 gave no statement") {
		t.Fatalf("a question to fleet server 2 carried to fleet server 3: %v", err)
	}
	// Server 3's own statement, to a question that was put to it, given as
	// server 2's.
	third, err := r.asksAs(3).Of(ctx, 3)
	must(t, err)
	swapped := r.asksAs(3)
	swapped.Via = &replays{kept: third.Raw}
	r.pass(2 * time.Second)
	if _, err := swapped.Of(ctx, 2); err == nil || !strings.Contains(err.Error(), "the statement is fleet server 3's; fleet server 2 was asked") {
		t.Fatalf("fleet server 3's statement in the place of fleet server 2's: %v", err)
	}
}

// The greatest index a server of a fleet has is one number in the policy
// and in the documents a server and those that ask it exchange.
func TestFleet_ItsLastIndexIsTheStatementsToo(t *testing.T) {
	if MaxFleetServers != sentinel.MaxFleetIndex {
		t.Fatalf("a fleet is at most %d servers; a statement names an index up to %d", MaxFleetServers, sentinel.MaxFleetIndex)
	}
}

// A custodian that released its share to a fleet server asks the server to
// give it up (ADR 0044, decision 5). The server, which has assembled no
// key with that share, erases it and says so in the
// statement that answers — to that custodian, under its chip and its
// sentinel's key —, and takes no share under that decision afterwards. A
// fleet server asks no server to give a share up.
func TestStatementAsk_AFleetServerGivesUpAShareAtItsCustodiansAsking(t *testing.T) {
	r := newRing(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	_, canary, results, gen0 := r.atWork()
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of fleet server 1 ended %+v", res)
	}
	r.receives(2, 0, 1)
	r.goes.Store(2)

	// Custodian 1 alone decides the move to server 2 and releases its
	// share: one share is no key, and the server holds it.
	ex, err := New(r.executorConfig(1))
	must(t, err)
	done := make(chan Report, 1)
	go func() {
		rep, _ := ex.Run(ctx)
		done <- rep
	}()
	taking := r.sites[1].taking.Load()
	held := func() int {
		n := 0
		view, _ := taking.CustodyView()
		for _, k := range view.Keys {
			n += len(k.Held)
		}
		return n
	}
	r.until("fleet server 2 to hold custodian 1's share", func() bool { return held() == 1 })
	pr, err := ReadProgress(r.pol, r.custodians[0].audit.Events())
	must(t, err)
	if pr.Open == nil || pr.Open.Server != 2 {
		t.Fatalf("custodian 1's open decision: %+v", pr.Open)
	}
	decision := pr.Open.DecisionID

	// What the server says it is assembling, to another custodian.
	seen, err := r.asksAs(2).Of(ctx, 2)
	must(t, err)
	if a := seen.Statement.Assembling; len(a) != 1 || a[0].Turn != 0 || a[0].KeyID != gen0.KeyID || len(a[0].Custodians) != 1 || a[0].Custodians[0] != 1 || a[0].Assembled ||
		len(seen.Statement.GaveUp) != 0 || seen.GaveUp(1, 0, decision) {
		t.Fatalf("what fleet server 2 says it holds of shares: %+v, gave up %+v", a, seen.Statement.GaveUp)
	}

	// Custodian 1 asks for its share to be given up.
	first := r.asksAs(1)
	given, err := first.GiveUp(ctx, 2, 0, decision)
	must(t, err)
	if !given.GaveUp(1, 0, decision) || given.GaveUp(1, 1, decision) || given.GaveUp(2, 0, decision) || given.GaveUp(1, 0, decision+"-another") ||
		len(given.Statement.Assembling) != 0 || given.Statement.Asker != first.Asker || !bytes.Equal(given.Measurement, r.servers[1].chip.Measurement()) {
		t.Fatalf("fleet server 2's statement to the custodian that asked its share to be given up: %+v", given.Statement)
	}
	if n := held(); n != 0 {
		t.Fatalf("fleet server 2 holds %d shares after it gave up the only one", n)
	}
	// The custodian goes on with its decision while it is open: a share
	// under it is not taken by that server any more.
	for range 3 {
		r.pass(time.Second)
		time.Sleep(50 * time.Millisecond)
		if n := held(); n != 0 {
			t.Fatalf("fleet server 2 took a share under the decision it gave the share of up: it holds %d", n)
		}
	}

	// A fleet server asks no server to give a share up.
	if _, err := r.serverAsks(3).GiveUp(ctx, 2, 0, decision); err == nil || !strings.Contains(err.Error(), "a share is given up at the asking of the custodian that released it, and of no one else") {
		t.Errorf("a fleet server asks a share to be given up: %v", err)
	}

	// The decision's life runs out with no restore: the turn is still to
	// be moved.
	r.pass(r.life())
	rep := <-done
	if rep.Status == StatusRestored {
		t.Fatalf("the move was carried out from a share that was given up: %+v", rep)
	}
}
