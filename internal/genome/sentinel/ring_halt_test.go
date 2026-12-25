// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// ringLease is the lease of the rig's ring: the policy's default.
const ringLease = 20 * time.Second

// ringRig is the sentinel of turn 0 of a fleet's ring, on fleet server 1:
// its chip, the operator's key its stop lists are signed under, and three
// custodians, two of whose words give a key back.
type ringRig struct {
	*rig
	op   *crypto.SigningKey
	chip *tee.Simulated
	cs   []*testCustodian
	cfg  Config
	s    *Sentinel
}

func newRingRig(t *testing.T) *ringRig {
	t.Helper()
	r := newRig(t)
	op, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	chip, err := tee.NewSimulated([]byte("fleet-server-1-v1"), bytes.Repeat([]byte{0x31}, 32))
	must(t, err)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	cfg.Attestor, cfg.AttestorKind = chip, tee.ProviderSimulated
	c := cfg.Custody
	c.Turn, c.Operator, c.OperatorKey, c.Lease, c.Server, c.WordsBeforeFirstSeal = inTurn(0), op.Public(), "operator-1", ringLease, 1, 2
	c.Began = PolicyName{Serial: c.PolicySerial, SHA256: c.PolicySHA256}
	g := &ringRig{rig: r, op: op, chip: chip, cfg: cfg}
	for i, pub := range pubs {
		g.cs = append(g.cs, r.custodian(i+1, pub))
	}
	g.s, err = New(cfg)
	must(t, err)
	return g
}

// again starts the sentinel again in its outbox, as the daemon would.
func (g *ringRig) again() (*Sentinel, error) { return New(g.cfg) }

// list is a stop list of that serial, under the operator's key.
func (g *ringRig) list(serial uint64, stopAll bool, revoked ...string) *revocation.List {
	g.t.Helper()
	l := revocation.List{Serial: serial, IssuedAt: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC), StopAll: stopAll, Reason: "a drill", SigningKeyID: "operator-1"}
	if len(revoked) > 0 {
		l.RevokedMeasurements = map[string][]string{string(tee.ProviderSimulated): revoked}
	}
	signed, err := revocation.Sign(l, g.op)
	must(g.t, err)
	return &signed
}

// answer has custodians who say their words (says), and the sentinel ask
// them.
func (g *ringRig) answer(list *revocation.List, edit func(*Word), who ...int) {
	g.t.Helper()
	g.says(list, edit, who...)
	g.s.AskCustodians(g.t.Context())
}

// says has custodians who (1 to 3) say a word of turn 0 to the sentinel
// that answers its newest heartbeat, carrying list (none when nil). edit,
// when given, changes each word before it is said.
func (g *ringRig) says(list *revocation.List, edit func(*Word), who ...int) {
	g.t.Helper()
	newest := g.heartbeat().Nonce
	for _, i := range who {
		c := g.cs[i-1]
		w := c.word(g.s.ID(), g.held(), nil)
		w.Turn, w.Primary, w.Answers, w.Stop = inTurn(0), 1, newest, list
		if edit != nil {
			edit(&w)
		}
		g.book().put(c.endpoint(), c.said(w))
	}
}

// held is what each word says the custodian holds: every generation sealed.
func (g *ringRig) held() []HeldShare {
	chain, _, err := ReadChain(g.outbox, g.pub)
	must(g.t, err)
	return holds(chain...)
}

// tick ticks once, the clock a second on after it, and says how the run
// ended if it did.
func (g *ringRig) tick() (Result, bool) {
	g.t.Helper()
	res, done, err := g.s.tick()
	must(g.t, err)
	g.clock.advance(time.Second)
	return res, done
}

// ticks ticks n times.
func (g *ringRig) ticks(n int) {
	g.t.Helper()
	for range n {
		if _, done := g.tick(); done {
			g.t.Fatal("the run ended")
		}
	}
}

// sealed is the number of generations in the outbox.
func (g *ringRig) sealed() int {
	g.t.Helper()
	chain, _, err := ReadChain(g.outbox, g.pub)
	must(g.t, err)
	return len(chain)
}

// halted says why the sentinel's run is halted, "" while it goes on, and
// checks that its newest heartbeat says the same, and that the hand, which
// asks the sentinel, is told so. The hand may be told of a halt before the
// run comes to it (Halted).
func (g *ringRig) halted() string {
	g.t.Helper()
	h, run := g.heartbeat(), g.s.halt.Load()
	if run == nil {
		if h.Status != StatusWatching || h.Halt != nil {
			g.t.Fatalf("going on, and the heartbeat says %q, %+v", h.Status, h.Halt)
		}
		return ""
	}
	if h.Status != StatusStopped || h.Halt == nil || h.Halt.Reason != run.Reason {
		g.t.Fatalf("halted for %q, and the heartbeat says %q, %+v", run.Reason, h.Status, h.Halt)
	}
	if told, ok := g.s.Halted(); !ok || told != *run {
		g.t.Fatalf("halted for %q, and the hand is told %v, %+v", run.Reason, ok, told)
	}
	return run.Reason
}

// The sentinel of a ring seals only once it holds, from as many custodians
// as give a key back, words that answer a heartbeat it wrote within the
// lease (ADR 0045, decision 5): words that answer none, or a heartbeat
// written longer ago, count for nothing, and the hand is told so
// (WordsHeld).
func TestSentinel_OfARingGoesOnOnlyWhileItsCustodiansHearIt(t *testing.T) {
	g := newRingRig(t)
	g.ticks(1)
	g.answer(nil, func(w *Word) { w.Answers = nil }, 1, 2, 3)
	g.ticks(5)
	if n, held := g.s.WordsHeld(), g.s.wordsHeld(); n != 0 || held != 3 || g.sealed() != 0 || g.halted() != "" {
		t.Fatalf("words that answer no heartbeat: %d count of %d held, %d sealed", n, held, g.sealed())
	}
	g.answer(nil, func(w *Word) { w.Primary = 2 }, 1, 2, 3)
	g.ticks(1)
	if n, held := g.s.WordsHeld(), g.s.wordsHeld(); n != 0 || held != 3 || g.sealed() != 0 || g.halted() != "" {
		t.Fatalf("words that name another server the primary: %d count of %d held, %d sealed", n, held, g.sealed())
	}
	g.answer(nil, nil, 1)
	g.ticks(3)
	if n := g.s.WordsHeld(); n != 1 || g.sealed() != 0 {
		t.Fatalf("one custodian's word that answers a heartbeat: %d count, %d sealed", n, g.sealed())
	}
	g.answer(nil, nil, 2)
	if n := g.s.WordsHeld(); n != 2 {
		t.Fatalf("two words that answer heartbeats: %d count", n)
	}
	g.ticks(1)
	if g.sealed() != 1 || g.halted() != "" {
		t.Fatalf("heard by two custodians: %d sealed", g.sealed())
	}

	// The words keep counting while the heartbeats they name are within
	// the lease; then they count for nothing, and the sentinel halts.
	g.ticks(int(ringLease/time.Second) - 6)
	if g.halted() != "" {
		t.Fatal("halted within the lease")
	}
	g.ticks(4)
	if why := g.halted(); why != HaltNotHeard || g.s.WordsHeld() >= 2 {
		t.Fatalf("the lease past: halted for %q, %d words count", why, g.s.WordsHeld())
	}

	// Halted, it seals the state once it has settled — the model stopped —,
	// and nothing after.
	write(t, filepath.Join(g.state, "adapter.safetensors"), "weights v2")
	g.ticks(1)
	if g.sealed() != 1 {
		t.Fatal("a state not settled yet was sealed at the halt")
	}
	g.ticks(3)
	if g.sealed() != 2 {
		t.Fatalf("the state at the halt: %d sealed, want 2", g.sealed())
	}
	write(t, filepath.Join(g.state, "adapter.safetensors"), "weights v3")
	g.ticks(5)
	if g.sealed() != 2 || g.halted() != HaltNotHeard {
		t.Fatalf("halted, a later state: %d sealed", g.sealed())
	}

	// A word that answers a heartbeat written before the lease is no word
	// that counts, however late it comes.
	old := g.heartbeat().Nonce
	g.ticks(int(ringLease/time.Second) + 1)
	g.answer(nil, func(w *Word) { w.Answers = old }, 1, 2, 3)
	g.ticks(1)
	if g.halted() != HaltNotHeard {
		t.Fatal("words for a heartbeat of more than a lease ago lifted the halt")
	}

	// The words come again: it goes on, and seals what changed.
	g.answer(nil, nil, 1, 3)
	g.ticks(1)
	if g.halted() != "" {
		t.Fatal("the words came again, and the sentinel did not go on")
	}
	g.ticks(3)
	if g.sealed() != 3 {
		t.Fatalf("going on again: %d sealed, want 3", g.sealed())
	}
}

// The sentinel of a ring holds the operator's stop list a custodian's
// answer brings to the operator's key, keeps the one of the highest
// serial, and refuses a lower: under a list that stops everything, or
// revokes this server's measurement, it halts — sealing the state once, and
// nothing after —, and under a list of a higher serial that stops nothing
// it goes on (ADR 0045, decisions 3 and 4). Started again, it holds the
// list it kept, and no earlier one.
func TestSentinel_OfARingHaltsUnderTheOperatorsStopUntilItIsLifted(t *testing.T) {
	g := newRingRig(t)
	g.ticks(2) // the state settles: it is sealed as soon as the custodians hear the sentinel
	g.answer(g.list(1, false), nil, 1, 2, 3)
	g.ticks(1)
	if g.sealed() != 1 || g.s.StopSerial() != 1 || g.heartbeat().StopSerial != 1 {
		t.Fatalf("under a list that stops nothing: %d sealed, serial %d", g.sealed(), g.s.StopSerial())
	}

	// One custodian's word brings a list that stops everything; the words
	// of the others carry the list before it.
	write(t, filepath.Join(g.state, "adapter.safetensors"), "weights v2")
	g.answer(g.list(2, true), nil, 3)
	g.ticks(1)
	if why := g.halted(); why != HaltOperator || g.heartbeat().StopSerial != 2 {
		t.Fatalf("under a list that stops everything: %q, serial %d", why, g.heartbeat().StopSerial)
	}
	g.ticks(3)
	write(t, filepath.Join(g.state, "adapter.safetensors"), "weights v3")
	g.ticks(5)
	if g.sealed() != 2 {
		t.Fatalf("under the stop: %d sealed, want the state at the halt alone", g.sealed())
	}

	// What does not lift it: a list of a lower serial, another list of the
	// serial held, a list another key signed, a list the custodian changed.
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	forged, err := revocation.Sign(revocation.List{Serial: 9, IssuedAt: time.Now().UTC(), SigningKeyID: "operator-1"}, other)
	must(t, err)
	changed := *g.list(9, true)
	changed.StopAll = false
	for name, l := range map[string]*revocation.List{
		"a lower serial":                     g.list(1, false),
		"another list of the serial":         g.list(2, false),
		"a list another key signed":          &forged,
		"a list changed after it was signed": &changed,
	} {
		g.answer(l, nil, 1, 2, 3)
		g.ticks(1)
		if g.halted() != HaltOperator || g.s.StopSerial() != 2 {
			t.Fatalf("%s: halted for %q, serial %d", name, g.halted(), g.s.StopSerial())
		}
	}

	// A list of a higher serial that stops nothing lifts it: the same turn,
	// from the state sealed, and what changes from then on is sealed.
	g.answer(g.list(3, false), nil, 2)
	g.ticks(1)
	if g.halted() != "" || g.s.StopSerial() != 3 {
		t.Fatalf("the lift: halted for %q, serial %d", g.halted(), g.s.StopSerial())
	}
	g.ticks(3)
	if g.sealed() != 3 {
		t.Fatalf("after the lift: %d sealed, want 3", g.sealed())
	}

	// A list that revokes another server's measurement stops nothing here;
	// one that revokes this server's halts it.
	g.answer(g.list(4, false, strings.Repeat("ab", 32)), nil, 1, 2, 3)
	g.ticks(1)
	if g.halted() != "" {
		t.Fatal("a list that revokes another server halted this one")
	}
	g.answer(g.list(5, false, hex.EncodeToString(g.chip.Measurement())), nil, 1)
	g.ticks(1)
	if g.halted() != HaltOperator || g.s.StopSerial() != 5 {
		t.Fatalf("a list that revokes this server's measurement: %q, serial %d", g.halted(), g.s.StopSerial())
	}

	// Started again, it holds the list it kept, and halts on it before any
	// word comes; it does not start on the list taken away, nor on an
	// earlier one put back, nor on one that does not verify.
	again, err := g.again()
	must(t, err)
	g.s = again
	g.ticks(1)
	if g.halted() != HaltOperator || g.s.StopSerial() != 5 {
		t.Fatalf("started again: %q, serial %d", g.halted(), g.s.StopSerial())
	}
	kept := filepath.Join(g.outbox, StopListFile)
	raw, err := os.ReadFile(kept)
	must(t, err)
	earlier, err := encode(*g.list(4, false))
	must(t, err)
	for name, tc := range map[string]struct {
		file []byte
		want string
	}{
		"the list taken away":         {nil, "holds no stop list"},
		"an earlier list put back":    {earlier, "a stop is not undone by putting an earlier list back"},
		"a list that does not verify": {[]byte(strings.Replace(string(raw), `"stop_all": false`, `"stop_all": true`, 1)), "does not verify under the operator's key"},
	} {
		if tc.file == nil {
			must(t, os.Remove(kept))
		} else {
			must(t, os.WriteFile(kept, tc.file, 0o644))
		}
		if _, err := g.again(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
	must(t, os.WriteFile(kept, raw, 0o644))
	if _, err := g.again(); err != nil {
		t.Fatalf("the list put back as it was: %v", err)
	}
}

// When as many custodians as give a key back are in a later turn, by their
// words — each held to its custodian's key and chip —, the ring moved on:
// the run ends, nothing more is sealed, and the last heartbeat says where
// the ring is. One custodian's word does not do it. The hand may say the
// same from another server's statement (StandDown); a turn before the
// sentinel's own is no move (ADR 0045, decision 6).
func TestSentinel_OfARingEndsWhenTheRingMovedOn(t *testing.T) {
	g := newRingRig(t)
	g.ticks(2)
	g.answer(nil, nil, 1, 2, 3)
	g.ticks(1)
	if g.sealed() != 1 {
		t.Fatal("not heard")
	}
	movedTo := func(turn uint64, primary uint32) func(*Word) {
		return func(w *Word) {
			w.Turn, w.Primary, w.Answers, w.Sentinel = inTurn(turn), primary, nil, KeyID(g.chipKey())
			w.Restored = &RestoredGeneration{Generation: 0, BundleSHA256: strings.Repeat("e1", 32)}
		}
	}
	later := movedTo(1, 2)
	// Custodian one is in turn 2 already, its primary fleet server 3.
	g.answer(nil, movedTo(2, 3), 1)
	g.ticks(1)
	if g.halted() != "" {
		t.Fatal("one custodian in a later turn ended the run")
	}
	// A word of a later turn its custodian did not sign is none.
	impostor := g.cs[2].key
	g.cs[2].key, _ = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	g.answer(nil, later, 3)
	g.cs[2].key = impostor
	g.ticks(1)
	if g.halted() != "" {
		t.Fatal("a word of a later turn under another key counted")
	}
	write(t, filepath.Join(g.state, "adapter.safetensors"), "weights v2")
	g.answer(nil, later, 2)
	res, done := g.tick()
	h := g.heartbeat()
	// Two custodians are in a later turn, one in turn 1 and one in turn 2:
	// the ring is in turn 1 at least, which both are in, on its primary.
	if !done || res.Outcome != OutcomeMoved || h.Status != StatusStopped || h.Halt == nil || h.Halt.Reason != HaltTurnMoved || h.Halt.Turn == nil || *h.Halt.Turn != 1 || h.Halt.Server != 2 || !h.Ended() {
		t.Fatalf("two custodians in turns 1 and 2: done %v, %+v; heartbeat %q, %+v", done, res, h.Status, h.Halt)
	}
	if g.sealed() != 1 {
		t.Fatalf("the ring moved on, and %d are sealed", g.sealed())
	}

	// The hand saw it in another server's statement.
	h2 := newRingRig(t)
	h2.ticks(1)
	h2.s.StandDown(RingPlace{Turn: 0, Server: 0})
	h2.ticks(1)
	if _, done := h2.tick(); done {
		t.Fatal("a stand-down to no server ended the run")
	}
	h2.s.StandDown(RingPlace{Turn: 0, Server: 1})
	res, done = h2.tick()
	if hb := h2.heartbeat(); !done || res.Outcome != OutcomeMoved || hb.Halt == nil || *hb.Halt.Turn != 0 || hb.Halt.Server != 1 {
		t.Fatalf("the hand saw turn 0 on server 1: done %v, %+v", done, hb.Halt)
	}
}

// chipKey is a sentinel key of another fleet server.
func (g *ringRig) chipKey() crypto.SuitePublicKey {
	g.t.Helper()
	k, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(g.t, err)
	return k.Public()
}

// The sentinel of a ring writes a heartbeat, and asks its custodians, at
// least four times a lease, and is given the operator's key, its ID and the
// lease; a sentinel of a policy that names no fleet is given none of them.
func TestSentinel_OfARingIsGivenTheOperatorsKeyTheLeaseAndItsPace(t *testing.T) {
	_, pubs := custodianKeys(t, 3)
	op, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	for name, tc := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"no operator's key":     {func(c *Config) { c.Custody.Operator = crypto.SuitePublicKey{} }, "the operator's key, its ID, the lease and the server's index required"},
		"no key ID":             {func(c *Config) { c.Custody.OperatorKey = "" }, "the operator's key, its ID, the lease and the server's index required"},
		"no lease":              {func(c *Config) { c.Custody.Lease = 0 }, "the operator's key, its ID, the lease and the server's index required"},
		"no server":             {func(c *Config) { c.Custody.Server = 0 }, "the operator's key, its ID, the lease and the server's index required"},
		"a heartbeat every 6 s": {func(c *Config) { c.Interval = 6 * time.Second }, "writes one at least four times a lease, every 5s at the most"},
		"asked every 6 s":       {func(c *Config) { c.Custody.AskEvery = 6 * time.Second }, "asks at least four times a lease, every 5s at the most"},
		"no fleet, and a lease": {func(c *Config) {
			c.Custody.Turn, c.Custody.Server, c.Custody.Began = nil, 0, PolicyName{}
			c.Custody.Operator, c.Custody.OperatorKey = crypto.SuitePublicKey{}, ""
		}, "is given none"},
		"no fleet, an operator's key": {func(c *Config) {
			c.Custody.Turn, c.Custody.Lease, c.Custody.Server, c.Custody.Began = nil, 0, 0, PolicyName{}
		}, "is given none"},
		"no fleet, a server": {func(c *Config) {
			c.Custody.Turn, c.Custody.Lease, c.Custody.Began = nil, 0, PolicyName{}
			c.Custody.Operator, c.Custody.OperatorKey = crypto.SuitePublicKey{}, ""
		}, "is given none"},
		"no fleet, the policy its ring began under": {func(c *Config) {
			c.Custody.Turn, c.Custody.Lease, c.Custody.Server = nil, 0, 0
			c.Custody.Operator, c.Custody.OperatorKey = crypto.SuitePublicKey{}, ""
		}, "are a fleet's: a sentinel of a policy that names no fleet is given none"},
	} {
		r := newRig(t)
		cfg := r.custody(2, pubs)
		c := cfg.Custody
		c.Turn, c.Operator, c.OperatorKey, c.Lease, c.Server, c.WordsBeforeFirstSeal = inTurn(0), op.Public(), "operator-1", ringLease, 1, 2
		c.Began = PolicyName{Serial: c.PolicySerial, SHA256: c.PolicySHA256}
		tc.edit(&cfg)
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
	if err := CheckPace(5*time.Second, 0, ringLease); err != nil {
		t.Fatalf("a heartbeat and an asking every 5 s under a lease of 20 s: %v", err)
	}
}

// A word of a later turn is held to everything a word is held to but the
// sentinel it is given to and the generation it names restored: under the
// policy, the custodian's by its key and chip (ParseMovedWord).
func TestParseMovedWord(t *testing.T) {
	r := newWordRig(t)
	c := r.check
	c.Turn = inTurn(1)
	moved := func(edit func(*Word)) []byte {
		w := r.word()
		w.Turn, w.Primary, w.Sentinel = inTurn(2), 3, "sentinel-"+strings.Repeat("cd", 8)
		w.Restored = &RestoredGeneration{Generation: 7, BundleSHA256: strings.Repeat("7a", 32)}
		if edit != nil {
			edit(&w)
		}
		return r.said(w)
	}
	got, err := ParseMovedWord(moved(nil), c)
	if err != nil || got != (RingPlace{Turn: 2, Server: 3}) {
		t.Fatalf("a word of turn 2: %+v, %v", got, err)
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"of the sentinel's own turn": {moved(func(w *Word) { w.Turn = inTurn(1) }), "a later turn than turn 1"},
		"of an earlier turn":         {moved(func(w *Word) { w.Turn = inTurn(0) }), "a later turn than turn 1"},
		"under another policy":       {moved(func(w *Word) { w.PolicySerial++ }), "a later turn than turn 1 under serial"},
		"of another custodian":       {moved(func(w *Word) { w.Index = 3 }), "it was asked of custodian 2"},
	} {
		if _, err := ParseMovedWord(tc.raw, c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
	tampered := strings.Replace(string(moved(nil)), `"primary": 3`, `"primary": 2`, 1)
	if _, err := ParseMovedWord([]byte(tampered), c); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("a word of a later turn changed after it was signed: %v", err)
	}
	none := c
	none.Turn = nil
	if _, err := ParseMovedWord(moved(nil), none); err == nil {
		t.Fatal("a word of a later turn taken under a policy that names no fleet")
	}
}

// A sentinel of a ring that halted by itself runs on, and its tripwires
// are not armed again under it. Its process stopped, its last heartbeat
// says it stopped, names no halt and keeps the serial it holds, and they
// may be (ADR 0045; Heartbeat.Ended).
func TestSentinel_OfARingThatHaltedIsNotArmedAgainUnderIt(t *testing.T) {
	g := newRingRig(t)
	g.ticks(1)
	g.answer(g.list(2, true), nil, 1, 2, 3)
	g.ticks(1)
	if why := g.halted(); why != HaltOperator {
		t.Fatalf("under a list that stops everything: %q", why)
	}
	if h := g.heartbeat(); h.Ended() {
		t.Fatalf("a halted sentinel's heartbeat %+v says it ended", h.Halt)
	}
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	if _, err := Rearm(g.config(&PathWire{Path: canary})); err == nil || !strings.Contains(err.Error(), "says the sentinel halted (operator) and runs on") {
		t.Fatalf("rearmed under a sentinel that halted and runs on: %v", err)
	}
	must(t, g.s.heartbeat(StatusStopped))
	if h := g.heartbeat(); h.Status != StatusStopped || h.Halt != nil || !h.Ended() || h.StopSerial != 2 {
		t.Fatalf("the last heartbeat of a halted sentinel whose process stopped: %q, %+v, serial %d", h.Status, h.Halt, h.StopSerial)
	}
	if _, err := Rearm(g.config(&PathWire{Path: canary})); err != nil {
		t.Fatalf("not rearmed once the sentinel stopped: %v", err)
	}
}

// A chip that stops vouching for the sentinel's heartbeats leaves them
// unwritten, and a word that answered one before still counts for no
// longer than the lease from that heartbeat: the sentinel that cannot be
// heard halts, its custodians not heard, and the hand is told that no word
// holds (ADR 0045, decision 5). A word counts by the time of the heartbeat
// it answers, and not by the heartbeats written since.
func TestSentinel_OfARingWhoseChipStopsVouchingHaltsWithinTheLease(t *testing.T) {
	g := newRingRig(t)
	g.ticks(2)
	g.answer(nil, nil, 1, 2, 3)
	g.ticks(1)
	if g.sealed() != 1 || g.s.WordsHeld() != 3 {
		t.Fatalf("heard: %d sealed, %d words count", g.sealed(), g.s.WordsHeld())
	}
	written := g.heartbeat().Seq
	g.s.cfg.Attestor = silentChip{g.chip}
	g.ticks(int(ringLease/time.Second) - 2)
	if _, halted := g.s.Halted(); halted || g.s.WordsHeld() != 3 {
		t.Fatal("halted within the lease of the last heartbeat answered")
	}
	g.ticks(3)
	if h, halted := g.s.Halted(); !halted || h.Reason != HaltNotHeard || g.s.WordsHeld() != 0 {
		t.Fatalf("the lease past with no heartbeat written: halted %v %+v, %d words count", halted, h, g.s.WordsHeld())
	}
	if seq := g.heartbeat().Seq; seq != written {
		t.Fatalf("heartbeat %d was written, its chip vouching for none after %d", seq, written)
	}
}

// silentChip is a chip that vouches for nothing.
type silentChip struct{ tee.Producer }

func (silentChip) Quote(tee.Nonce) (tee.Evidence, error) {
	return tee.Evidence{}, errors.New("the chip does not answer")
}
