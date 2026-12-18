// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

func inTurn(n uint64) *uint64 { return &n }

// hear has the rig's custodians who answer the newest heartbeat of s — the
// sentinel of a turn of a fleet's ring (leased) — with a word of its turn
// that names it the primary and holds the generations sealed, changed by
// edit when given, and s ask them: words that answer a heartbeat written
// within the lease are what a sentinel of a ring goes on under (ADR 0045,
// decision 5). A sentinel that has written no heartbeat ticks once first.
func (r *rig) hear(s *Sentinel, edit func(*Word), who ...int) {
	r.t.Helper()
	if s.seq == 0 {
		r.tickFor(s, 0)
	}
	newest := r.heartbeat().Nonce
	for _, i := range who {
		c := r.custodians[i]
		w := c.word(s.ID(), holds(r.chain()...), nil)
		w.Turn, w.Primary, w.Answers = s.cfg.Custody.Turn, s.cfg.Custody.Server, newest
		if edit != nil {
			edit(&w)
		}
		r.book().put(c.endpoint(), c.said(w))
	}
	s.AskCustodians(context.Background())
}

// leased gives the custody of a sentinel of a ring what such a sentinel
// stands on (ADR 0045): an operator's key — one of its own, which signs no
// list here —, the lease, of ringLease, and fleet server 1 to run on.
func leased(t *testing.T, c *CustodyConfig) {
	t.Helper()
	op, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	c.Operator, c.OperatorKey, c.Lease, c.Server = op.Public(), "operator-1", ringLease, 1
}

// Under a policy that names a fleet every record of the sentinel names the
// turn of the ring it belongs to (ADR 0044, decision 2): a seal record and
// a heartbeat beside the policy their custodians are under, a compromise
// report with that policy. The schema says whether a record names one, and
// a record says it in one way: a record that names no turn is what it was
// before a policy could name a fleet.
func TestRecordsOfARing_NameTheirTurn(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	pub, id := key.Public(), KeyID(key.Public())
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	digest, arming := strings.Repeat("ab", 32), strings.Repeat("c1", 32)

	// A seal record.
	plain, err := SignRecord(custodyRecord(t, id, now), key)
	must(t, err)
	if plain.Schema != SealSchemaV2 || plain.Turn() != nil {
		t.Fatalf("a record that names no turn is %q, of %+v", plain.Schema, plain.Turn())
	}
	if escrowed, err := SignRecord(goodRecord(id, now), key); err != nil || escrowed.Schema != SealSchema || escrowed.Turn() != nil {
		t.Fatalf("a record of a key escrowed to one authority is %q, of %+v: %v", escrowed.Schema, escrowed.Turn(), err)
	}
	for _, n := range []uint64{0, 3} {
		rec := custodyRecord(t, id, now)
		rec.Custody.Turn = inTurn(n)
		rec, err := SignRecord(rec, key)
		must(t, err)
		raw, err := encode(rec)
		must(t, err)
		back, err := ParseRecord(raw, pub)
		must(t, err)
		if got := back.Turn(); back.Schema != SealSchemaV3 || got == nil || *got != (RingTurn{PolicySerial: 7, PolicySHA256: digest, Turn: n}) {
			t.Fatalf("a record of turn %d is %q, of %+v", n, back.Schema, got)
		}
		as := back
		as.Schema = SealSchemaV2
		if err := verify(as, pub); err == nil || !strings.Contains(err.Error(), "says where its key went as") {
			t.Fatalf("a record of turn %d that says it is %q: %v", n, SealSchemaV2, err)
		}
		none, custody := back, *back.Custody
		custody.Turn, none.Custody = nil, &custody
		if err := verify(none, pub); err == nil || !strings.Contains(err.Error(), "says where its key went as") {
			t.Fatalf("a record that is %q and names no turn: %v", SealSchemaV3, err)
		}
	}

	// A heartbeat.
	one := uint64(1)
	beat := func(turn *uint64, arming string) Heartbeat {
		h := Heartbeat{Sentinel: id, Seq: 1, At: now, StartedAt: now, Status: StatusWatching, Arming: arming, Custody: &HeartbeatCustody{
			PolicySerial: 7, PolicySHA256: digest, Turn: turn, Holders: []Holder{
				{Index: 1, Custodian: "custodian-1", Word: 4, WordSHA256: strings.Repeat("4a", 32), Held: &one},
				{Index: 2, Custodian: "custodian-2"},
				{Index: 3, Custodian: "custodian-3"},
			}}}
		if turn != nil {
			h.Nonce = bytes.Repeat([]byte{0x5e}, HeartbeatNonceBytes)
		}
		return h
	}
	for name, tc := range map[string]struct {
		h      Heartbeat
		schema string
		turn   *RingTurn
	}{
		"its custodians, and no turn": {beat(nil, ""), HeartbeatSchemaV2, nil},
		"its arming, and no turn":     {beat(nil, arming), HeartbeatSchemaV3, nil},
		"turn 0":                      {beat(inTurn(0), arming), HeartbeatSchemaV4, &RingTurn{PolicySerial: 7, PolicySHA256: digest, Turn: 0}},
		"turn 2, and no arming":       {beat(inTurn(2), ""), HeartbeatSchemaV4, &RingTurn{PolicySerial: 7, PolicySHA256: digest, Turn: 2}},
	} {
		h, err := SignHeartbeat(tc.h, key)
		must(t, err)
		raw, err := encode(h)
		must(t, err)
		back, err := ParseHeartbeat(raw, pub)
		must(t, err)
		got := back.Turn()
		if back.Schema != tc.schema || (got == nil) != (tc.turn == nil) || (got != nil && *got != *tc.turn) {
			t.Fatalf("a heartbeat that names %s is %q, of %+v", name, back.Schema, got)
		}
		if tc.turn == nil {
			continue
		}
		as := back
		as.Schema = HeartbeatSchemaV3
		if err := verify(as, pub); err == nil || !strings.Contains(err.Error(), "says of its arming and its custodians as") {
			t.Fatalf("a heartbeat that names %s and says it is %q: %v", name, HeartbeatSchemaV3, err)
		}
		none, custody := back, *back.Custody
		custody.Turn, none.Custody = nil, &custody
		if err := verify(none, pub); err == nil || !strings.Contains(err.Error(), "says of its arming and its custodians as") {
			t.Fatalf("a heartbeat that is %q and names no turn: %v", HeartbeatSchemaV4, err)
		}
	}
	if bare, err := SignHeartbeat(Heartbeat{Sentinel: id, Seq: 1, At: now, StartedAt: now, Status: StatusWatching}, key); err != nil || bare.Schema != HeartbeatSchema || bare.Turn() != nil {
		t.Fatalf("a heartbeat of a sentinel with no custodians is %q, of %+v: %v", bare.Schema, bare.Turn(), err)
	}

	// A compromise report.
	report := func(ring *RingTurn, arming string) Compromise {
		return Compromise{Sentinel: id, DetectedAt: now, Tripped: []Trip{{Wire: "path", Target: "/etc/canary", Want: "a", Got: "missing"}}, Arming: arming, Ring: ring}
	}
	if c, err := SignCompromise(report(nil, arming), key); err != nil || c.Schema != CompromiseSchemaV2 || c.Turn() != nil {
		t.Fatalf("a report that names no turn is %q, of %+v: %v", c.Schema, c.Turn(), err)
	}
	if c, err := SignCompromise(report(nil, ""), key); err != nil || c.Schema != CompromiseSchema || c.Turn() != nil {
		t.Fatalf("a report that names neither its arming nor a turn is %q, of %+v: %v", c.Schema, c.Turn(), err)
	}
	for _, with := range []string{arming, ""} {
		ring := RingTurn{PolicySerial: 7, PolicySHA256: digest, Turn: 2}
		c, err := SignCompromise(report(&ring, with), key)
		must(t, err)
		raw, err := encode(c)
		must(t, err)
		back, err := ParseCompromise(raw, pub)
		must(t, err)
		if got := back.Turn(); back.Schema != CompromiseSchemaV3 || got == nil || *got != ring {
			t.Fatalf("a report of turn 2 is %q, of %+v", back.Schema, got)
		}
		as := back
		as.Schema = CompromiseSchemaV2
		if err := verify(as, pub); err == nil || !strings.Contains(err.Error(), "says of its arming and its turn as") {
			t.Fatalf("a report of turn 2 that says it is %q: %v", CompromiseSchemaV2, err)
		}
		none := back
		none.Ring = nil
		if err := verify(none, pub); err == nil || !strings.Contains(err.Error(), "says of its arming and its turn as") {
			t.Fatalf("a report that is %q and names no turn: %v", CompromiseSchemaV3, err)
		}
	}
	for name, ring := range map[string]RingTurn{
		"no policy":                     {PolicySerial: 0, PolicySHA256: digest, Turn: 2},
		"a policy by its serial alone":  {PolicySerial: 7, Turn: 2},
		"a policy by what is no digest": {PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 31) + "zz", Turn: 2},
	} {
		if _, err := SignCompromise(report(&ring, arming), key); err == nil || !strings.Contains(err.Error(), "names the turn of its ring under the operator's policy, by serial and digest") {
			t.Errorf("a report whose turn names %s: %v", name, err)
		}
	}
}

// A custodian's word names the turn it is given in, under a policy that
// names a fleet, and the sentinel takes a word of its own turn only (ADR
// 0044, decisions 2 and 5): not one of a turn before, which was given to
// the primary of that turn, and not one of a turn after. A word that
// names no turn is what it was, and is no word under a fleet; a word that
// names one is no word under a policy without. A word of a policy before
// this one, read beside a share already dealt, is held to no turn of this
// policy, as it is held to no digest of it.
func TestWord_NamesItsTurn(t *testing.T) {
	r := newWordRig(t)
	plain, _, err := ParseWord(r.said(r.word()), r.check)
	must(t, err)
	if plain.Schema != WordSchema || plain.Turn != nil {
		t.Fatalf("a word that names no turn is %q, of turn %v", plain.Schema, plain.Turn)
	}
	of := func(turn *uint64) []byte {
		w := r.word()
		w.Turn = turn
		if turn != nil {
			w.Primary = 1
		}
		return r.said(w)
	}
	in := func(turn *uint64) WordCheck {
		c := r.check
		c.Turn = turn
		return c
	}
	for _, n := range []uint64{0, 2} {
		got, _, err := ParseWord(of(inTurn(n)), in(inTurn(n)))
		must(t, err)
		if got.Schema != WordSchemaV2 || got.Turn == nil || *got.Turn != n {
			t.Fatalf("a word of turn %d is %q, of turn %v", n, got.Schema, got.Turn)
		}
	}
	for name, tc := range map[string]struct {
		word, check *uint64
		want        string
	}{
		"of the turn before":                  {inTurn(1), inTurn(2), "the word is of turn 1; this sentinel is the primary's of turn 2"},
		"of a turn after":                     {inTurn(3), inTurn(2), "the word is of turn 3; this sentinel is the primary's of turn 2"},
		"of turn 0, to the sentinel of 1":     {inTurn(0), inTurn(1), "the word is of turn 0; this sentinel is the primary's of turn 1"},
		"of no turn, under a fleet":           {nil, inTurn(0), "the word names no turn; this sentinel is the primary's of turn 0"},
		"of a turn, under a policy with none": {inTurn(0), nil, "the word is of turn 0; this sentinel deals under a policy that names no fleet"},
	} {
		if _, _, err := ParseWord(of(tc.word), in(tc.check)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("a word %s: %v; want %q", name, err, tc.want)
		}
	}

	// Beside a share already dealt: a word of a policy before is held to
	// its custodian, and to no turn of this policy; a word of this policy
	// is held to its turn there too.
	before := r.word()
	before.PolicySerial, before.PolicySHA256, before.Turn, before.Primary = r.check.PolicySerial-1, strings.Repeat("cd", 32), inTurn(5), 3
	beside := in(inTurn(0))
	beside.Earlier = true
	if _, _, err := ParseWord(r.said(before), beside); err != nil {
		t.Fatalf("a word of the policy before, beside a share: %v", err)
	}
	if _, _, err := ParseWord(of(inTurn(5)), beside); err == nil || !strings.Contains(err.Error(), "the word is of turn 5") {
		t.Fatalf("a word of this policy and another turn, beside a share: %v", err)
	}

	// A word says whether it names a turn in one way, the way its schema
	// names, and is signed as nothing else.
	w := r.word()
	w.Schema = WordSchemaV2
	if err := w.form(); err == nil || !strings.Contains(err.Error(), "says of its turn as") {
		t.Fatalf("a word that is %q and names no turn: %v", WordSchemaV2, err)
	}
	w.Schema, w.Turn = WordSchema, inTurn(1)
	if err := w.form(); err == nil || !strings.Contains(err.Error(), "says of its turn as") {
		t.Fatalf("a word of turn 1 that says it is %q: %v", WordSchema, err)
	}
	w.Schema = "vault-genome/custody-word/v3"
	if err := w.form(); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("a word of a schema this build does not read: %v", err)
	}
}

// A sentinel that is the primary's of a turn says the turn in everything
// it writes — each seal record, each heartbeat, the compromise report —
// and takes its custodians' words of that turn only.
func TestSentinel_OfATurnSaysItInEveryRecord(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	cfg := r.custody(2, pubs, &PathWire{Path: canary})
	cfg.Custody.Turn = inTurn(0)
	leased(t, cfg.Custody)
	s, err := New(cfg)
	must(t, err)
	if got := s.check(0, cfg.Custody.Custodians[0]).Turn; got == nil || *got != 0 {
		t.Fatalf("the sentinel of turn 0 holds a word to turn %v", got)
	}
	want := RingTurn{PolicySerial: testPolicySerial, PolicySHA256: testPolicySHA256, Turn: 0}
	r.hear(s, nil, 2, 3)
	gen0 := r.sealNext(s, "weights v2")
	if got := gen0.Turn(); gen0.Schema != SealSchemaV3 || got == nil || *got != want {
		t.Fatalf("generation 0 is %q, of %+v", gen0.Schema, got)
	}
	if h := r.heartbeat(); h.Schema != HeartbeatSchemaV4 || h.Turn() == nil || *h.Turn() != want || h.Arming != s.Arming() {
		t.Fatalf("the heartbeat is %q, of %+v", h.Schema, h.Turn())
	}

	// A word that names no turn, and a word of the next turn, are not
	// taken; a word of turn 0 is.
	c1 := r.custodians[1]
	said := func(turn *uint64) {
		t.Helper()
		w := c1.word(s.ID(), holds(gen0), nil)
		w.Turn = turn
		if turn != nil {
			w.Primary, w.Answers = 1, r.heartbeat().Nonce
		}
		r.book().put(c1.endpoint(), c1.said(w))
		s.AskCustodians(context.Background())
	}
	for _, turn := range []*uint64{nil, inTurn(1)} {
		said(turn)
		if _, err := os.Stat(filepath.Join(r.outbox, WordFile(1))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a word of turn %v was taken by the sentinel of turn 0: %v", turn, err)
		}
	}
	said(inTurn(0))
	if _, err := os.Stat(filepath.Join(r.outbox, WordFile(1))); err != nil {
		t.Fatalf("a word of turn 0 was not taken: %v", err)
	}
	gen1 := r.sealNext(s, "weights v3")
	if got := gen1.Turn(); got == nil || *got != want {
		t.Fatalf("generation 1 is of %+v", got)
	}
	if h := r.heartbeat(); h.Custody.Holders[0].Word != c1.seq || h.Custody.Holders[0].Held == nil || *h.Custody.Holders[0].Held != gen0.Generation {
		t.Fatalf("the heartbeat says of custodian 1: %+v", h.Custody.Holders[0])
	}

	// Started again in its outbox it is the sentinel of the same turn, and
	// takes up the word it took.
	again, err := New(cfg)
	must(t, err)
	if !again.custody.words[0].ok {
		t.Fatal("started again, the sentinel did not take up the word of its turn")
	}
	s = again

	// A tripwire fires: the report names the turn, and so does the
	// heartbeat that closes the outbox.
	write(t, canary, "touched")
	if res, done := r.tickFor(s, 0); !done || res.Outcome != OutcomeCompromised {
		t.Fatalf("the wire did not fire: %+v", res)
	}
	c, _, err := ReadCompromise(r.outbox, r.pub)
	must(t, err)
	if got := c.Turn(); c.Schema != CompromiseSchemaV3 || got == nil || *got != want {
		t.Fatalf("the report is %q, of %+v", c.Schema, got)
	}
	if h := r.heartbeat(); h.Status != StatusCompromised || h.Turn() == nil || *h.Turn() != want {
		t.Fatalf("the closing heartbeat is of %+v", h.Turn())
	}
}

// The sentinel of a turn above 0 is on the server the move of the turn
// before went to: it goes on from the generation restored there, and its
// records name its turn from the first.
func TestSentinel_OfALaterTurnGoesOnFromWhatWasRestored(t *testing.T) {
	prim := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := prim.custody(2, pubs)
	cfg.Custody.Turn = inTurn(0)
	leased(t, cfg.Custody)
	s, err := New(cfg)
	must(t, err)
	prim.hear(s, nil, 1, 2)
	prim.tickFor(s, 3*time.Second)
	if len(prim.chain()) != 1 {
		t.Fatalf("the primary's chain %+v", prim.chain())
	}
	parent, err := bundle.Identify(filepath.Join(prim.outbox, BundleName(0)))
	must(t, err)

	r := newRig(t)
	cfg = r.custody(2, pubs)
	cfg.Custody.Continues, cfg.Parent, cfg.Custody.Turn = true, &parent, inTurn(1)
	leased(t, cfg.Custody)
	s, err = New(cfg)
	must(t, err)
	check := s.check(0, cfg.Custody.Custodians[0])
	if check.Turn == nil || *check.Turn != 1 || check.Restored == nil || *check.Restored != (RestoredGeneration{Generation: 0, BundleSHA256: parent.SHA256}) {
		t.Fatalf("the sentinel of turn 1 holds a word to turn %v and to %+v", check.Turn, check.Restored)
	}
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights trained where the genome went")
	r.hear(s, func(w *Word) { w.Restored = check.Restored }, 1, 2)
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	if len(chain) != 1 || chain[0].Generation != 1 || chain[0].ParentBundleSHA256 != parent.SHA256 {
		t.Fatalf("the chain of turn 1: %+v", chain)
	}
	if got := chain[0].Turn(); got == nil || *got != (RingTurn{PolicySerial: testPolicySerial, PolicySHA256: testPolicySHA256, Turn: 1}) {
		t.Fatalf("the first record of turn 1 is of %+v", got)
	}
	// The hand's word that the ring went on in a turn before the
	// sentinel's own is no move (ADR 0045, decision 6).
	s.StandDown(RingPlace{Turn: 0, Server: 3})
	if res, done := r.tickFor(s, time.Second); done {
		t.Fatalf("a stand-down to turn 0 ended the run of the sentinel of turn 1: %+v", res)
	}

	// Under the operator's next policy the ring begins again at turn 0
	// where the sentinel is — in the outbox it has, which is of turn 1 of
	// the policy before — and the sentinel is the one the ring begins on.
	next := r.custody(2, pubs)
	next.Custody.PolicySerial, next.Custody.PolicySHA256, next.Custody.Turn = testPolicySerial+1, strings.Repeat("cd", 32), inTurn(0)
	leased(t, next.Custody)
	if _, err := New(next); err != nil {
		t.Fatalf("started under the next policy, at its turn 0, in the outbox of turn 1 of the policy before: %v", err)
	}
}

// A sentinel is started as the primary's of one turn, and an outbox is of
// one turn under one policy: the sentinel of turn 0 begins the chain or
// goes on in its own outbox, and the sentinel of a later turn goes on from
// a generation restored, in an outbox of its own — also when the ring
// comes back to a server it was on before. Under the operator's next
// policy the ring begins again at turn 0, where the sentinel is.
func TestNew_HoldsASentinelToItsTurn(t *testing.T) {
	_, pubs := custodianKeys(t, 3)
	ring := newRig(t)
	of := func(r *rig, turn *uint64, continues bool) Config {
		cfg := r.custody(2, pubs)
		cfg.Custody.Turn, cfg.Custody.Continues = turn, continues
		if turn != nil {
			leased(t, cfg.Custody)
		}
		return cfg
	}
	// What the configuration alone says.
	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"a turn above 0 that does not go on": {of(newRig(t), inTurn(1), false), "the sentinel of a turn above 0 goes on from the generation the move before it restored"},
		"turn 0 that goes on":                {of(newRig(t), inTurn(0), true), "the sentinel of turn 0 is where the ring begins: it goes on from no generation restored"},
	} {
		if _, err := New(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}

	// An outbox of turn 0.
	s, err := New(of(ring, inTurn(0), false))
	must(t, err)
	ring.hear(s, nil, 1, 2)
	ring.tickFor(s, 3*time.Second)
	if len(ring.chain()) != 1 {
		t.Fatalf("the chain of turn 0: %+v", ring.chain())
	}
	if _, err := New(of(ring, inTurn(0), false)); err != nil {
		t.Fatalf("started again as the sentinel of the same turn: %v", err)
	}
	later := of(ring, inTurn(2), true)
	if _, err := New(later); err == nil || !strings.Contains(err.Error(), "holds this sentinel's records of turn 0 under policy serial 7, and it is started as the primary's of turn 2") {
		t.Fatalf("started in the outbox of turn 0 as the sentinel of turn 2: %v", err)
	}
	if _, err := New(of(ring, nil, false)); err == nil || !strings.Contains(err.Error(), "holds this sentinel's records of turn 0 under policy serial 7, and it is started as the primary's of no turn") {
		t.Fatalf("started in the outbox of turn 0 as a sentinel of no turn: %v", err)
	}
	// Under the operator's next policy the ring begins at turn 0 again, in
	// the outbox the sentinel has.
	next := of(ring, inTurn(0), false)
	next.Custody.PolicySerial, next.Custody.PolicySHA256 = testPolicySerial+1, strings.Repeat("cd", 32)
	if _, err := New(next); err != nil {
		t.Fatalf("started under the next policy, at its turn 0: %v", err)
	}

	// An outbox that holds a heartbeat and no generation yet is of the turn
	// its heartbeat names.
	first := newRig(t)
	s, err = New(of(first, nil, false))
	must(t, err)
	first.tickFor(s, 0)
	if len(first.chain()) != 0 {
		t.Fatalf("one tick sealed %+v", first.chain())
	}
	if _, err := New(of(first, inTurn(0), false)); err == nil || !strings.Contains(err.Error(), "holds this sentinel's records of no turn under policy serial 7, and it is started as the primary's of turn 0") {
		t.Fatalf("started in an outbox whose heartbeat names no turn as the sentinel of turn 0: %v", err)
	}

	// An outbox of a sentinel that names no turn.
	none := newRig(t)
	s, err = New(of(none, nil, false))
	must(t, err)
	none.tickFor(s, 3*time.Second)
	if _, err := New(of(none, inTurn(0), false)); err == nil || !strings.Contains(err.Error(), "holds this sentinel's records of no turn under policy serial 7, and it is started as the primary's of turn 0") {
		t.Fatalf("started in the outbox of no turn as the sentinel of turn 0: %v", err)
	}
}
