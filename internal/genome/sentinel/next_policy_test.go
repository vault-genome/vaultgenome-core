// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"slices"
	"strings"
	"testing"
)

// A chain of a turn has what its sentinel said in that turn under the policy
// it is counted under, under the one the ring began under, and under any the
// operator signed between the two; and nothing else (ADR 0044, decision 2).
func TestRingChain_HasWhatWasSaidInItsTurnForAsLongAsTheRingGoesRound(t *testing.T) {
	first, now, other := strings.Repeat("a1", 32), strings.Repeat("a9", 32), strings.Repeat("ee", 32)
	c := RingChain{Turn: 3, Began: PolicyName{Serial: 4, SHA256: first}, Policy: PolicyName{Serial: 9, SHA256: now}}
	for name, tc := range map[string]struct {
		named *RingTurn
		has   bool
	}{
		"under the policy in force":           {&RingTurn{PolicySerial: 9, PolicySHA256: now, Turn: 3}, true},
		"under the policy it began under":     {&RingTurn{PolicySerial: 4, PolicySHA256: first, Turn: 3}, true},
		"under one between the two":           {&RingTurn{PolicySerial: 6, PolicySHA256: other, Turn: 3}, true},
		"under another of the serial":         {&RingTurn{PolicySerial: 9, PolicySHA256: other, Turn: 3}, false},
		"under another of the first's serial": {&RingTurn{PolicySerial: 4, PolicySHA256: other, Turn: 3}, false},
		"from before the ring began":          {&RingTurn{PolicySerial: 3, PolicySHA256: other, Turn: 3}, false},
		"under a policy after it":             {&RingTurn{PolicySerial: 10, PolicySHA256: other, Turn: 3}, false},
		"in the turn before":                  {&RingTurn{PolicySerial: 9, PolicySHA256: now, Turn: 2}, false},
		"in the turn after":                   {&RingTurn{PolicySerial: 9, PolicySHA256: now, Turn: 4}, false},
		"in no turn":                          {nil, false},
	} {
		if got := c.Has(tc.named); got != tc.has {
			t.Errorf("what was said %s: %v, want %v", name, got, tc.has)
		}
	}
	// A record made under the policy in force names the turn so, and the
	// chain is kept in one place under every policy of the ring.
	if u := c.Under(); u != (RingTurn{PolicySerial: 9, PolicySHA256: now, Turn: 3}) || !c.Has(&u) {
		t.Errorf("a record under the policy in force names %+v", u)
	}
	began := RingChain{Turn: 3, Began: c.Began, Policy: c.Began}
	if got, want := c.Name("sentinel-ab"), "sentinel-ab-p4-t3"; got != want || began.Name("sentinel-ab") != want {
		t.Errorf("the chain is kept as %q, and was as %q; want %q", got, began.Name("sentinel-ab"), want)
	}
	if a, b := began.String(), c.String(); a != "turn 3 under policy serial 4" || b != "turn 3 under policy serial 9, of the ring that began under serial 4" {
		t.Errorf("a refusal names them %q and %q", a, b)
	}
}

// A chain is counted by the two policies the ring is known by, each by its
// serial and its digest, the first no later than the one in force.
func TestRingChain_NamesTwoPoliciesInFull(t *testing.T) {
	first, now := PolicyName{Serial: 4, SHA256: strings.Repeat("a1", 32)}, PolicyName{Serial: 9, SHA256: strings.Repeat("a9", 32)}
	for name, tc := range map[string]struct {
		c    RingChain
		want string // empty: it holds
	}{
		"of a ring that goes on":             {RingChain{Turn: 3, Began: first, Policy: now}, ""},
		"of one that began under the policy": {RingChain{Began: now, Policy: now}, ""},
		"under a policy of no serial":        {RingChain{Began: first, Policy: PolicyName{SHA256: now.SHA256}}, "its serial and its digest required"},
		"under a policy of no digest":        {RingChain{Began: first, Policy: PolicyName{Serial: 9}}, "its serial and its digest required"},
		"under one of a digest cut short":    {RingChain{Began: first, Policy: PolicyName{Serial: 9, SHA256: now.SHA256[:12]}}, "its serial and its digest required"},
		"begun under a policy of no serial":  {RingChain{Began: PolicyName{SHA256: first.SHA256}, Policy: now}, "the policy a ring began under is named by its serial and its digest"},
		"begun under a policy of no digest":  {RingChain{Began: PolicyName{Serial: 4}, Policy: now}, "the policy a ring began under is named by its serial and its digest"},
		"begun under a later policy":         {RingChain{Began: now, Policy: first}, "that began under serial 9, a later one"},
		"of two policies of one serial":      {RingChain{Began: PolicyName{Serial: 9, SHA256: first.SHA256}, Policy: now}, "one policy has one serial and one digest"},
		"of one policy under two serials":    {RingChain{Began: PolicyName{Serial: 4, SHA256: now.SHA256}, Policy: now}, "one policy has one serial and one digest"},
	} {
		if err := tc.c.Validate(); (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("a chain %s: %v; want %q", name, err, tc.want)
		}
	}
}

// What a sentinel is told of its ring holds together: a policy takes a ring up
// that began under itself or under one before it, and one policy has one
// serial and one digest.
func TestNew_HoldsWhatItIsToldOfTheRingTogether(t *testing.T) {
	_, pubs := custodianKeys(t, 3)
	other := strings.Repeat("cd", 32)
	for name, tc := range map[string]struct {
		edit func(*CustodyConfig)
		want string
	}{
		"no policy the ring began under":     {func(c *CustodyConfig) { c.Began = PolicyName{} }, "the policy a ring began under is named by its serial and its digest"},
		"one named by no digest":             {func(c *CustodyConfig) { c.Began = PolicyName{Serial: 6} }, "the policy a ring began under is named by its serial and its digest"},
		"a later one":                        {func(c *CustodyConfig) { c.Began = PolicyName{Serial: 8, SHA256: other} }, "a ring under policy serial 7 that began under serial 8, a later one"},
		"another of this serial":             {func(c *CustodyConfig) { c.Began = PolicyName{Serial: 7, SHA256: other} }, "one policy has one serial and one digest"},
		"this one under another serial":      {func(c *CustodyConfig) { c.Began = PolicyName{Serial: 6, SHA256: testPolicySHA256} }, "one policy has one serial and one digest"},
		"a ring that begins in a later turn": {func(c *CustodyConfig) { c.From, c.Turn = 2, inTurn(2) }, "a ring that begins with policy serial 7 begins in turn 0, and not in turn 2"},
		"a turn before the one it takes the ring up in": {func(c *CustodyConfig) {
			c.From, c.Turn, c.Began = 2, inTurn(1), PolicyName{Serial: 6, SHA256: other}
		}, "policy serial 7 takes the ring up in turn 2: it has no sentinel for turn 1"},
		"a turn, for a sentinel of no turn": {func(c *CustodyConfig) { c.From, c.Turn, c.Began = 2, nil, PolicyName{} }, "the turn a policy takes a ring up in, and the policy the ring began under, are a fleet's"},
		"a ring, for a sentinel of no turn": {func(c *CustodyConfig) { c.Turn = nil }, "the turn a policy takes a ring up in, and the policy the ring began under, are a fleet's"},
	} {
		cfg := newRig(t).custody(2, pubs)
		cfg.Custody.Turn = inTurn(0)
		leased(t, cfg.Custody)
		tc.edit(cfg.Custody)
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

// next is the rig's configuration under the operator's next policy, which goes
// on with the ring in its turn: of that serial, taken up in the turn the rig's
// sentinel is in.
func (g *ringRig) next(serial uint64, digest string) Config {
	cfg, custody := g.cfg, *g.cfg.Custody
	custody.Custodians = slices.Clone(custody.Custodians)
	custody.PolicySerial, custody.PolicySHA256 = serial, digest
	custody.From, custody.Continues = *custody.Turn, false
	cfg.Custody, cfg.Parent = &custody, nil
	return cfg
}

// Under the operator's next policy of a ring that goes round the sentinel of
// the turn the ring is in goes on in the outbox it has (ADR 0044, decision 2):
// its generations and its heartbeats are numbered on, each generation names
// the one before it, and each record the policy it was made under. It takes
// the words of the policy it was started under, and no other. A state that has
// not changed is not sealed anew for custodians that are the same machines.
func TestSentinel_GoesOnInItsOutboxUnderTheNextPolicy(t *testing.T) {
	g, from := newRingRigAfter(t)
	g.ticks(4)
	g.goesOn(from, nil, 1, 2, 3)
	g.ticks(3)
	if n := g.sealed(); n != 1 {
		t.Fatalf("turn 1 began with %d generations", n)
	}
	before, beats := g.chain()[0], g.heartbeat().Seq

	digest := strings.Repeat("cd", 32)
	was := g.s
	var err error
	g.cfg = g.next(testPolicySerial+1, digest)
	if g.s, err = New(g.cfg); err != nil {
		t.Fatalf("started under the next policy in the outbox of its turn: %v", err)
	}
	if g.s.ID() != was.ID() || g.s.restored != nil {
		t.Fatalf("the sentinel is %s (was %s), and goes on from a generation restored: %+v", g.s.ID(), was.ID(), g.s.restored)
	}
	if turn, words, ok := g.s.Went(); !ok || turn != 1 || len(words) != 0 {
		t.Fatalf("started under the next policy it has gone on: %v, in turn %d on %d words", ok, turn, len(words))
	}
	g.ticks(1)
	if h := g.heartbeat(); h.Seq <= beats || h.Turn() == nil || *h.Turn() != (RingTurn{PolicySerial: 8, PolicySHA256: digest, Turn: 1}) || h.Last == nil || h.Last.BundleSHA256 != before.BundleSHA256 {
		t.Fatalf("its first heartbeat under the next policy: %+v (the last before it had number %d)", h, beats)
	}

	// The words of the policy before are taken no more.
	g.goesOn(from, nil, 1, 2, 3)
	g.ticks(1)
	if n := g.s.WordsHeld(); n != 0 {
		t.Fatalf("%d words under the policy before are held under the next", n)
	}
	// Those of the next name no generation restored: the chain has gone on
	// since it was.
	word := func(w *Word) {
		w.Turn, w.Primary, w.PolicySerial, w.PolicySHA256 = inTurn(1), 2, 8, digest
	}
	g.answer(nil, word, 1, 2, 3)
	if n := g.s.WordsHeld(); n != 3 {
		t.Fatalf("%d words under the next policy are held", n)
	}
	if turn, words, ok := g.s.Went(); !ok || turn != 1 || len(words) != 2 {
		t.Fatalf("under the next policy it is the primary: %v, of turn %d on %d words", ok, turn, len(words))
	}

	// What stands still is not sealed anew, and what changes is the next
	// generation of the chain.
	for range 10 {
		g.answer(nil, word, 1, 2, 3)
		g.ticks(1)
	}
	if n := g.sealed(); n != 1 {
		t.Fatalf("a state that stands still: %d generations", n)
	}
	write(t, g.state+"/adapter.safetensors", "weights trained under the next policy")
	for range 6 {
		g.answer(nil, word, 1, 2, 3)
		g.ticks(1)
	}
	chain := g.chain()
	if len(chain) != 2 || chain[1].Generation != before.Generation+1 || chain[1].ParentBundleSHA256 != before.BundleSHA256 ||
		*chain[1].Turn() != (RingTurn{PolicySerial: 8, PolicySHA256: digest, Turn: 1}) {
		t.Fatalf("the chain under the next policy: %+v", chain)
	}
	// One chain, to whoever counts it under either policy — but nothing made
	// under the next is of it under the one before.
	now, then := *g.s.cfg.Custody.chain(), *was.cfg.Custody.chain()
	if !now.Has(chain[0].Turn()) || !now.Has(chain[1].Turn()) || !then.Has(chain[0].Turn()) || then.Has(chain[1].Turn()) || now.Name(g.s.ID()) != then.Name(g.s.ID()) {
		t.Fatalf("the chain counted under %s and under %s", now, then)
	}

	// And under the policy after that.
	g.cfg = g.next(testPolicySerial+5, strings.Repeat("ce", 32))
	if g.s, err = New(g.cfg); err != nil {
		t.Fatalf("started under a third policy of the ring: %v", err)
	}
}

// Where a policy goes on with a ring, its sentinel goes on where the ring is
// and nowhere else: in the outbox that holds the turn's chain, with the turn
// the policy says, of the ring it says.
func TestNew_UnderTheNextPolicyIsHeldToTheChainOfItsRing(t *testing.T) {
	g := newRingRig(t)
	g.ticks(1)
	g.answer(nil, nil, 1, 2, 3)
	g.ticks(4)
	if n := g.sealed(); n != 1 {
		t.Fatalf("the ring began with %d generations", n)
	}
	digest := strings.Repeat("cd", 32)
	outbox := func(edit func(*Config)) error {
		cfg := g.next(testPolicySerial+1, digest)
		edit(&cfg)
		_, err := New(cfg)
		return err
	}
	if err := outbox(func(*Config) {}); err != nil {
		t.Fatalf("in the outbox of its turn: %v", err)
	}
	empty := t.TempDir()
	for name, tc := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"in an empty outbox": {func(c *Config) { c.Outbox = empty }, "policy serial 8 goes on with the ring in turn 0, and " + empty + " holds no generation this sentinel sealed in that turn"},
		"as the primary of a turn the ring is not in": {func(c *Config) { c.Custody.Turn, c.Custody.From = inTurn(1), 1 },
			"records of turn 0 under policy serial 7 (abababababab…), and it is started as the primary's of turn 1 under policy serial 8, of the ring that began under serial 7"},
		"of a ring that began with it": {func(c *Config) { c.Custody.Began = PolicyName{Serial: 8, SHA256: digest} },
			"records of turn 0 under policy serial 7 (abababababab…), and it is started as the primary's of turn 0 under policy serial 8:"},
		"of a ring that began under another policy of that serial": {func(c *Config) { c.Custody.Began.SHA256 = strings.Repeat("ee", 32) },
			"records of turn 0 under policy serial 7 (abababababab…), and it is started as the primary's of turn 0 under policy serial 8, of the ring that began under serial 7"},
	} {
		if err := outbox(tc.edit); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}

	// A sentinel that spoke and sealed nothing leaves nothing to go on with.
	quiet := newRingRig(t)
	quiet.ticks(1)
	if quiet.sealed() != 0 || quiet.heartbeat().Seq == 0 {
		t.Fatal("the ring's sentinel was to have spoken and sealed nothing")
	}
	if _, err := New(quiet.next(testPolicySerial+1, digest)); err == nil || !strings.Contains(err.Error(), "holds no generation this sentinel sealed in that turn: the ring is not here") {
		t.Errorf("in an outbox with a heartbeat and no generation: %v", err)
	}
}

// Under a next policy that names another machine among the custodians, the
// state is sealed anew for them once they were asked, in the ring's chain.
func TestSentinel_UnderTheNextPolicyIsSealedForItsCustodians(t *testing.T) {
	g := newRingRig(t)
	g.ticks(1)
	g.answer(nil, nil, 1, 2, 3)
	g.ticks(4)
	gen0 := g.chain()[0]

	_, pubs := custodianKeys(t, 1)
	fourth := g.custodian(4, pubs[0])
	digest := strings.Repeat("cd", 32)
	g.cfg = g.next(testPolicySerial+1, digest)
	c := g.cfg.Custody
	c.Custodians[2] = fourth.config()
	fourth.index = 3 // its place under the next policy
	g.cs[2] = fourth
	var err error
	g.s, err = New(g.cfg)
	must(t, err)
	g.ticks(1)
	for range 5 {
		g.answer(nil, func(w *Word) { w.PolicySerial, w.PolicySHA256 = 8, digest }, 1, 2, 3)
		g.ticks(1)
	}
	chain := g.chain()
	if len(chain) != 2 || chain[1].PayloadSHA256 != gen0.PayloadSHA256 || chain[1].ParentBundleSHA256 != gen0.BundleSHA256 || *chain[1].Custody.Turn != 0 {
		t.Fatalf("the chain under the next policy: %+v", chain)
	}
	if who := machinesOf(chain[1]); !slices.Equal(who, []string{c.Custodians[0].Custodian, c.Custodians[1].Custodian, c.Custodians[2].Custodian}) {
		t.Fatalf("generation 1 was dealt to %v", who)
	}
}

// Whoever asks a server under a policy that goes on with a ring takes it for
// the primary of the turn the policy took the ring up in on words that name no
// generation restored, and of every later turn on words that name one; of a
// turn before, it takes no server for the primary.
func TestAPrimaryIsTakenOnItsCustodiansWordsUnderTheNextPolicy(t *testing.T) {
	r := newPrimaryRig(t)
	r.answer.From = 3
	from := &RestoredGeneration{Generation: 4, BundleSHA256: strings.Repeat("e4", 32)}
	for name, s := range map[string]Statement{
		"of the turn the policy took the ring up in": r.primary(3, r.wordOf(1, 3, nil, nil), r.wordOf(2, 3, nil, nil)),
		"of the turn after":                          r.primary(4, r.wordOf(1, 4, from, nil), r.wordOf(2, 4, from, nil)),
	} {
		if got, _, err := ParseStatement(r.said(s), r.answer); err != nil || got.Role != RolePrimary {
			t.Errorf("the primary %s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		s    Statement
		want string
	}{
		"of that turn, on words that name a restore": {r.primary(3, r.wordOf(1, 3, from, nil), r.wordOf(2, 3, from, nil)), "takes the ring up in turn 3"},
		"of the turn after, on words that name none": {r.primary(4, r.wordOf(1, 4, nil, nil), r.wordOf(2, 4, nil, nil)), "takes the ring up in turn 3"},
		"of the turn before":                         {r.primary(2, r.wordOf(1, 2, from, nil), r.wordOf(2, 2, from, nil)), "the policy takes the ring up in turn 3"},
	} {
		if _, _, err := ParseStatement(r.said(tc.s), r.answer); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "says it is the primary of turn") {
			t.Errorf("the primary %s: %v", name, err)
		}
	}
}
