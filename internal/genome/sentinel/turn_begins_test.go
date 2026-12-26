// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
)

// newRingRigAfter is the sentinel of turn 1 of a ring, on the server the
// move of turn 0 went to: it goes on from the generation restored there,
// and the model has written nothing since.
func newRingRigAfter(t *testing.T) (*ringRig, SealRecord) {
	t.Helper()
	before := newRingRig(t)
	before.ticks(4)
	before.answer(nil, nil, 1, 2, 3)
	before.ticks(1)
	chain := before.chain()
	if len(chain) != 1 {
		t.Fatalf("%d generations in turn 0", len(chain))
	}
	parent, err := bundle.Identify(filepath.Join(before.outbox, BundleName(0)))
	must(t, err)

	g := newRingRig(t)
	g.state = before.state
	g.cfg.Source, g.cfg.Parent = dirSource{dir: before.state}, &parent
	c := g.cfg.Custody
	c.Turn, c.Server, c.Continues = inTurn(1), 2, true
	g.s, err = New(g.cfg)
	must(t, err)
	return g, chain[0]
}

// goesOn has custodians who say to the sentinel of turn 1 that it is the
// primary on the generation restored, each answering its newest heartbeat.
func (g *ringRig) goesOn(from SealRecord, edit func(*Word), who ...int) {
	g.t.Helper()
	g.answer(nil, func(w *Word) {
		w.Turn, w.Primary, w.Restored = inTurn(1), 2, &RestoredGeneration{Generation: from.Generation, BundleSHA256: from.BundleSHA256}
		if edit != nil {
			edit(w)
		}
	}, who...)
}

// A turn of the ring begins with what was restored (ADR 0044, decision 2).
// The sentinel seals it as the first generation of the turn as soon as its
// custodians hear it, though the model has written nothing and may never
// write: a model that only answers goes on in its turn as one that trains
// does. The generation has the content of the one restored, and a key of
// its own. What stands still after it is sealed no more.
//
// With every custodian's word there it is sealed at once. One whose word is
// not there is waited for, a quarter of the lease and no longer: its share
// would go to its escrow key in the policy, which it may have destroyed.
func TestSentinel_OfATurnBeginsItWithWhatWasRestored(t *testing.T) {
	for name, tc := range map[string]struct {
		heard, then []int // who gives its word at first, and two seconds later
		waits       int   // the seconds the generation waits after that
		standing    int   // whose share goes to its escrow key in the policy
	}{
		"every custodian gives its word":                  {heard: []int{1, 2, 3}},
		"the second gives its word two seconds later":     {heard: []int{1, 3}, then: []int{1, 2, 3}},
		"the second does, and the others are silent then": {heard: []int{1, 3}, then: []int{2}},
		"the second does not answer":                      {heard: []int{1, 3}, then: []int{1, 3}, waits: int(ringLease/time.Second)/4 - 2, standing: 2},
	} {
		t.Run(name, func(t *testing.T) {
			g, from := newRingRigAfter(t)
			g.ticks(10)
			if _, _, ok := g.s.Went(); ok || g.sealed() != 0 {
				t.Fatalf("before anybody heard it: went on %v, %d sealed", ok, g.sealed())
			}
			g.goesOn(from, nil, tc.heard...)
			if tc.then != nil {
				g.ticks(2)
				if n := g.sealed(); n != 0 || g.s.WordsHeld() != len(tc.heard) {
					t.Fatalf("while the word of the second is waited for: %d sealed, %d words", n, g.s.WordsHeld())
				}
				g.goesOn(from, nil, tc.then...)
			}
			for i := range tc.waits {
				g.ticks(1)
				if n := g.sealed(); n != 0 {
					t.Fatalf("%d seconds after the others' words: %d sealed", 2+i, n)
				}
			}
			g.ticks(1)
			chain := g.chain()
			if len(chain) != 1 || chain[0].Generation != from.Generation+1 || chain[0].ParentBundleSHA256 != from.BundleSHA256 ||
				chain[0].PayloadSHA256 != from.PayloadSHA256 || chain[0].KeyID == from.KeyID || chain[0].BundleSHA256 == from.BundleSHA256 {
				t.Fatalf("restored %+v, and the turn begins with %+v", from, chain)
			}
			if turn, words, ok := g.s.Went(); !ok || turn != 1 || len(words) != 2 {
				t.Fatalf("it went on: %v, in turn %d with %d words", ok, turn, len(words))
			}
			for i, m := range chain[0].Custody.Custodians {
				if standing := m.EscrowKey == escrow.KeyTag(g.cfg.Custody.Custodians[i].Standing); standing != (i+1 == tc.standing) {
					t.Fatalf("the share of custodian %d goes to its escrow key in the policy: %v", i+1, standing)
				}
			}
			for range 10 {
				g.goesOn(from, nil, 1, 2, 3)
				g.ticks(1)
			}
			if n := g.sealed(); n != 1 || g.halted() != "" {
				t.Fatalf("a model that writes nothing: %d generations, halted for %q", n, g.halted())
			}
			// Nor is a state that was touched and holds what it held.
			later := time.Now().Add(time.Hour)
			must(t, os.Chtimes(filepath.Join(g.state, "adapter.safetensors"), later, later))
			for range 5 {
				g.goesOn(from, nil, 1, 2, 3)
				g.ticks(1)
			}
			if n := g.sealed(); n != 1 {
				t.Fatalf("a state touched and not changed: %d generations", n)
			}

			// Once it writes, that is the next generation.
			write(t, filepath.Join(g.state, "adapter.safetensors"), "trained further")
			for range 5 {
				g.goesOn(from, nil, 1, 2, 3)
				g.ticks(1)
			}
			if chain = g.chain(); len(chain) != 2 || chain[1].ParentBundleSHA256 != chain[0].BundleSHA256 || chain[1].PayloadSHA256 == from.PayloadSHA256 {
				t.Fatalf("once the model wrote: %+v", chain)
			}
		})
	}
}

// Before the first generation of its turn the sentinel waits for the words
// that are missing, and never after it: started again in the turn, one of
// its custodians still silent, it seals what the model wrote as soon as as
// many as give a key back hear it.
func TestSentinel_ATurnThatBeganWaitsForNobody(t *testing.T) {
	g, from := newRingRigAfter(t)
	g.ticks(5)
	for range int(ringLease/time.Second)/4 + 1 {
		g.goesOn(from, nil, 1, 3)
		g.ticks(1)
	}
	if n := g.sealed(); n != 1 {
		t.Fatalf("a quarter of the lease after two custodians heard it: %d sealed", n)
	}
	g.cfg.Parent = nil // the outbox has a generation of its own
	var err error
	g.s, err = g.again()
	must(t, err)
	write(t, filepath.Join(g.state, "adapter.safetensors"), "trained further")
	g.ticks(5)
	if n := g.sealed(); n != 1 {
		t.Fatalf("started again, before anybody heard it: %d sealed", n)
	}
	g.goesOn(from, nil, 1, 3)
	g.ticks(1)
	if n := g.sealed(); n != 2 || g.s.WordsHeld() != 2 {
		t.Fatalf("heard by two custodians again: %d sealed, %d words", n, g.s.WordsHeld())
	}
}

// A halt begins no turn: with a stop that comes with the words, before the
// model ever ran there, what was restored is not sealed, and the server did
// not go on (ADR 0045, decision 7). After the lift it does.
func TestSentinel_AHaltBeginsNoTurn(t *testing.T) {
	g, from := newRingRigAfter(t)
	g.ticks(5)
	stop := g.list(2, true)
	g.goesOn(from, func(w *Word) { w.Stop = stop }, 1, 2)
	for range 10 {
		g.goesOn(from, func(w *Word) { w.Stop = stop }, 1, 2)
		g.ticks(1)
	}
	if _, _, ok := g.s.Went(); ok || g.sealed() != 0 || g.halted() != HaltOperator {
		t.Fatalf("under the stop: went on %v, %d sealed, halted for %q", ok, g.sealed(), g.halted())
	}
	lift := g.list(3, false)
	for range 6 {
		g.goesOn(from, func(w *Word) { w.Stop = lift }, 1, 2)
		g.ticks(1)
	}
	if _, _, ok := g.s.Went(); !ok || g.sealed() != 1 || g.halted() != "" {
		t.Fatalf("after the lift: went on %v, %d sealed, halted for %q", ok, g.sealed(), g.halted())
	}
}

// The seal of a halt waits for the custodian whose word is missing as any
// first seal of a turn does: its share goes to the key of its word when that
// comes within a quarter of the lease, here two seconds after the operator's
// stop, the state settled for a second by then.
func TestSentinel_AHaltsFirstSealWaitsForTheRest(t *testing.T) {
	g, from := newRingRigAfter(t)
	g.cfg.Settle = time.Second
	var err error
	g.s, err = New(g.cfg)
	must(t, err)
	g.ticks(5)
	g.goesOn(from, nil, 1, 3)
	write(t, filepath.Join(g.state, "adapter.safetensors"), "trained in the turn")
	g.ticks(1)
	stop := g.list(2, true)
	stopped := func(who ...int) { g.goesOn(from, func(w *Word) { w.Stop = stop }, who...) }
	stopped(1, 3)
	g.ticks(2)
	if n := g.sealed(); n != 0 || g.halted() != HaltOperator {
		t.Fatalf("two seconds after the stop, the second's word missing: %d sealed, halted for %q", n, g.halted())
	}
	stopped(1, 2, 3)
	g.ticks(1)
	chain := g.chain()
	if len(chain) != 1 || chain[0].PayloadSHA256 == from.PayloadSHA256 || g.halted() != HaltOperator {
		t.Fatalf("with every custodian's word there: %+v, halted for %q", chain, g.halted())
	}
	for i, m := range chain[0].Custody.Custodians {
		if m.EscrowKey == escrow.KeyTag(g.cfg.Custody.Custodians[i].Standing) {
			t.Errorf("the share of custodian %d goes to its escrow key in the policy", i+1)
		}
	}
}

// What the model wrote before the first seal of its turn is kept at a halt,
// as at any other: here the sentinel is heard by two custodians, and the
// model works, until nobody hears the sentinel any more, or until the
// operator's stop comes while the third's word is still waited for. The
// state is sealed as the model left it, and the third's share goes to the
// key the policy has of it.
func TestSentinel_AHaltKeepsWhatTheModelWroteBeforeItsFirstSeal(t *testing.T) {
	for name, tc := range map[string]struct {
		halts  func(g *ringRig, from SealRecord)
		reason string
	}{
		"nobody hears it": {func(*ringRig, SealRecord) {}, HaltNotHeard},
		"the operator's stop": {func(g *ringRig, from SealRecord) {
			stop := g.list(2, true)
			g.goesOn(from, func(w *Word) { w.Stop = stop }, 1, 3)
		}, HaltOperator},
	} {
		t.Run(name, func(t *testing.T) {
			g, from := newRingRigAfter(t)
			g.cfg.Settle = time.Second
			var err error
			g.s, err = New(g.cfg)
			must(t, err)
			g.ticks(5)
			g.goesOn(from, nil, 1, 3)
			for i := range 2 * int(ringLease/time.Second) {
				// Each step is longer than the one before: a file system may give two writes this close one time.
				write(t, filepath.Join(g.state, "adapter.safetensors"), "trained in the turn"+strings.Repeat(", a step", i+1))
				g.ticks(1)
				if g.halted() != "" {
					break
				}
				tc.halts(g, from)
			}
			if n := g.sealed(); n != 0 || g.halted() != tc.reason {
				t.Fatalf("at the halt: %d sealed, halted for %q", n, g.halted())
			}
			g.ticks(int(ringLease/time.Second) / 4)
			chain := g.chain()
			if len(chain) != 1 || chain[0].Generation != from.Generation+1 || chain[0].PayloadSHA256 == from.PayloadSHA256 || g.halted() != tc.reason {
				t.Fatalf("once the model stopped: %+v, halted for %q", chain, g.halted())
			}
			for i, m := range chain[0].Custody.Custodians {
				if standing := m.EscrowKey == escrow.KeyTag(g.cfg.Custody.Custodians[i].Standing); standing != (i == 1) {
					t.Fatalf("the share of custodian %d goes to its escrow key in the policy: %v", i+1, standing)
				}
			}
		})
	}
}
