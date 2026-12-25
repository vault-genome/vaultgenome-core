// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"path/filepath"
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
// not there is asked once more before that: its share would go to its
// escrow key in the policy, which it may have destroyed.
func TestSentinel_OfATurnBeginsItWithWhatWasRestored(t *testing.T) {
	for name, tc := range map[string]struct {
		heard, then []int // who gives its word at first, and at the asking after it
		standing    int   // whose share goes to its escrow key in the policy
	}{
		"every custodian gives its word":                  {heard: []int{1, 2, 3}},
		"the second gives its word a moment later":        {heard: []int{1, 3}, then: []int{1, 2, 3}},
		"the second does not answer":                      {heard: []int{1, 3}, then: []int{1, 3}, standing: 2},
		"the second does, and the others are silent then": {heard: []int{1, 3}, then: []int{2}},
	} {
		t.Run(name, func(t *testing.T) {
			g, from := newRingRigAfter(t)
			g.ticks(10)
			if _, _, ok := g.s.Went(); ok || g.sealed() != 0 {
				t.Fatalf("before anybody heard it: went on %v, %d sealed", ok, g.sealed())
			}
			g.goesOn(from, nil, tc.heard...)
			if tc.then != nil {
				g.ticks(5)
				if n := g.sealed(); n != 0 || g.s.WordsHeld() != len(tc.heard) {
					t.Fatalf("before the one that is missing was asked once more: %d sealed, %d words", n, g.s.WordsHeld())
				}
				g.goesOn(from, nil, tc.then...)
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

// What the model wrote before the first seal of its turn is kept at a halt,
// as at any other: here the sentinel is heard by two custodians, asks the
// third once more, and hears nobody again before that asking. It halts at
// the lease's end; the state is sealed once the third was asked, and its
// share goes to the key the policy has of it.
func TestSentinel_AHaltKeepsWhatTheModelWroteBeforeItsFirstSeal(t *testing.T) {
	g, from := newRingRigAfter(t)
	g.ticks(5)
	g.goesOn(from, nil, 1, 3)
	g.ticks(1)
	write(t, filepath.Join(g.state, "adapter.safetensors"), "trained in the turn")
	g.ticks(int(ringLease/time.Second) + 10)
	if n := g.sealed(); n != 0 || g.halted() != HaltNotHeard {
		t.Fatalf("before the third custodian was asked once more: %d sealed, halted for %q", n, g.halted())
	}
	g.s.AskCustodians(t.Context())
	g.ticks(1)
	chain := g.chain()
	if len(chain) != 1 || chain[0].Generation != from.Generation+1 || chain[0].PayloadSHA256 == from.PayloadSHA256 || g.halted() != HaltNotHeard {
		t.Fatalf("at the halt: %+v, halted for %q", chain, g.halted())
	}
	for i, m := range chain[0].Custody.Custodians {
		if standing := m.EscrowKey == escrow.KeyTag(g.cfg.Custody.Custodians[i].Standing); standing != (i == 1) {
			t.Fatalf("the share of custodian %d goes to its escrow key in the policy: %v", i+1, standing)
		}
	}
}
