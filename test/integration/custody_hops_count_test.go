//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Under the next policy what opens the generations of the chain before it
// goes by the policy's count (stage 1, step 12; ADR 0042, decision 11;
// the page of old shares after the move, what stays as it is). The primary
// A and custodian 1 are lost at once; custodians 2 and 3 give the key to the
// standby B, which restores generation 1 and goes on, its sentinel sealing
// B's first generation; with no person the first machine of the reserve
// comes into place 1, the generations the two hold — A's two and B's first
// — are dealt anew, and the keys of their old shares are gone on the
// replacement; B's sentinel seals the state anew for the set the
// replacement left, as generation 3 (decision 8). Then the operator signs
// the next policy: B as the primary, a new standby C — the set the
// replacement left as its custodians, which hold that generation already,
// so that nothing is sealed anew under it. Each machine of the set counts
// what it keeps by its copy of B's outbox, which begins at B's first
// generation: of a key neither that copy, nor the machine's log, nor its
// own copy of A's chain says anything of — the key custodians 2 and 3
// offered A's sentinel last, which it never dealt to — the last
// generation it may open is the one before the copy begins. The policy
// keeps the generation the standby holds whole and the one before it:
// once C holds generation 3 whole, each machine destroys the shares it
// keeps of A's generations 0 and 1, and every such key — custodians 2
// and 3 have one at least —, each on C's word of generation 3 (the share
// of generation 0 on its word of B's first, should C have said that it
// held that one whole before). Once B has sealed under the next policy and
// C holds that generation whole, the share of B's first generation goes
// too, on that word.
func TestLiveCustody_UnderTheNextPolicyWhatOpensTheChainBeforeGoesByTheCount(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s"})
	h := r.firstHop(t)
	h.sealed(t, "lora weights, epoch 2")
	if g := h.lose(t, 1); g != 1 {
		t.Fatalf("the standby restored generation %d at the first loss, want 1", g)
	}
	h.madeWhole(t, 1)
	came := h.set[0]
	// B's outbox holds its first generation — the one after the generation it
	// restored — and the state of it sealed anew for the set the replacement
	// left.
	m, err := filepath.Glob(filepath.Join(h.standby.outbox, "gen-*.seal.json"))
	if err != nil {
		t.Fatal(err)
	}
	const first, anew = uint64(2), uint64(3)
	if newest, _ := newestIn(t, h.standby.outbox); len(m) != 2 || newest != anew {
		t.Fatalf("B's outbox holds %d generations, the newest %d; want generations %d and %d", len(m), newest, first, anew)
	}
	// The replacement is in force for the two that stayed, and the keys of
	// their old shares of the three generations are gone on it, before the
	// operator signs the next policy: what the count has under it is what a
	// replacement left. (A replacement the next policy finds unfinished is
	// TestLiveCustody_UnderTheNextPolicyAReplacementLeftUnfinishedIsFinished.)
	for _, c := range h.set[1:] {
		keys := keysOfShares(t, c)
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy, on the replacement, the keys of its old shares of generations 0, 1 and %d", c.kid, first), func() bool {
			got := replacedKeys(t, c)
			for g := uint64(0); g <= first; g++ {
				if !slices.Contains(got[keys[g]], g) {
					return false
				}
			}
			return true
		})
	}

	h2 := h.next(t, r, 't')
	for _, c := range h2.set {
		atLeast := 1
		if c == came {
			atLeast = 0 // it came in after A's chain was dealt: no word of its went to A's sentinel
		}
		var out counted
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy by the count, under policy %d, what opens A's generations", c.kid, h2.serial), func() bool {
			out = countedOut(t, c, h2.serial)
			_, ok := out.shares[1]
			return ok && len(out.keys) >= atLeast
		})
		if len(out.shares) != 2 || out.shares[1] != anew || (out.shares[0] != first && out.shares[0] != anew) {
			t.Fatalf("%s destroyed by the count under policy %d the shares of generations %v, want 0 and 1, that of 1 on the standby's word of generation %d", c.kid, h2.serial, out.shares, anew)
		}
		took := keysOfShares(t, c)
		for tag, k := range out.keys {
			if len(k.generations) != 0 || k.standby != anew {
				t.Fatalf("%s destroyed by the count under policy %d key %s, known to open %v, on the standby's word of generation %d; want a key known to open none, on that of %d", c.kid, h2.serial, tag, k.generations, k.standby, anew)
			}
			for gen, used := range took {
				if used == tag {
					t.Fatalf("%s destroyed by the count under policy %d key %s, which its log has its share of generation %d dealt to", c.kid, h2.serial, tag, gen)
				}
			}
		}
	}

	g := h2.sealed(t, "lora weights, trained by B under the next policy")
	for _, c := range h2.set {
		var out counted
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy by the count, under policy %d, the share it keeps of generation %d", c.kid, h2.serial, first), func() bool {
			out = countedOut(t, c, h2.serial)
			_, ok := out.shares[first]
			return ok
		})
		if len(out.shares) != 3 || out.shares[first] != g {
			t.Fatalf("%s destroyed by the count under policy %d the shares of generations %v, want that of %d on the standby's word of generation %d", c.kid, h2.serial, out.shares, first, g)
		}
	}
}
