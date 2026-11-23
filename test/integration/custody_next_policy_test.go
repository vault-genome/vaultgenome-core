//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The operator's next policy signed right after a replacement, on the
// release binaries (stage 1, step 12; ADR 0042, decision 8, under the
// operator's next policy).

// What a replacement had not finished when the operator signed the next
// policy is finished under it. The primary A and custodian 1 are lost at
// once; custodians 2 and 3 give the key to the standby B, which restores it,
// EXACT, and goes on, its sentinel sealing B's first generation to the
// policy's set; with no person the first machine of the reserve comes into
// place 1, and the operator signs the next policy as soon as the replacement
// stands for the three — before the two that stayed have put its new shares
// in force, as it comes on these machines. Under the next policy the three
// hold B's first generation by one sharing, the replacement's; and each of
// the two that stayed destroys the key of the share B's sentinel dealt it of
// that generation, on the replacement: the share custodian 1 had of that
// sharing opens nothing again with either's. So it is of A's two
// generations: generation 1's key goes on the replacement; generation 0,
// which the next policy no longer keeps, goes whole by the count — the key
// of A's share and the shares the replacement made of it —, though its
// shares came in force by the replacement never, and the replacement's
// other generations come in force all the same.
func TestLiveCustody_UnderTheNextPolicyAReplacementLeftUnfinishedIsFinished(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s"})
	h := r.firstHop(t)
	h.sealed(t, "lora weights, epoch 2")
	if g := h.lose(t, 1); g != 1 {
		t.Fatalf("the standby restored generation %d at the first loss, want 1", g)
	}
	h.madeWhole(t, 1)
	first, ok := newestIn(t, h.standby.outbox)
	if !ok || first != 2 {
		t.Fatalf("B's outbox: newest generation %d (%v), want its first, 2", first, ok)
	}
	// The key B's sentinel dealt each custodian that stayed its share of that
	// generation to.
	tags := map[string]string{}
	for _, c := range h.set[1:] {
		tags[c.kid] = r.dealtIn(t, h.standby.outbox, first, c.index).tag
		// Whether it had put the replacement's share of that generation in
		// force before the next policy: said, for the record of the run.
		inForce := false
		for _, s := range setChangesOf(t, c) {
			for _, g := range s.Generations {
				inForce = inForce || g.Generation == first
			}
		}
		t.Logf("%s had put the replacement's share of generation %d in force under the policy before: %v", c.kid, first, inForce)
	}

	h2 := h.next(t, r, 't')
	waitFor(t, 60*time.Second, fmt.Sprintf("the three under policy %d holding generation %d by one sharing", h2.serial, first), func() bool {
		sharing := ""
		for _, c := range h2.set {
			w, ok := wordOf(c)
			if !ok || w.PolicySerial != uint64(h2.serial) {
				return false
			}
			s := w.heldBy(first)
			if s == "" || (sharing != "" && s != sharing) {
				return false
			}
			sharing = s
		}
		return true
	})
	for _, c := range h2.set[1:] {
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy the key of its share of generation %d that B's sentinel dealt, on the replacement", c.kid, first), func() bool {
			return slices.Contains(replacedKeys(t, c)[tags[c.kid]], first)
		})
	}

	// What opens A's two generations goes as well. Generation 0 the next
	// policy no longer keeps — C holds generation 2 whole, and the policy
	// keeps two —: the key of the share A's sentinel dealt each custodian that
	// stayed goes by the count, on C's word, generation 0 named, as the share
	// the replacement made of it goes at every machine; generation 1's goes on
	// the replacement. By the count goes no key that opens a generation the
	// policy keeps, nor a share of one.
	for _, c := range h2.set[1:] {
		keys := keysOfShares(t, c)
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy what opens A's generations 0 and 1", c.kid), func() bool {
			out := countedOut(t, c, h2.serial)
			k0, byCount := out.keys[keys[0]]
			_, share0 := out.shares[0]
			return byCount && slices.Equal(k0.generations, []uint64{0}) && share0 && slices.Contains(replacedKeys(t, c)[keys[1]], 1)
		})
	}
	in := h2.set[0]
	waitFor(t, 60*time.Second, fmt.Sprintf("%s, which came in, to destroy by the count the share of generation 0 the replacement made it", in.kid), func() bool {
		_, share0 := countedOut(t, in, h2.serial).shares[0]
		return share0
	})
	for _, c := range h2.set {
		out := countedOut(t, c, h2.serial)
		for tag, k := range out.keys {
			if len(k.generations) > 0 && !slices.Equal(k.generations, []uint64{0}) {
				t.Fatalf("%s destroyed by the count under policy %d the key %s of generations %v, which the policy keeps", c.kid, h2.serial, tag, k.generations)
			}
		}
		for g := range out.shares {
			if g != 0 {
				t.Fatalf("%s destroyed by the count under policy %d its share of generation %d, which the policy keeps", c.kid, h2.serial, g)
			}
		}
	}
}

// A sentinel started under the next policy on a state that changed while it was
// down. The primary A is lost alone and B goes on, its sentinel sealing B's
// first generation to the three. While the operator signs the next policy B's
// training changes the state its sentinel watches, and the sentinel, started
// again under the next policy, seals it at once. It deals to the keys of the
// custodians' words under that policy when it holds them by then; before, to
// the keys the policy names for them, which a custodian may have destroyed on
// the count since — and then a custodian that cannot take its share says so in
// its word, and the sentinel seals the same state anew, to the keys of the
// words (sentinel.maybeReseal). Either way the changed state is a generation
// the three hold by one sharing; which way it went is said.
func TestLiveCustody_UnderTheNextPolicyASentinelStartedOnAChangedStateSealsItForTheThree(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s"})
	h := r.firstHop(t)
	h.sealed(t, "lora weights, epoch 2")
	if g := h.losePrimary(t); g != 1 {
		t.Fatalf("the standby restored generation %d at the loss of the primary alone, want 1", g)
	}
	var before uint64
	waitFor(t, 60*time.Second, "B's first generation, held by the three", func() bool {
		g, ok := newestIn(t, h.standby.outbox)
		if !ok || g < 2 {
			return false
		}
		for _, c := range h.set {
			if w, ok := wordOf(c); !ok || w.heldBy(g) == "" {
				return false
			}
		}
		before = g
		return true
	})

	h2 := h.nextWith(t, r, 'w', func(n *hop) {
		adapter := filepath.Join(n.primaryContent, "adapter", "adapter_model.safetensors")
		if err := os.WriteFile(adapter, []byte("lora weights, trained by B while its sentinel was down"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	// The changed state is the first generation sealed under the next
	// policy; a generation sealed anew holds the same state.
	var held uint64
	waitFor(t, 60*time.Second, "the changed state sealed under the next policy, and held by the three by one sharing", func() bool {
		newest, ok := newestIn(t, h2.primaryOutbox)
		if !ok || newest <= before {
			return false
		}
		state := payloadOf(t, h2.primaryOutbox, before+1)
		for g := newest; g > before; g-- {
			if payloadOf(t, h2.primaryOutbox, g) != state {
				continue
			}
			sharing := ""
			for _, c := range h2.set {
				w, ok := wordOf(c)
				if !ok || w.PolicySerial != uint64(h2.serial) || w.heldBy(g) == "" || (sharing != "" && w.heldBy(g) != sharing) {
					sharing = ""
					break
				}
				sharing = w.heldBy(g)
			}
			if sharing != "" {
				held = g
				return true
			}
		}
		return false
	})
	resealed := strings.Contains(h2.primary.log.String(), "a custodian could not take its share: the state is sealed anew")
	if resealed != (held > before+1) {
		t.Fatalf("the three hold the changed state as generation %d, the first sealed under the next policy being %d; the sentinel said it sealed anew: %v", held, before+1, resealed)
	}
	t.Logf("the changed state is generation %d, held by the three by one sharing; sealed anew for the custodians' words: %v", held, resealed)
}

// payloadOf is the digest of the state a generation's seal record says the
// sentinel sealed.
func payloadOf(t *testing.T, outbox string, generation uint64) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outbox, fmt.Sprintf("gen-%06d.seal.json", generation)))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		PayloadSHA256 string `json:"payload_sha256"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	return rec.PayloadSHA256
}
