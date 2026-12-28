//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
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
// place 1, B's sentinel seals the state anew for the set the replacement
// left (decision 8), and the operator signs the next policy as soon as the
// three hold that — before the two that stayed may have put the
// replacement's new shares in force, as it comes on these machines. Under
// the next policy the three hold B's first generation by one sharing, the
// replacement's; and each of the two that stayed destroys the key of the
// share B's sentinel dealt it of that generation, on the replacement: the
// share custodian 1 had of that sharing opens nothing again with either's.
// So it is of A's two generations, which the next policy no longer keeps
// — C holds B's first generation sealed anew whole, and the policy keeps
// it and the one before it —: the key of A's share of each goes, on the
// replacement or by the count, whichever comes first, and the shares the
// replacement made of them go by the count at every machine, though they
// may have come in force by the replacement never; the replacement's
// other generations come in force all the same.
func TestLiveCustody_UnderTheNextPolicyAReplacementLeftUnfinishedIsFinished(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s"})
	h := r.firstHop(t)
	h.sealed(t, "lora weights, epoch 2")
	if g := h.lose(t, 1); g != 1 {
		t.Fatalf("the standby restored generation %d at the first loss, want 1", g)
	}
	h.madeWhole(t, 1)
	// B's first generation is the one after the generation restored; the
	// newest in its outbox, its state sealed anew for the set the
	// replacement left.
	const first = uint64(2)
	if newest, ok := newestIn(t, h.standby.outbox); !ok || newest != first+1 {
		t.Fatalf("B's outbox: newest generation %d (%v), want %d, its first sealed anew for the set the replacement left", newest, ok, first+1)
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

	// What opens A's two generations goes as well: the next policy keeps
	// neither — C holds generation 3 whole, and the policy keeps it and the
	// one before it —. The key of the share A's sentinel dealt each custodian
	// that stayed goes, of each, on the replacement or by the count,
	// whichever comes first, and the shares the replacement made of them go
	// by the count at every machine. By the count goes no key that opens a
	// generation the policy keeps, nor a share of one.
	gone := func(c *custodianHost, keys map[uint64]string, g uint64) bool {
		k, byCount := countedOut(t, c, h2.serial).keys[keys[g]]
		return (byCount && slices.Contains(k.generations, g)) || slices.Contains(replacedKeys(t, c)[keys[g]], g)
	}
	for _, c := range h2.set {
		keys := keysOfShares(t, c)
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy what opens A's generations 0 and 1", c.kid), func() bool {
			shares := countedOut(t, c, h2.serial).shares
			_, share0 := shares[0]
			_, share1 := shares[1]
			return share0 && share1 && (c == h2.set[0] || gone(c, keys, 0) && gone(c, keys, 1))
		})
	}
	for _, c := range h2.set {
		out := countedOut(t, c, h2.serial)
		for tag, k := range out.keys {
			if slices.ContainsFunc(k.generations, func(g uint64) bool { return g >= first }) {
				t.Fatalf("%s destroyed by the count under policy %d the key %s of generations %v, which the policy keeps", c.kid, h2.serial, tag, k.generations)
			}
		}
		for g := range out.shares {
			if g >= first {
				t.Fatalf("%s destroyed by the count under policy %d its share of generation %d, which the policy keeps", c.kid, h2.serial, g)
			}
		}
	}
}

// The chain before, dealt anew by a replacement under the next policy (ADR
// 0042, decisions 8 and 11). The primary A is lost alone, every custodian
// alive: the custodians give the key to the standby B, which restores it,
// EXACT, and goes on, its sentinel sealing B's first generation to the three;
// no replacement follows, and the shares of A's generations stay with the three
// by A's sentinel's sharing. The operator signs the next policy: B as the
// primary, a new standby C, the three as its custodians. Then custodian 1 is
// lost: with no person the two that stay hold it lost, and the first machine of
// the reserve comes into place 1 by a replacement under the next policy, which
// deals A's generations anew with B's. Each custodian that stayed tends A's
// chain from its own copy of it; the machine that comes in, in no set A's chain
// was dealt to, takes that chain from them, as they give it. What opens every
// generation goes at the two that stayed: generation 0, which the next policy
// no longer keeps once C holds B's first generation whole, by the count, on C's
// word; generation 1, which it no longer keeps once B's sentinel has sealed the
// state anew for the set the replacement left (ADR 0042, decision 8) and C
// holds that whole, on the replacement or by the count, whichever comes first;
// B's first on the replacement. So the share custodian 1 had of any generation
// opens nothing with theirs. And the machine that came in destroys by the same
// count, with the two, the share it was dealt of generation 1, of a chain it
// was in no set of. Then B and custodian 2 are lost at once: the
// machine that came in and custodian 3 give the key to C, which restores it,
// EXACT.
func TestLiveCustody_UnderTheNextPolicyAReplacementDealsTheChainBefore(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s"})
	h := r.firstHop(t)
	h.sealed(t, "lora weights, epoch 2")
	if g := h.losePrimary(t); g != 1 {
		t.Fatalf("the standby restored generation %d at the loss of the primary alone, want 1", g)
	}
	var first uint64
	waitFor(t, 60*time.Second, "B's first generation, held by the three", func() bool {
		g, ok := newestIn(t, h.standby.outbox)
		if !ok || g < 2 {
			return false
		}
		first = g
		for _, c := range h.set {
			if w, ok := wordOf(c); !ok || w.heldBy(g) == "" {
				return false
			}
		}
		return true
	})
	if first != 2 {
		t.Fatalf("B's first generation is %d, want 2: the one after the generation restored", first)
	}
	// The key each custodian that will stay had its share of each generation
	// dealt to, of whichever sentinel's chain.
	keys := map[string]map[uint64]string{}
	for _, c := range h.set[1:] {
		keys[c.kid] = keysOfShares(t, c)
		for g := uint64(0); g <= first; g++ {
			if keys[c.kid][g] == "" {
				t.Fatalf("%s's log has no share of generation %d", c.kid, g)
			}
		}
	}

	h2 := h.next(t, r, 'v')
	lost, in := h2.set[0], h2.reserve[0]
	h2.runs[lost.kid].kill()
	set := []*custodianHost{in, h2.set[1], h2.set[2]}
	waitFor(t, 150*time.Second, fmt.Sprintf("the replacement of place 1 by %s under policy %d", in.kid, h2.serial), func() bool {
		inForce := ""
		for k, c := range set {
			w, ok := wordOf(c)
			if !ok || w.PolicySerial != uint64(h2.serial) || w.Custodian != c.kid || w.Index != uint32(k+1) || w.InForce == "" || (inForce != "" && w.InForce != inForce) {
				return false
			}
			inForce = w.InForce
		}
		return true
	})
	in.index = 1
	h2.set, h2.reserve = set, h2.reserve[1:]
	// The machine that came in was in no set A's chain was dealt to: it keeps
	// its own copy of A's chain as the custodians that stayed give it — each
	// policy, record and heartbeat as theirs —, and holds what it is dealt of
	// A's generations to those records.
	before := chainBeforeOf(t, h2.set[1], h2.serial)
	waitFor(t, 30*time.Second, fmt.Sprintf("%s to keep A's chain as %s gives it", in.kid, h2.set[1].kid), func() bool {
		return maps.EqualFunc(chainFiles(t, in, before), chainFiles(t, h2.set[1], before), bytes.Equal)
	})
	// Every machine of the new set puts A's generation 1 and B's first in
	// force by the replacement, each on its own record; generation 0 went by
	// the count before it was dealt anew.
	for _, c := range h2.set {
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to put generations 1 and %d in force by the replacement", c.kid, first), func() bool {
			put := map[uint64]bool{}
			for _, s := range setChangesOf(t, c) {
				if len(s.To) > 0 && s.To[0].ID == in.kid {
					for _, g := range s.Generations {
						put[g.Generation] = true
					}
				}
			}
			return put[1] && put[first]
		})
	}
	for _, c := range h2.set[1:] {
		waitFor(t, 90*time.Second, fmt.Sprintf("%s to destroy what opens generations 0, 1 and %d", c.kid, first), func() bool {
			counted, replaced := countedOut(t, c, h2.serial), replacedKeys(t, c)
			gone := func(g uint64) bool {
				k, byCount := counted.keys[keys[c.kid][g]]
				return (byCount && slices.Contains(k.generations, g)) || slices.Contains(replaced[keys[c.kid][g]], g)
			}
			return gone(0) && gone(1) && slices.Contains(replaced[keys[c.kid][first]], first)
		})
	}
	waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy by the count the share it was dealt of generation 1", in.kid), func() bool {
		_, gone := countedOut(t, in, h2.serial).shares[1]
		return gone
	})

	if g := h2.lose(t, 2); g < first {
		t.Fatalf("C restored generation %d, want B's, %d or later", g, first)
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
	const anew = "a custodian could not take its share: the state is sealed anew"
	resealed := strings.Contains(h2.primary.log.String(), anew)
	if held > before+1 {
		resealed = h2.primary.says(anew)
	}
	if resealed != (held > before+1) {
		t.Fatalf("the three hold the changed state as generation %d, the first sealed under the next policy being %d; the sentinel said it sealed anew: %v", held, before+1, resealed)
	}
	t.Logf("the changed state is generation %d, held by the three by one sharing; sealed anew for the custodians' words: %v", held, resealed)
}

// chainBeforeOf is the sentinel of the one chain a custodian keeps its own
// copy of with no policy of that serial kept beside it: the chain it tends
// closed under that policy.
func chainBeforeOf(t *testing.T, c *custodianHost, serial int) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(c.keysDir, "chains"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(c.keysDir, "chains", e.Name(), fmt.Sprintf("policy-%d.json", serial))); os.IsNotExist(err) {
			out = append(out, e.Name())
		}
	}
	if len(out) != 1 {
		t.Fatalf("%s keeps %d chains with no policy serial %d beside them: %v", c.kid, len(out), serial, out)
	}
	return out[0]
}

// chainFiles is what a machine's own copy of a sentinel's chain holds that
// one machine gives another: each policy, each seal record, the heartbeat.
// None when it keeps no copy of that chain.
func chainFiles(t *testing.T, c *custodianHost, sentinelID string) map[string][]byte {
	t.Helper()
	dir := filepath.Join(c.keysDir, "chains", sentinelID)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "policy-") && !strings.HasSuffix(name, ".seal.json") && name != "heartbeat.json" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		out[name] = raw
	}
	return out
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
