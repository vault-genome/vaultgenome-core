//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"fmt"
	"testing"
	"time"
)

// Ten losses in a row, on the release binaries (stage 1, step 12; ADR 0042,
// decision 8). Ten times over: the primary and one custodian are lost at
// once, the two that stay give the key to the standby, which restores it,
// EXACT, and goes on; with no person the two replace the lost one with the
// next machine of the reserve; and the operator signs the next policy — the
// machine that took over as the primary, a new standby, the set in force,
// a new machine of the reserve — once the replacement is whole, each of the
// three holding the newest generation by one sharing. The place lost goes
// round, 1, 2, 3, 1, …: from the fourth loss on, every custodian lost came
// in by a replacement. After each loss the key is given, of no older
// generation than the one before; at the end the three in force are
// machines that came in by replacements. The last of them has given no
// share yet: under the next policy the primary alone is lost, and each of
// the three gives its share, EXACT.
func TestLiveCustody_TenLossesInARow(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s"})
	h := r.firstHop(t)
	h.sealed(t, "lora weights, epoch 2")
	first := map[string]bool{}
	for _, c := range h.set {
		first[c.kid] = true
	}
	var restored uint64
	began := time.Now()
	for i := range 10 {
		place := i%3 + 1
		at := time.Now()
		g := h.lose(t, place)
		if g < restored {
			t.Fatalf("loss %d: the standby of policy %d restored generation %d, after generation %d", i+1, h.serial, g, restored)
		}
		restored = g
		h.madeWhole(t, place)
		// The three are whole again before the next policy: each holds the
		// newest generation of the standby's chain by one sharing — the
		// replacement put it in force for each, or the sentinel dealt it to
		// the set the replacement left.
		newest, ok := newestIn(t, h.standby.outbox)
		if !ok {
			t.Fatalf("loss %d: the standby's outbox holds no generation", i+1)
		}
		waitFor(t, 120*time.Second, fmt.Sprintf("the three under policy %d holding generation %d by one sharing", h.serial, newest), func() bool {
			sharing := ""
			for _, c := range h.set {
				w, ok := wordOf(c)
				s := w.heldBy(newest)
				if !ok || s == "" || (sharing != "" && s != sharing) {
					return false
				}
				sharing = s
			}
			return true
		})
		t.Logf("loss %d, of place %d under policy %d: generation %d given and restored, EXACT; the place replaced by %s (%.0f s)",
			i+1, place, h.serial, g, h.set[place-1].kid, time.Since(at).Seconds())
		if i < 9 {
			h = h.next(t, r, byte('a'+i))
		}
	}
	for _, c := range h.set {
		if first[c.kid] {
			t.Fatalf("%s, a custodian of the first policy, is in force after ten losses", c.kid)
		}
	}
	// The last machine to come in has given no share yet. Under the next
	// policy the primary alone is lost: each of the three in force gives its
	// share of the generation the standby restores, EXACT.
	h = h.next(t, r, 'j')
	at := time.Now()
	g := h.everyGives(t)
	if g < restored {
		t.Fatalf("after ten losses: the standby of policy %d restored generation %d, after generation %d", h.serial, g, restored)
	}
	t.Logf("the primary alone lost under policy %d: generation %d given by %s, %s and %s, and restored, EXACT (%.0f s)",
		h.serial, g, h.set[0].kid, h.set[1].kid, h.set[2].kid, time.Since(at).Seconds())
	t.Logf("ten losses and the primary once more in %.0f s", time.Since(began).Seconds())
}

// everyGives loses the primary alone, and holds each custodian in force to
// its share: each reports the generation the standby restored, EXACT, as
// one that released its share of it — none follows the others with
// nothing released (decision 11). It returns the generation restored.
func (h *hop) everyGives(t *testing.T) uint64 {
	t.Helper()
	h.primary.kill()
	var restored uint64
	for i, c := range h.set {
		var rep failoverReport
		waitFor(t, 2*jobTimeout, fmt.Sprintf("%s's report of the chain the standby continues under policy %d", c.kid, h.serial), func() bool {
			select {
			case <-h.runs[c.kid].exited:
				t.Fatalf("%s exited before the standby went on\n%s", c.kid, h.runs[c.kid].log.String())
			default:
			}
			var ok bool
			rep, ok = peekReport(h.reports[c.kid])
			return ok && rep.Continued != nil
		})
		if rep.Status != "restored" || rep.Genome == nil || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" ||
			rep.Continued.ParentGeneration != rep.Genome.Generation || (i > 0 && rep.Genome.Generation != restored) ||
			rep.Custody == nil || len(rep.Custody.Released) == 0 || rep.Custody.Released[len(rep.Custody.Released)-1] != rep.Genome.KeyID {
			t.Fatalf("%s, in place %d under policy %d, was to give its share of the generation restored: report %+v", c.kid, i+1, h.serial, rep)
		}
		restored, h.restoredKey = rep.Genome.Generation, rep.Genome.KeyID
	}
	return restored
}
