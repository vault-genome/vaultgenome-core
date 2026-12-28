//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A custodian is lost, and the first machine of the policy's reserve is not
// there: it was never started, and nothing answers at its address. The two
// that stay open the replacement by it; once it has kept silent to each of
// them for longer than the policy's time to hold a custodian lost, they go
// past it (ADR 0042, decision 8; finding A4-1). Each says so once, naming
// it, and opens the replacement into the same place by the second machine
// of the reserve; that replacement stands for the second machine and the
// two that stayed, each of the three holds generation 0 in one new sharing,
// and each gives that lineage: one replacement, from the policy's set, to
// the set with the second machine of the reserve in place 1.
func TestLiveCustody_AMachineOfTheReserveThatKeepsSilentIsGonePast(t *testing.T) {
	r := newCustodyRigWith(t, "300s", custodyRigOptions{reserve: 2, lostAfter: "20s"})
	dir := t.TempDir()
	var procs []*proc
	for i := 1; i <= 3; i++ {
		procs = append(procs, r.failover(t, i, filepath.Join(dir, fmt.Sprintf("report-%d.json", i)), ""))
	}
	// The second machine of the reserve is started; the first is not.
	spare := r.reserve[1]
	spareRun := r.startMachine(t, spare, filepath.Join(dir, "report-reserve-2.json"))
	waitFor(t, 30*time.Second, "the second machine of the reserve armed as one", func() bool {
		log := spareRun.log.String()
		return strings.Contains(log, `"msg":"failover armed"`) && strings.Contains(log, "reserve-2 of the reserve")
	})
	r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)
	w2, ok := wordOf(r.custodians[1])
	if !ok || w2.heldBy(0) == "" || w2.InForce != "" {
		t.Fatalf("custodian 2's word before the loss: %+v", w2)
	}
	dealt0 := w2.heldBy(0)

	// Custodian 1 is lost. The two that stay hold it lost, open its
	// replacement by the first machine of the reserve, and go past that
	// machine once it has kept silent to them for the policy's time.
	procs[0].kill()
	const gonePast = `"msg":"the machine of the reserve a replacement brings in has kept silent to this custodian longer than the policy's time to hold a custodian lost, and is gone past"`
	const opens = `"msg":"the custodians decided a custodian lost: this custodian opens its replacement"`
	for _, i := range []int{2, 3} {
		run := procs[i-1]
		waitFor(t, 120*time.Second, fmt.Sprintf("custodian %d to go past the first machine of the reserve", i), func() bool {
			return strings.Contains(run.log.String(), gonePast)
		})
		var past, opened []string
		for _, line := range strings.Split(run.log.String(), "\n") {
			switch {
			case strings.Contains(line, gonePast):
				past = append(past, line)
			case strings.Contains(line, opens):
				opened = append(opened, line)
			}
		}
		if len(past) != 1 || !strings.Contains(past[0], "reserve-1, by the re-dealing ") || !strings.Contains(past[0], " to the machine at rank 1 of the reserve, into place 1: silent since ") {
			t.Fatalf("custodian %d's word that it went past the first machine of the reserve: %q", i, past)
		}
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to open the replacement by the second machine of the reserve", i), func() bool {
			opened = opened[:0]
			for _, line := range strings.Split(run.log.String(), "\n") {
				if strings.Contains(line, opens) {
					opened = append(opened, line)
				}
			}
			return len(opened) == 2
		})
		if !strings.Contains(opened[0], "custodian-1 in place 1, by the re-dealing ") || !strings.Contains(opened[0], " to the machine at rank 1 of the reserve") ||
			!strings.Contains(opened[1], "custodian-1 in place 1, by the re-dealing ") || !strings.Contains(opened[1], " to the machine at rank 2 of the reserve") {
			t.Fatalf("custodian %d's words that it opens a replacement: %q", i, opened)
		}
	}

	// The replacement by the second machine of the reserve stands for it and
	// the two that stayed: each says so, under one re-dealing, and holds
	// generation 0 in one new sharing.
	set := []*custodianHost{spare, r.custodians[1], r.custodians[2]}
	var inForce, anew string
	waitFor(t, 120*time.Second, "the replacement to stand for the second machine of the reserve and the two that stayed", func() bool {
		inForce, anew = "", ""
		for k, c := range set {
			w, ok := wordOf(c)
			if !ok || w.Custodian != c.kid || w.Index != uint32(k+1) || w.InForce == "" || (inForce != "" && w.InForce != inForce) {
				return false
			}
			held := w.heldBy(0)
			if held == "" || held == dealt0 || (anew != "" && held != anew) {
				return false
			}
			inForce, anew = w.InForce, held
		}
		return true
	})

	// How the set came to be, as each of the three gives it: one
	// replacement, from the policy's set, by the second machine of the
	// reserve; and each one's record that the re-dealing stands is of that
	// one.
	policySet := []seat{{1, "custodian-1"}, {2, "custodian-2"}, {3, "custodian-3"}}
	newSet := []seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	for k, c := range set {
		steps := lineageOf(t, c)
		if len(steps) != 1 || steps[0].Redealing.PolicySerial != 1 || !slices.Equal(bySeat(steps[0].Redealing.From), policySet) || !slices.Equal(bySeat(steps[0].Redealing.To), newSet) {
			t.Fatalf("the lineage %s gives: %+v", c.kid, steps)
		}
		waitFor(t, 30*time.Second, c.kid+"'s record that the re-dealing stands", func() bool {
			for _, s := range setChangesOf(t, c) {
				if s.Redealing == inForce && s.Index == uint32(k+1) && slices.Equal(bySeat(s.To), newSet) {
					return true
				}
			}
			return false
		})
	}
}
