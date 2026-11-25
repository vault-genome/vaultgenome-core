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

// replacedOf is what a custodian's log says it destroyed because every
// share it opened was of a sharing a re-dealing replaced
// (KEY_SHARE_DESTROYED with the replaced ground): the genome keys of those
// shares, whichever chain each is of.
func replacedOf(t *testing.T, c *custodianHost) []string {
	t.Helper()
	var out []string
	for _, e := range c.auditEvents(t) {
		if e.Kind != "KEY_SHARE_DESTROYED" {
			continue
		}
		var p struct {
			Replaced []struct {
				KeyID string `json:"key_id"`
			} `json:"replaced"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("%s: KEY_SHARE_DESTROYED: %v\n%s", c.kid, err, e.Payload)
		}
		for _, g := range p.Replaced {
			out = append(out, g.KeyID)
		}
	}
	return out
}

// A failover that restored a generation older than the newest, and the
// set made whole after it, on the release binaries (ADR 0042, decisions 6,
// 8 and 11). Under a policy with a quarantine the newest generation, 1,
// was sealed within it, too late for the custodians to vouch for. The
// primary and custodian 1 are lost at once. The standby names generation
// 0, sealed before the quarantine; custodians 2 and 3 give it, and the
// standby restores it, EXACT, and goes on by itself: the first generation
// its own sentinel deals is 1 too, of the chain it continues. So the two
// that stay hold three generations — the primary's 0 and 1, and the
// standby's 1: two genome keys of one number.
//
// With no person the two hold custodian 1 lost, and the machine of the
// reserve comes into place 1. The replacement deals all three generations
// anew, and each of the three machines puts all three in force, each of its
// chain; each of the two that stayed destroys the keys of its old shares of
// all three. The standby's sentinel deals to the set the replacement left,
// and its next generation is held by all three. Every log verifies.
func TestLiveCustody_AfterAFailoverToAnOlderGenerationTheSetIsMadeWholeAgain(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s", quarantine: "10s"})
	own := r.goesOn
	dir := t.TempDir()
	reports := []string{filepath.Join(dir, "report-1.json"), filepath.Join(dir, "report-2.json"), filepath.Join(dir, "report-3.json")}
	var procs []*proc
	for i := 1; i <= 3; i++ {
		procs = append(procs, r.failover(t, i, reports[i-1], ""))
	}
	spare := r.reserve[0]
	spareRun := r.startMachine(t, spare, filepath.Join(dir, "report-reserve-1.json"))
	waitFor(t, 30*time.Second, "the machine of the reserve armed as one", func() bool {
		log := spareRun.log.String()
		return strings.Contains(log, `"msg":"failover armed"`) && strings.Contains(log, "reserve-1 of the reserve")
	})
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)
	// Generation 0 is sealed well before the quarantine; generation 1 within
	// it.
	time.Sleep(11 * time.Second)
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 1", func() bool { return r.records(t) >= 2 })
	r.waitHeld(t, 1, 1, 2, 3)

	// The primary and custodian 1 are lost at once.
	primary.kill()
	procs[0].kill()

	// Custodians 2 and 3 each decide on the primary's silence and give
	// generation 0, which the standby names; it restores it, EXACT, and goes
	// on: the chain it continues begins at generation 1.
	var first [2]failoverReport
	for n, i := range []int{2, 3} {
		p := procs[i-1]
		waitFor(t, 2*jobTimeout, fmt.Sprintf("custodian %d's report of the chain the standby continues", i), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited before the standby went on\n%s", p.name, p.log.String())
			default:
			}
			var ok bool
			first[n], ok = peekReport(reports[i-1])
			return ok && first[n].Continued != nil
		})
		rep := first[n]
		if rep.Status != "restored" || rep.Genome == nil || rep.Genome.Generation != 0 || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" ||
			rep.Continued.Generation != 1 || rep.Continued.ParentGeneration != 0 {
			t.Fatalf("%s: report %+v", p.name, rep)
		}
		if log := p.log.String(); strings.Contains(log, "this custodian refused the generation") {
			t.Fatalf("%s refused a generation the standby named:\n%s", p.name, log)
		}
	}
	// The standby's sentinel deals its first generation, 1, by the words of
	// the two that answer it: each holds it in the sentinel's sharing.
	var dealt1 string
	waitFor(t, 30*time.Second, "custodians 2 and 3 to hold the standby's generation 1 by its sentinel's sharing", func() bool {
		dealt1 = ""
		for _, c := range r.custodians[1:] {
			w, ok := wordOf(c)
			s := w.heldBy(1)
			if !ok || s == "" || (dealt1 != "" && s != dealt1) {
				return false
			}
			dealt1 = s
		}
		return true
	})
	// What the two hold, by the records of the shares they took: the
	// primary's generations 0 and 1, and the standby's generation 1 — three
	// genome keys, two of them of one number, of two chains.
	chains := map[string]string{}
	for _, c := range r.custodians[1:] {
		for keyID, sid := range chainsOfShares(t, c) {
			if was, ok := chains[keyID]; ok && was != sid {
				t.Fatalf("the two that stayed have the share of %s from %s and from %s", keyID, was, sid)
			}
			chains[keyID] = sid
		}
	}
	var held []string
	for keyID := range chains {
		held = append(held, keyID)
	}
	slices.Sort(held)
	number := func(keyID string) string {
		parts := strings.Split(keyID, "-")
		return parts[len(parts)-2]
	}
	var numbers []string
	sentinels := map[string][]string{}
	for _, keyID := range held {
		numbers = append(numbers, number(keyID))
		sentinels[number(keyID)] = append(sentinels[number(keyID)], chains[keyID])
	}
	slices.Sort(numbers)
	if !slices.Equal(numbers, []string{"g0", "g1", "g1"}) || sentinels["g1"][0] == sentinels["g1"][1] || !slices.Contains(sentinels["g1"], sentinels["g0"][0]) {
		t.Fatalf("the two that stayed hold %v, of the chains %v: the primary's generations 0 and 1 and the standby's generation 1 were to be", held, sentinels)
	}

	// With no person: custodian 1 is held lost, and the machine of the
	// reserve comes into place 1; the replacement stands for the three.
	set := []*custodianHost{spare, r.custodians[1], r.custodians[2]}
	var inForce string
	waitFor(t, 120*time.Second, "the replacement to stand for the machine of the reserve and the two that stayed", func() bool {
		inForce = ""
		for k, c := range set {
			w, ok := wordOf(c)
			if !ok || w.Custodian != c.kid || w.Index != uint32(k+1) || w.InForce == "" || (inForce != "" && w.InForce != inForce) {
				return false
			}
			inForce = w.InForce
		}
		return true
	})
	spare.index = 1
	waitFor(t, 60*time.Second, "the machine of the reserve to follow the chain the standby continues", func() bool {
		rep, ok := peekReport(filepath.Join(dir, "report-reserve-1.json"))
		return ok && rep.Status == "followed" && rep.Continued != nil && rep.Continued.Generation == 1 && rep.Continued.ParentGeneration == 0
	})

	// The replacement deals all three generations anew — two of one number
	// among them —, and each of the three machines puts all three in force,
	// each on its record with its chain.
	waitFor(t, 120*time.Second, "the three generations in force for the three machines", func() bool {
		for _, c := range set {
			var got []string
			for _, sc := range setChangesOf(t, c) {
				for _, g := range sc.Generations {
					got = append(got, g.KeyID)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, held) {
				return false
			}
		}
		return true
	})
	for _, c := range set {
		for _, sc := range setChangesOf(t, c) {
			for _, g := range sc.Generations {
				if want := chains[g.KeyID]; g.Sentinel != want {
					t.Fatalf("%s's record of the replacement names the chain %q for %s; the sentinel that dealt it is %q", c.kid, g.Sentinel, g.KeyID, want)
				}
			}
		}
	}
	// The standby's generation 1 is held by all three in one new sharing.
	waitFor(t, 60*time.Second, "the standby's generation 1 in force in one new sharing for the three", func() bool {
		anew := ""
		for _, c := range set {
			w, ok := wordOf(c)
			s := w.heldBy(1)
			if !ok || s == "" || s == dealt1 || (anew != "" && s != anew) {
				return false
			}
			anew = s
		}
		return true
	})
	// Each of the two that stayed destroys what opened its old shares of all
	// three: the lost machine's share of none of them opens anything with
	// another.
	for _, c := range r.custodians[1:] {
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy the keys of its old shares of the three generations", c.kid), func() bool {
			gone := replacedOf(t, c)
			for _, keyID := range held {
				if !slices.Contains(gone, keyID) {
					return false
				}
			}
			return true
		})
	}

	// The standby's sentinel deals to the set the replacement left, and its
	// next generation is held by all three.
	waitFor(t, 60*time.Second, "the standby's sentinel to deal to the set the replacement left", func() bool {
		h, ok := heartbeatIn(t, own.outbox)
		return ok && h.Custody != nil && h.Custody.InForce == inForce
	})
	before, _ := newestIn(t, own.outbox)
	tree := filepath.Join(r.restored, first[0].Genome.KeyID, "adapter", "adapter_model.safetensors")
	if err := os.WriteFile(tree, []byte("lora weights, epoch 4, trained on the standby"), 0o644); err != nil {
		t.Fatal(err)
	}
	var g uint64
	waitFor(t, 30*time.Second, "the standby's sentinel to seal a generation after the replacement", func() bool {
		var ok bool
		g, ok = newestIn(t, own.outbox)
		return ok && g > before
	})
	waitFor(t, 60*time.Second, fmt.Sprintf("the three to hold generation %d by the standby's sentinel's sharing", g), func() bool {
		dealt := ""
		for _, c := range set {
			w, ok := wordOf(c)
			s := w.heldBy(g)
			if !ok || s == "" || (dealt != "" && s != dealt) {
				return false
			}
			dealt = s
		}
		return true
	})

	for _, p := range []*proc{procs[1], procs[2], spareRun} {
		if _, killed := p.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", p.name)
		}
		if code := exitCode(p); code != 0 {
			t.Fatalf("%s exited %d on SIGTERM, want 0\n%s", p.name, code, p.log.String())
		}
	}
	for _, c := range append([]*custodianHost{r.custodians[0]}, set...) {
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("%s's audit log does not verify", c.kid)
		}
	}
}
