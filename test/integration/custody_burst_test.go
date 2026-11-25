//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// A burst of generations, then a replacement, then the failover, under a
// policy with a quarantine (ADR 0042, decisions 6 and 9; stage 1, step 12:
// the quarantine's count). Generation 0 is sealed, and after it more than a
// word names — as whoever can change the state the primary watches has it
// seal as many, without its key —, held by the three custodians: under the
// quarantine none is destroyed. Custodian 1 is lost; the replacement that
// custodians 2 and 3 open names what the policy's rule has a custodian name
// (sentinel.Retention.Named), no more than a word names, and stands for the
// machine of the reserve in place 1: it holds no more than that of the
// burst. The quarantine's cutoff comes into the burst, just past a
// generation that is not the first of its run in a segment of time; an
// intruder touches the primary's canary then, and custodian 2 is lost with
// it. The machine that came in and custodian 3 release their shares of the
// first of that run — the anchor —, and the standby restores it, EXACT,
// stepping back from nothing. A standby that named the newest generation it
// holds whole stepped back from one at a time and, with more within the
// quarantine than a receipt names, restored nothing; one that named the
// newest generation sealed by the cutoff would name one no opening named,
// of which the machine that came in holds no share.
func TestLiveCustody_ABurstThenAReplacementThenTheFailoverUnderAQuarantine(t *testing.T) {
	const quarantine = 120 * time.Second
	r := newCustodyRigWith(t, "30s", custodyRigOptions{reserve: 1, lostAfter: "20s", quarantine: "120s"})
	dir := t.TempDir()
	reports := map[string]string{}
	var procs []*proc
	for i := 1; i <= 3; i++ {
		reports[r.custodians[i-1].kid] = filepath.Join(dir, fmt.Sprintf("report-%d.json", i))
		procs = append(procs, r.failover(t, i, reports[r.custodians[i-1].kid], ""))
	}
	spare := r.reserve[0]
	reports[spare.kid] = filepath.Join(dir, "report-reserve-1.json")
	spareRun := r.startMachine(t, spare, reports[spare.kid])
	waitFor(t, 30*time.Second, "the machine of the reserve armed as one", func() bool {
		log := spareRun.log.String()
		return strings.Contains(log, `"msg":"failover armed"`) && strings.Contains(log, "reserve-1 of the reserve")
	})
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)

	// The burst: more generations than a word names, one after another, far
	// enough apart for a cutoff to fall between two.
	const burst = sentinel.MaxWordHeld + 6
	for k := 1; k <= burst; k++ {
		if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte(fmt.Sprintf("lora weights, burst %d", k)), 0o644); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 20*time.Second, fmt.Sprintf("generation %d", k), func() bool { return r.records(t) >= k+1 })
		time.Sleep(300 * time.Millisecond)
	}
	r.waitHeld(t, burst, 1, 2, 3)

	// Custodian 1 is lost. The replacement stands for the machine of the
	// reserve and the two that stayed, under one re-dealing.
	procs[0].kill()
	set := []*custodianHost{spare, r.custodians[1], r.custodians[2]}
	waitFor(t, 150*time.Second, "the replacement to stand for the machine of the reserve and the two that stayed", func() bool {
		inForce := ""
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
	// It deals the machine that came in what the rule names of the burst:
	// fewer than the custodians hold, no more than a word names.
	dealtOf := func() map[uint64]bool {
		dealt := map[uint64]bool{}
		for _, sc := range setChangesOf(t, spare) {
			for _, g := range sc.Generations {
				dealt[g.Generation] = true
			}
		}
		return dealt
	}
	waitFor(t, 60*time.Second, "the replacement's generations in force for the machine that came in", func() bool { return dealtOf()[0] })
	if dealt := dealtOf(); len(dealt) > sentinel.MaxWordHeld || len(dealt) >= burst+1 {
		t.Fatalf("the machine that came in was dealt %d generations of %d: %v", len(dealt), burst+1, dealt)
	}

	// The chain, under the sentinel's key, and the generation the cutoff is
	// to fall just past: of the burst, not the first of its run, with time
	// before the next, and late enough to wait for.
	seed, err := os.ReadFile(r.seed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.SigningKeyFromSeed(crypto.SuiteEd25519, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zeroize()
	chain, _, err := sentinel.ReadChain(r.outbox, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	rule := sentinel.Retention{Retain: 2, Quarantine: quarantine}
	pick := -1
	for i := 1; i+1 < len(chain); i++ {
		run, _ := rule.Anchor(chain[:i+1], chain[i].SealedAt)
		if run > 0 && run != chain[i].Generation && chain[i+1].SealedAt.Sub(chain[i].SealedAt) >= 700*time.Millisecond &&
			chain[i].SealedAt.Add(quarantine).After(time.Now().Add(5*time.Second)) {
			pick = i
			break
		}
	}
	if pick < 0 {
		t.Fatal("no generation of the burst for the cutoff to fall past")
	}
	time.Sleep(time.Until(chain[pick].SealedAt.Add(quarantine + 150*time.Millisecond)))
	procs[1].kill()
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}
	c, _, err := sentinel.ReadCompromise(r.outbox, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	cutoff := c.DetectedAt.Add(-quarantine)
	if h, _, err := sentinel.ReadHeartbeat(r.outbox, key.Public()); err == nil && h.At.After(c.DetectedAt) {
		cutoff = h.At.Add(-quarantine)
	}
	if chain[pick].SealedAt.After(cutoff) || !chain[pick+1].SealedAt.After(cutoff) {
		t.Fatalf("the cutoff %s is not just past generation %d, sealed %s", cutoff, chain[pick].Generation, chain[pick].SealedAt)
	}
	anchor, ok := rule.Anchor(chain, cutoff)
	if !ok || anchor == chain[pick].Generation || !dealtOf()[anchor] || dealtOf()[chain[pick].Generation] {
		t.Fatalf("the anchor %d (%v), past generation %d; dealt to the machine that came in: %v", anchor, ok, chain[pick].Generation, dealtOf())
	}

	// The machine that came in and custodian 3 release their shares of the
	// anchor; the standby restores it, EXACT, and steps back from nothing.
	var restored string
	for _, c := range []*custodianHost{spare, r.custodians[2]} {
		var rep custodianReport
		waitFor(t, 2*jobTimeout, c.kid+"'s report of the restore", func() bool {
			raw, err := os.ReadFile(reports[c.kid])
			return err == nil && json.Unmarshal(raw, &rep) == nil && rep.Status == "restored"
		})
		if rep.Genome == nil || rep.Genome.Generation != anchor || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" ||
			rep.Custody == nil || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed || len(rep.Custody.SteppedBack) != 0 {
			t.Fatalf("%s: %+v, genome %+v, custody %+v", c.kid, rep, rep.Genome, rep.Custody)
		}
		restored = rep.Genome.KeyID
	}
	got, err := os.ReadFile(filepath.Join(r.restored, restored, "adapter", "adapter_model.safetensors"))
	if want := fmt.Sprintf("lora weights, burst %d", anchor); err != nil || string(got) != want {
		t.Fatalf("the standby restored %q (%v), want %q", got, err, want)
	}

	// The hosts stop on SIGTERM, and every log verifies.
	for _, p := range []*proc{procs[2], spareRun} {
		if _, killed := p.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", p.name)
		}
	}
	for _, c := range append(append([]*custodianHost{}, r.custodians...), r.reserve...) {
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("%s's audit log does not verify", c.kid)
		}
	}
}
