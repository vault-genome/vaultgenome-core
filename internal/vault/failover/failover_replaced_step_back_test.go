// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// A failover that steps back, after a replacement (ADR 0042, decisions 6 and
// 8). Custodian three is lost, and the first machine of the reserve takes
// its place; the sentinel deals the generations after that to the set the
// replacement left. Under the policy's quarantine the newest of them was
// sealed too late to be vouched for, and the standby counts no cutoff — its
// copy of the outbox holds no word of the sentinel's —: it names that one.
// The primary is lost to an intruder, and custodian one with it. Custodian
// two and the machine that came in each
// refuse the newest generation; on the refusals of the two — one of them the
// machine in place 3 of the set in force, which the policy names in its
// reserve and not among its custodians — the standby steps back and names
// the generation before; the two give that key, and each confirms the
// restore: the receipt's account of the step back is held to the set in
// force, as the standby counted it, and not to the policy's own.
func TestCustodians_FailOverThatStepsBackAfterAReplacement(t *testing.T) {
	x := newReplacingRig(t, 1)
	x.standbyNoCutoff.Store(true)
	quarantine := stepBackQuarantine()
	x.resign(func(p *Policy) { p.QuarantineSeconds = int64(quarantine / time.Second) })
	var err error
	x.verifiers, err = x.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	x.machines, err = x.pol.MachineVerifiers(simulatedAnchor)
	must(t, err)
	x.lineages = lineagesAt(x.carrier)
	// The standby hears the set in force under the policy as it is signed
	// now.
	x.followingStandby()
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)

	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	tend(t, one.keeper, two.keeper, in1.keeper)
	x.inForceAt(r1)
	set := []*replacer{one, two, in1}
	after := []*Keeper{one.keeper, two.keeper, in1.keeper}
	x.dealtTo(x.sealedAnewFor(r1), set)
	// Generation 2 is the first of its run: it is sealed a segment of the
	// quarantine or more after generation 1 was sealed anew for the set.
	time.Sleep(segmentOf(quarantine, x.pol.Custody.Retain()))
	gen2 := x.next(after, 3, "weights v2")
	x.dealtTo(gen2, set)
	// Generation 2 is sealed before the quarantine, generation 3 within it.
	time.Sleep(quarantine + 500*time.Millisecond)
	gen3 := x.next(after, 4, "weights v3")
	x.dealtTo(gen3, set)
	seen := x.compromise(results, gen3)
	// The drill's premise, by the cutoff the sentinel's last word sets:
	// generation 2 sealed by it, and generation 3 after it.
	if cutoff := seen.Add(-quarantine); gen2.SealedAt.After(cutoff) || !gen3.SealedAt.After(cutoff) {
		t.Fatalf("the intruder was seen at %s, which puts the cutoff at %s; generation 2 was sealed at %s and generation 3 at %s, %s before the intruder was seen: not one by the cutoff and one after it",
			seen.Format(time.RFC3339Nano), cutoff.Format(time.RFC3339Nano), gen2.SealedAt.Format(time.RFC3339Nano), gen3.SealedAt.Format(time.RFC3339Nano), seen.Sub(gen3.SealedAt))
	}

	reports, errs := x.failOver(two, in1)
	for n, m := range []*replacer{two, in1} {
		must(t, errs[n])
		rep := reports[n]
		if rep.Status != StatusRestored || rep.Genome == nil || rep.Genome.KeyID != gen2.KeyID || rep.Custody == nil || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed {
			t.Fatalf("%s: %+v, genome %+v, custody %+v", m.c.kid, rep, rep.Genome, rep.Custody)
		}
		back := rep.Custody.SteppedBack
		if len(back) != 1 || back[0].KeyID != gen3.KeyID || back[0].Generation != gen3.Generation || len(back[0].Refusals) != 2 {
			t.Fatalf("%s: what the standby stepped back from, by the receipt: %+v", m.c.kid, back)
		}
		for i, by := range []*replacer{two, in1} {
			f := back[0].Refusals[i]
			if f.Index != by.keeper.Index() || f.Custodian != string(by.c.kid) || f.RefusalID == "" || !strings.Contains(f.Reason, "after the cutoff") {
				t.Fatalf("%s: refusal %d by the receipt: %+v; the machine in place %d of the set in force is %s", m.c.kid, i, f, by.keeper.Index(), by.c.kid)
			}
		}
		if len(rep.Custody.Released) != 1 || string(rep.Custody.Released[0]) != gen2.KeyID {
			t.Fatalf("%s released %v", m.c.kid, rep.Custody.Released)
		}
	}
	if got := x.restored(gen2.KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
}

// The set a receipt's account of a step back is held to is the set in force
// for the custodian as its log has it when it confirms: its keeper reads
// the log on, as it stands, and says the set then. A log that cannot be
// read on is no set, and nothing is confirmed by it. Under a policy with no
// reserve no set but the policy's own is ever in force.
func TestCustodian_TheSetInForceIsItsKeepersOnceTheLogIsReadOn(t *testing.T) {
	q := newQuorum(t)
	q.withReserve(1)
	c2, spare := q.custodians[1], q.reserve[0]
	in := []Custodian{q.pol.Custody.Custodians[0], q.pol.Custody.Custodians[1], q.pol.Custody.Reserve[0]}
	in[2].Index = 3
	held := &fakeHeld{inForce: in}
	ex, err := New(q.configOf(c2, func(cfg *Config) { cfg.Held, cfg.Lineage = held, noRedealing }))
	must(t, err)
	got, err := ex.inForceNow()
	must(t, err)
	if len(got) != 3 || got[2].SigningKeyID != string(spare.kid) || got[2].Index != 3 || held.read != 1 || held.given != len(c2.audit.Events()) || held.unread {
		t.Fatalf("the set in force: %+v; the log read on %d times, %d events given of %d, a set asked for before that %v", got, held.read, held.given, len(c2.audit.Events()), held.unread)
	}
	held.readOn = errors.New("the log does not read")
	if _, err := ex.inForceNow(); err == nil || !strings.Contains(err.Error(), "the set in force for this custodian, as its log has it now: the log does not read") {
		t.Fatalf("with a log that cannot be read on: %v", err)
	}
	// And a receipt's account of a step back is held to nothing then: it is
	// not confirmed.
	if err := ex.steppedBack(OpenDecision{}, c2.audit.Events(), nil)(nil); err == nil || !strings.Contains(err.Error(), "the log does not read") {
		t.Fatalf("a receipt's account of a step back, with a log that cannot be read on: %v", err)
	}

	plain := newQuorum(t)
	alone, err := plain.executorWith(2, nil)
	must(t, err)
	got, err = alone.inForceNow()
	must(t, err)
	if len(got) != 3 || got[2].SigningKeyID != plain.pol.Custody.Custodians[2].SigningKeyID {
		t.Fatalf("under a policy with no reserve the set in force is %+v, want the policy's own", got)
	}
}

// stepBackQuarantine is the policy's quarantine in this drill: a second,
// and five under the race detector. Generation 3 is dealt to the set and
// the intruder is seen within it: under the race detector, with every core
// of a 14-core Mac loaded, that took 0.38 to 0.52 s; on GitHub's runner it
// took longer than a second, and generation 3 fell before the cutoff.
func stepBackQuarantine() time.Duration {
	if raceDetector {
		return 5 * time.Second
	}
	return time.Second
}

// segmentOf is how wide a segment of the quarantine is, as
// sentinel.Retention cuts it: the quarantine over MaxWordHeld - 2 -
// 2·retain segments, rounded up.
func segmentOf(quarantine time.Duration, retain int) time.Duration {
	n := time.Duration(max(sentinel.MaxWordHeld-2-2*retain, 1))
	return (quarantine + n - 1) / n
}
