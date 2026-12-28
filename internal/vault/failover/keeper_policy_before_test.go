// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// policyWith is the rig's policy a serial later, with the machine of the
// reserve given in place 1 and no reserve — the next policy as the
// operator signs it after a replacement left that machine there, or names
// it there itself —, and the verifiers of its custodians' chips.
func (q *quorum) policyWith(spare int) (Policy, CustodianVerifiers) {
	q.t.Helper()
	p := q.pol
	p.Schema, p.Signature = "", nil
	custody := *p.Custody
	custody.Custodians = append([]Custodian(nil), p.Custody.Custodians...)
	custody.Custodians[0] = p.Custody.Reserve[spare]
	custody.Custodians[0].Index = 1
	custody.Reserve = nil
	p.Serial, p.Custody = p.Serial+1, &custody
	signed, err := Sign(p, q.operator)
	must(q.t, err)
	v, err := signed.CustodianVerifiers(simulatedAnchor)
	must(q.t, err)
	return signed, v
}

// A record the sentinel dealt under a policy before the keeper's is held
// to that policy's set, never to the keeper's own (Keeper.takeBefore; ADR
// 0042, decisions 4 and 8). Under the next policy, the machine a
// replacement of the policy before brought into place 1 takes nothing of a
// generation dealt under that policy, whose share of place 1 is the first
// custodian's, and finds no fault: the generation comes to it by the
// replacement. The machine the operator's next policy names in place 1 by
// itself, with no re-dealing, cannot take that share and says so: the
// sentinel seals the state anew for it. A custodian that stayed, and had
// taken nothing of the generation under the policy before, takes its own
// share under the next, once its copy holds the shares file the record
// names: another file there is nothing found. A machine of the next
// policy's reserve that a re-dealing asks into place 1 finds nothing of its
// own in the record, and no fault. A keeper under a policy before the one a
// record names holds the record to no set yet, and finds no fault.
func TestKeeper_ARecordOfThePolicyBeforeIsHeldToThatPolicysSet(t *testing.T) {
	q := newQuorum(t)
	q.withReserve(3)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	q.holder.set(func(h *holder) { h.fail = context.DeadlineExceeded })
	tend(t, ks[0], ks[1])
	q.sentinel(context.Background())
	gen0 := q.next([]*Keeper{ks[0], ks[1], nil}, 1, "weights v1")
	tend(t, ks[0], ks[1])
	r, err := q.pol.Replacement(q.pol.Set(), 1, 1)
	must(t, err)
	under := func(c *custodian, p Policy, v CustodianVerifiers) *Keeper {
		t.Helper()
		cfg := q.keeperConfigOf(c, clock)
		cfg.Policy, cfg.CustodianKeys.Verifiers = p, v
		k, err := NewKeeper(cfg)
		must(t, err)
		tend(t, k)
		return k
	}

	in := q.reserve[0]
	q.stood(in, 1, r)
	next, v := q.policyWith(0)
	k := under(in, next, v)
	if got := kindsOf(in); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 0 {
		t.Fatalf("the machine a replacement brought into place 1, under the next policy: %v", got)
	}
	if w := wordOf(t, k.Word()); len(w.Faults) != 0 || len(w.Held) != 0 || !k.others[gen0.KeyID] {
		t.Fatalf("its word: %+v; generation 0 set aside as the replaced machine's: %v", w, k.others[gen0.KeyID])
	}

	named := q.reserve[1]
	named1, v1 := q.policyWith(1)
	k1 := under(named, named1, v1)
	if got := kindsOf(named); got[audit_event.KindCustodyFault] != 1 || got[audit_event.KindKeyShareHeld] != 0 {
		t.Fatalf("the machine the next policy names in place 1 by itself: %v", got)
	}
	if w := wordOf(t, k1.Word()); len(w.Faults) != 1 {
		t.Fatalf("its word: %+v", w)
	}

	// A machine of the next policy's reserve that a re-dealing under it asks
	// into place 1 has its place by that re-dealing: nothing of the record
	// is its own, and nothing is a fault.
	spare := q.reserve[2]
	withSpare := next
	withSpare.Schema, withSpare.Signature = "", nil
	sc := *withSpare.Custody
	sc.Reserve = []Custodian{q.pol.Custody.Reserve[2]}
	withSpare.Custody = &sc
	withSpare, err = Sign(withSpare, q.operator)
	must(t, err)
	cfg := q.keeperConfigOf(spare, clock)
	cfg.Policy, cfg.CustodianKeys.Verifiers, cfg.Place = withSpare, v, 1
	ksp, err := NewKeeper(cfg)
	must(t, err)
	tend(t, ksp)
	if got := kindsOf(spare); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 0 {
		t.Fatalf("a machine of the next policy's reserve asked into place 1: %v", got)
	}

	c3 := q.custodians[2]
	earlier := q.pol
	earlier.Schema, earlier.Signature = "", nil
	earlier.Serial--
	earlier, err = Sign(earlier, q.operator)
	must(t, err)
	under(c3, earlier, q.verifiers)
	if got := kindsOf(c3); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 0 {
		t.Fatalf("custodian three under a policy before the record's: %v", got)
	}
	// Under the next policy, its copy holding another shares file than the
	// record names — its envelope damaged by whoever carries the copy —:
	// nothing is found against the dealing, and nothing taken
	// (sentinel.ErrOtherShares).
	whole := c3.outbox
	c3.outbox = t.TempDir()
	copyOutbox(t, whole, c3.outbox)
	spoilShare(t, filepath.Join(c3.outbox, gen0.Custody.Shares), 3)
	under(c3, next, v)
	if got := kindsOf(c3); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 0 {
		t.Fatalf("custodian three under the next policy, its copy holding another shares file than the record names: %v", got)
	}
	c3.outbox = whole
	under(c3, next, v)
	if got := kindsOf(c3); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 1 {
		t.Fatalf("custodian three, which stayed, under the next policy: %v", got)
	}
}
