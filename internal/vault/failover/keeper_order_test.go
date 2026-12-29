// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// heldOf is what a keeper holds of a genome key by its Sharings: the
// sharings, in order, each as its ID and the re-dealing that made it —
// none for what the sentinel dealt.
func heldOf(t *testing.T, k *Keeper, keyID string) [][2]string {
	t.Helper()
	held, err := k.Sharings()
	must(t, err)
	var out [][2]string
	for _, g := range held {
		if g.KeyID != keyID {
			continue
		}
		for _, s := range g.Sharings {
			if s.KeyID != keyID || s.Commitments.ID() != s.Sharing {
				t.Fatalf("%s: the sharing %.12s is given as of %s, with the commitments of %.12s", keyID, s.Sharing, s.KeyID, s.Commitments.ID())
			}
			out = append(out, [2]string{s.Sharing, s.Redealing})
		}
	}
	return out
}

// namedBy is what a keeper's opening names: each sharing by its genome key
// and its ID, in order.
func namedBy(t *testing.T, k *Keeper) [][2]string {
	t.Helper()
	said, err := Keepers{k}.Holdings()
	must(t, err)
	var out [][2]string
	for _, h := range said {
		out = append(out, [2]string{h.KeyID, h.Sharing})
	}
	return out
}

// What a custodian holds of a generation is its machine's to say, in one
// order for every keeper of the machine (ADR 0042, decision 8;
// Keeper.checked). Of a chain before the policy in force: a re-dealing of
// the chain's own policy stands for custodian two and puts generation 0 in
// force for it; then a re-dealing of the policy after it — the one in
// force — stands for it and puts generation 0 in force anew. The share of
// the first sharing is kept still. The keeper of that chain holds
// generation 0 by the second sharing alone, names that, and gives nothing
// of the first: it is the sharing the second replaced, and no sharing
// joined after it. A record of a policy after the one in force, and one
// that names another machine in custodian two's place, are none of the
// machine's: neither changes what it holds.
func TestKeeper_OfAChainBeforeTheSharingALaterPolicyPutInForceIsTheOneHeld(t *testing.T) {
	q := newQuorum(t)
	q.withReserve(2)
	clock := shared_time.NewSystemClock()
	machines, err := q.pol.MachineVerifiers(simulatedAnchor)
	must(t, err)
	ks := q.keepers(clock)
	q.holder.set(func(h *holder) { h.fail = context.DeadlineExceeded })
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	c2, kept := q.custodians[1], redealt{}

	r1, err := q.pol.Replacement(q.pol.Set(), 3, 1)
	must(t, err)
	q.stood(c2, 2, r1)
	first := q.inForce(c2, 2, r1.ID(), gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), kept)

	in := q.pol.Serial + 1
	later := strings.Repeat("22", 32)
	to := []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: string(c2.kid)}, {Place: 3, ID: "reserve-1"}}
	q.laterRecord(c2, in, 2, to, later, []replace.RedealtGeneration{})
	second := madeIn(t, kept, later, gen0.KeyID, 2)
	q.laterRecord(c2, in, 2, to, later, []replace.RedealtGeneration{{Generation: gen0.Generation, KeyID: gen0.KeyID, Sharing: first.ID(), NewSharing: second.ID()}})
	// None of the machine's: of a policy after the one in force, and of
	// another machine in its place.
	after, other := strings.Repeat("33", 32), strings.Repeat("44", 32)
	q.laterRecord(c2, in+1, 2, to, after, []replace.RedealtGeneration{{Generation: gen0.Generation, KeyID: gen0.KeyID, Sharing: second.ID(),
		NewSharing: madeIn(t, kept, after, gen0.KeyID, 2).ID()}})
	elsewhere := []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: "reserve-1"}, {Place: 3, ID: string(c2.kid)}}
	q.laterRecord(c2, in, 2, elsewhere, other, []replace.RedealtGeneration{{Generation: gen0.Generation, KeyID: gen0.KeyID, Sharing: second.ID(),
		NewSharing: madeIn(t, kept, other, gen0.KeyID, 2).ID()}})

	cfg := q.underConfig(2, clock, in, kept)
	var k *Keeper
	cfg.Machines, cfg.Shows = machines, showsAll(&k)
	k, err = NewKeeper(cfg)
	must(t, err)
	tend(t, k)
	if got, want := heldOf(t, k, gen0.KeyID), [][2]string{{second.ID(), later}}; !slices.Equal(got, want) {
		t.Fatalf("generation 0 is held by %v; by the later re-dealing's sharing alone, %v, was to be", got, want)
	}
	if got, want := namedBy(t, k), [][2]string{{gen0.KeyID, second.ID()}}; !slices.Equal(got, want) {
		t.Fatalf("its opening names %v; %v was to be", got, want)
	}
	if _, err := k.ShareOf(gen0.KeyID, first.ID()); err == nil {
		t.Fatal("it gives its share of the sharing the later re-dealing replaced")
	}
}

// The keeper of the policy in force holds what a re-dealing of a policy
// before it made, which this policy inherits, as it holds what this
// policy's own re-dealings make (ADR 0042, decision 8, under the
// operator's next policy). Custodian one is replaced by the first machine
// of the reserve under the rig's policy; the re-dealing stands for
// custodian two, which has joined its share of generation 0's new sharing,
// in force by nothing yet. Under the operator's next policy, which names the
// set the re-dealing left and inherits it, custodian two's keeper holds
// generation 0 by the sentinel's sharing and by the one it joined, in that
// order, and names both.
//
// A re-dealing of the policy in force comes after the one it inherits,
// whatever order they came to stand for the machine in. Custodian three's
// log has a re-dealing of the next policy — the first machine of the
// reserve lost in its turn, replaced by the second — stand for it before
// the inherited one does; it has joined a share of generation 0 in each.
// The newest sharing it holds is the one the next policy's re-dealing made:
// that is the one that left the machine it replaced out.
func TestKeeper_OfThePolicyInForceWhatAnInheritedRedealingMadeIsHeldBeforeThePolicysOwn(t *testing.T) {
	q := newQuorum(t)
	q.withReserve(2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	q.holder.set(func(h *holder) { h.fail = context.DeadlineExceeded })
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	r1, err := q.pol.Replacement(q.pol.Set(), 1, 1)
	must(t, err)

	// The next policy: the first machine of the reserve in place 1, the
	// second its reserve.
	p := q.pol
	p.Schema, p.Signature = "", nil
	custody := *p.Custody
	custody.Custodians = append([]Custodian(nil), p.Custody.Custodians...)
	custody.Custodians[0] = p.Custody.Reserve[0]
	custody.Custodians[0].Index = 1
	custody.Reserve = []Custodian{p.Custody.Reserve[1]}
	p.Serial, p.Custody = p.Serial+1, &custody
	next, err := Sign(p, q.operator)
	must(t, err)
	if !slices.Equal(next.Set(), r1.To) {
		t.Fatalf("the next policy names the set %v; the re-dealing left %v", next.Set(), r1.To)
	}
	verifiers, err := next.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	machines, err := next.MachineVerifiers(simulatedAnchor)
	must(t, err)
	under := func(c *custodian, kept redealt) *Keeper {
		t.Helper()
		cfg := q.keeperConfigOf(c, clock)
		var k *Keeper
		cfg.Policy, cfg.CustodianKeys.Verifiers, cfg.Redealt, cfg.Inherited = next, verifiers, kept, []string{r1.ID()}
		cfg.Machines, cfg.Shows = machines, showsAll(&k)
		k, err := NewKeeper(cfg)
		must(t, err)
		tend(t, k)
		return k
	}
	sealed := gen0.Custody.Commitments.ID()

	c2, kept2 := q.custodians[1], redealt{}
	q.stood(c2, 2, r1)
	joined := madeIn(t, kept2, r1.ID(), gen0.KeyID, 2)
	k2 := under(c2, kept2)
	if got, want := heldOf(t, k2, gen0.KeyID), [][2]string{{sealed, ""}, {joined.ID(), r1.ID()}}; !slices.Equal(got, want) {
		t.Fatalf("custodian two holds generation 0 by %v; %v was to be", got, want)
	}
	if got, want := namedBy(t, k2), [][2]string{{gen0.KeyID, sealed}, {gen0.KeyID, joined.ID()}}; !slices.Equal(got, want) {
		t.Fatalf("custodian two's opening names %v; %v was to be", got, want)
	}

	c3, kept3 := q.custodians[2], redealt{}
	own, err := next.Replacement(next.Set(), 1, 1)
	must(t, err)
	q.stood(c3, 3, own)
	q.stood(c3, 3, r1)
	inherited, made := madeIn(t, kept3, r1.ID(), gen0.KeyID, 3), madeIn(t, kept3, own.ID(), gen0.KeyID, 3)
	k3 := under(c3, kept3)
	if got, want := heldOf(t, k3, gen0.KeyID), [][2]string{{sealed, ""}, {inherited.ID(), r1.ID()}, {made.ID(), own.ID()}}; !slices.Equal(got, want) {
		t.Fatalf("custodian three holds generation 0 by %v; %v was to be", got, want)
	}
}

// The keepers of one machine hold its sharings in one order, the machine's
// (MergeHeld; ADR 0042, decision 8). Under the rig's policy custodian three
// is replaced by the first machine of the reserve: the replacement stands
// for custodian two and puts generation 0 in force for it. The operator's
// next policy names the second machine of the reserve in place three, by
// itself — it inherits nothing of the replacement —, and a re-dealing of it
// stands for custodian two, which has joined its share of generation 0 in
// it. The keeper of the policy in force holds generation 0 by the one it
// joined alone: the replacement is none of its policy's, and the key of
// the sentinel's envelope went when the replacement put its sharing in
// force. The keeper of the rig's chain as a chain before the policy in
// force holds it by what the replacement put in force and by the one
// joined. What the machine holds is the two, the replacement's first,
// given in either order: the next policy's re-dealing is the newer.
func TestKeeper_TheKeepersOfOneMachineHoldItsSharingsInOneOrder(t *testing.T) {
	q := newQuorum(t)
	q.withReserve(2)
	clock := shared_time.NewSystemClock()
	machines, err := q.pol.MachineVerifiers(simulatedAnchor)
	must(t, err)
	ks := q.keepers(clock)
	q.holder.set(func(h *holder) { h.fail = context.DeadlineExceeded })
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	c2, kept := q.custodians[1], redealt{}
	r1, err := q.pol.Replacement(q.pol.Set(), 3, 1)
	must(t, err)
	q.stood(c2, 2, r1)
	first := q.inForce(c2, 2, r1.ID(), gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), kept)

	// The next policy: the second machine of the reserve in place three,
	// and the first the reserve.
	p := q.pol
	p.Schema, p.Signature = "", nil
	custody := *p.Custody
	custody.Custodians = append([]Custodian(nil), p.Custody.Custodians...)
	custody.Custodians[2] = p.Custody.Reserve[1]
	custody.Custodians[2].Index = 3
	custody.Reserve = []Custodian{p.Custody.Reserve[0]}
	p.Serial, p.Custody = p.Serial+1, &custody
	next, err := Sign(p, q.operator)
	must(t, err)
	if slices.Equal(next.Set(), r1.To) {
		t.Fatal("the next policy names the set the replacement left: the test is of one that does not")
	}
	r2, err := next.Replacement(next.Set(), 1, 1)
	must(t, err)
	q.stood(c2, 2, r2)
	joined := madeIn(t, kept, r2.ID(), gen0.KeyID, 2)

	nextVerifiers, err := next.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	nextMachines, err := next.MachineVerifiers(simulatedAnchor)
	must(t, err)
	cfg := q.keeperConfigOf(c2, clock)
	var inForce, before *Keeper
	cfg.Policy, cfg.CustodianKeys.Verifiers, cfg.Redealt = next, nextVerifiers, kept
	cfg.Machines, cfg.Shows = nextMachines, showsAll(&inForce)
	inForce, err = NewKeeper(cfg)
	must(t, err)
	tend(t, inForce)
	ucfg := q.underConfig(2, clock, next.Serial, kept)
	ucfg.Machines, ucfg.Shows = machines, showsAll(&before)
	before, err = NewKeeper(ucfg)
	must(t, err)
	tend(t, before)

	if got, want := heldOf(t, inForce, gen0.KeyID), [][2]string{{joined.ID(), r2.ID()}}; !slices.Equal(got, want) {
		t.Fatalf("the keeper of the policy in force holds generation 0 by %v; %v was to be", got, want)
	}
	if got, want := heldOf(t, before, gen0.KeyID), [][2]string{{first.ID(), r1.ID()}, {joined.ID(), r2.ID()}}; !slices.Equal(got, want) {
		t.Fatalf("the keeper of the chain before the policy in force holds generation 0 by %v; %v was to be", got, want)
	}
	a, err := inForce.Sharings()
	must(t, err)
	b, err := before.Sharings()
	must(t, err)
	want := []string{first.ID(), joined.ID()}
	for order, of := range map[string][][]HeldGeneration{"the policy in force's first": {a, b}, "the chain before's first": {b, a}} {
		held, err := MergeHeld(of...)
		must(t, err)
		var got []string
		for _, g := range held {
			if g.KeyID == gen0.KeyID {
				for _, s := range g.Sharings {
					got = append(got, s.Sharing)
				}
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: the machine holds generation 0 by %v; %v was to be", order, got, want)
		}
	}

	// As the machine has its keepers (Keepers): its opening is what the two
	// hold together, a round deals generation 0 once, and its share of
	// generation 0 in the replacement's sharing comes from the keeper of the
	// chain before, which holds it — the keeper of the policy in force, asked
	// first, does not.
	machine := Keepers{inForce, before}
	opening, err := machine.Holdings()
	must(t, err)
	merged, err := MergeHeld(a, b)
	must(t, err)
	if !reflect.DeepEqual(opening, OpeningOf(merged)) {
		t.Fatalf("the machine's opening names %+v; the two hold %+v together", opening, OpeningOf(merged))
	}
	dealt, err := machine.Held()
	must(t, err)
	if n := slices.Index(dealt, gen0.KeyID); n < 0 || slices.Contains(dealt[n+1:], gen0.KeyID) {
		t.Fatalf("a round of the machine deals %v: generation 0 once was to be", dealt)
	}
	if _, err := inForce.ShareOf(gen0.KeyID, first.ID()); err == nil {
		t.Fatal("the keeper of the policy in force gives a share of the replacement's sharing: the test is of one that does not")
	}
	share, err := machine.ShareOf(gen0.KeyID, first.ID())
	must(t, err)
	if want, err := before.ShareOf(gen0.KeyID, first.ID()); err != nil || !reflect.DeepEqual(share, want) {
		t.Fatalf("the machine's share of generation 0 in the replacement's sharing is not the one the keeper of the chain before holds (%v)", err)
	}
}
