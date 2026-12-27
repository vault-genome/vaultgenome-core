// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// What the operator's next policy inherits of a replacement (ADR 0042,
// decisions 4 and 8; the models redeal-next-policy*.pv): custodian three
// is lost and replaced by the first machine of the reserve, and the
// replacement deals generation 0 anew. The operator signs the next policy
// with the set the replacement left: each of its members finds the
// replacement inherited (InheritedRedealings), and its keeper under the
// next policy holds a record that names the replacement to the next
// policy's own set (SetIn) and gives its share of generation 0 that the
// replacement made (Redealt) — the share its keeper under the policy
// before gives. A keeper under the next policy that was not given the
// replacement knows neither. A next policy that puts another machine in
// place three, or pins another measurement for the machine there, inherits
// nothing.
func TestCustodians_TheNextPolicyInheritsAReplacement(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)

	// The next policy, as the operator signs it: the set the replacement
	// left, and the rest of the reserve.
	next := func(edit func(*Policy)) Policy {
		t.Helper()
		p := x.pol
		p.Schema, p.Signature, p.Serial = "", nil, x.pol.Serial+1
		c := *x.pol.Custody
		comes := c.Reserve[0]
		comes.Index = 3
		c.Custodians = []Custodian{c.Custodians[0], c.Custodians[1], comes}
		c.Reserve = slices.Clone(c.Reserve[1:])
		p.Custody = &c
		if edit != nil {
			edit(&p)
		}
		signed, err := Sign(p, x.operator)
		must(t, err)
		return signed
	}
	keeperUnder := func(m *replacer, pol Policy, inherited []string) *Keeper {
		t.Helper()
		verifiers, err := pol.CustodianVerifiers(simulatedAnchor)
		must(t, err)
		machines, err := pol.MachineVerifiers(simulatedAnchor)
		must(t, err)
		cfg := x.keeperConfigOf(m.c, x.clock)
		cfg.Policy, cfg.CustodianKeys.Verifiers = pol, verifiers
		cfg.Machines, cfg.Redealt, cfg.Shown = machines, KeptShares(m.store), m.store.Lineage
		cfg.Shows = func() string { return "" }
		cfg.Inherited = inherited
		k, err := NewKeeper(cfg)
		must(t, err)
		return k
	}
	inheritedBy := func(m *replacer, pol Policy) []string {
		t.Helper()
		machines, err := pol.MachineVerifiers(simulatedAnchor)
		must(t, err)
		got, err := InheritedRedealings(pol, machines, m.store, string(m.c.kid), nil)
		must(t, err)
		return got
	}

	// Under the policy it was made under, the replacement is that policy's
	// own: nothing is inherited, and nothing is said.
	var said bytes.Buffer
	for _, m := range []*replacer{one, two, in1} {
		got, err := InheritedRedealings(x.pol, x.machines, m.store, string(m.c.kid), slog.New(slog.NewTextHandler(&said, nil)))
		must(t, err)
		if len(got) != 0 || said.Len() != 0 {
			t.Fatalf("%s finds %v inherited by the policy the replacement was made under, and says %q", m.c.kid, got, said.String())
		}
	}

	pol2 := next(nil)
	for _, m := range []*replacer{one, two, in1} {
		inherited := inheritedBy(m, pol2)
		if !slices.Equal(inherited, []string{r1.ID()}) {
			t.Fatalf("%s finds %v inherited by the next policy; the replacement is %.12s", m.c.kid, inherited, r1.ID())
		}
		k := keeperUnder(m, pol2, inherited)
		set, _, known := k.SetIn(r1.ID())
		if !known || len(set) != 3 {
			t.Fatalf("%s's keeper under the next policy holds the replacement's set: %v, %+v", m.c.kid, known, set)
		}
		for i, c := range set {
			if c.SigningKeyID != pol2.Custody.Custodians[i].SigningKeyID || c.Index != uint32(i+1) {
				t.Fatalf("%s's keeper under the next policy has the replacement leave %+v; the next policy names %+v", m.c.kid, set, pol2.Custody.Custodians)
			}
		}
		was, err := m.keeper.Redealt(gen0.KeyID)
		must(t, err)
		now, err := k.Redealt(gen0.KeyID)
		must(t, err)
		if len(was.Shares) != 1 || len(now.Shares) != 1 || now.Of[0].ID() != was.Of[0].ID() || now.Unopened != nil {
			t.Fatalf("%s's share of generation 0 that the replacement made: %d under the policy before, %d under the next (%v)", m.c.kid, len(was.Shares), len(now.Shares), now.Unopened)
		}
		held, err := k.Held()
		must(t, err)
		if !slices.Contains(held, gen0.KeyID) {
			t.Fatalf("%s's keeper under the next policy holds %v", m.c.kid, held)
		}

		// Not given the replacement, a keeper under the next policy knows
		// neither its set nor its shares.
		bare := keeperUnder(m, pol2, nil)
		if _, _, known := bare.SetIn(r1.ID()); known {
			t.Fatalf("%s's keeper under the next policy, given nothing inherited, knows the replacement's set", m.c.kid)
		}
		if made, err := bare.Redealt(gen0.KeyID); err != nil || len(made.Shares) != 0 {
			t.Fatalf("%s's keeper under the next policy, given nothing inherited, gives %d shares that the replacement made (%v)", m.c.kid, len(made.Shares), err)
		}
	}

	// Another machine in place three; the machine there pinned to another
	// measurement.
	another := next(func(p *Policy) {
		c := *p.Custody
		comes := x.pol.Custody.Reserve[1]
		comes.Index = 3
		c.Custodians = []Custodian{c.Custodians[0], c.Custodians[1], comes}
		c.Reserve = nil
		p.Custody = &c
	})
	pinned := next(func(p *Policy) {
		c := *p.Custody
		c.Custodians = slices.Clone(c.Custodians)
		c.Custodians[2].Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))}
		p.Custody = &c
	})
	for name, pol := range map[string]Policy{"another machine in place three": another, "another measurement pinned for the machine there": pinned} {
		for _, m := range []*replacer{one, two, in1} {
			if got := inheritedBy(m, pol); len(got) != 0 {
				t.Fatalf("%s: %s finds %v inherited", name, m.c.kid, got)
			}
		}
	}
}

// A failover under the operator's next policy after a replacement (ADR
// 0042, decisions 4 and 8): custodian three is lost and replaced by the
// first machine of the reserve, which deals generation 0 anew; the
// sentinel seals the state anew for the set the replacement left, as
// generation 1, and deals generation 2 to it. The primary is lost to an
// intruder, and the operator signs the next policy — its custodians the
// set the replacement left, no reserve — for the standby that is to
// restore. Custodian two and the machine that came in, each under the next
// policy with what it inherits, decide by themselves and release their
// shares of generation 2, which the sentinel dealt to the set the
// replacement left; the standby, under the next policy, assembles the key
// from the two, restores the generation and gates it; each confirms its
// own release. Under the next policy and given nothing it inherits, a
// custodian knows no set the replacement left, and holds the record that
// names it in its own place (finding N7): custodian two releases its share
// of generation 2 all the same.
func TestCustodians_FailOverUnderTheNextPolicyAfterAReplacement(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	x.lineages = lineagesAt(x.carrier)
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
	x.dealtTo(x.sealedAnewFor(r1), set)
	gen2 := x.next([]*Keeper{one.keeper, two.keeper, in1.keeper}, 3, "weights v2")
	x.dealtTo(gen2, set)
	if gen2.Custody.InForce != r1.ID() {
		t.Fatalf("generation %d's record names the set by %q", gen2.Generation, gen2.Custody.InForce)
	}
	x.compromise(results, gen2)

	// The next policy: the set the replacement left, and no reserve.
	next := x.pol
	next.Schema, next.Signature, next.Serial = "", nil, x.pol.Serial+1
	custody := *x.pol.Custody
	comes := custody.Reserve[0]
	comes.Index = 3
	custody.Custodians, custody.Reserve = []Custodian{custody.Custodians[0], custody.Custodians[1], comes}, nil
	next.Custody = &custody
	next, err = Sign(next, x.operator)
	must(t, err)
	machines, err := next.MachineVerifiers(simulatedAnchor)
	must(t, err)
	verifiers, err := next.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	inherited := map[*replacer][]string{}
	for _, m := range set {
		inherited[m], err = InheritedRedealings(next, machines, m.store, string(m.c.kid), nil)
		must(t, err)
	}
	x.pol, x.verifiers, x.machines = next, verifiers, machines

	// The standby the next policy names hears its custodians.
	resolver, indices := custodianKeys{}, map[ids.KeyID]uint32{}
	for _, m := range set {
		place := uint32(0)
		for _, c := range next.Custody.Custodians {
			if c.SigningKeyID == string(m.c.kid) {
				place = c.Index
			}
		}
		resolver[m.c.kid], indices[m.c.kid] = m.c.vk, place
	}
	x.serve(resolver, &crosscloud.Custody{Threshold: next.Custody.Threshold, Custodians: indices})

	// Each custodian's keeper under the next policy, with what it inherits.
	under := func(m *replacer, inherits []string) *Keeper {
		t.Helper()
		cfg := x.keeperConfigOf(m.c, x.clock)
		cfg.Machines, cfg.Redealt, cfg.Shown = x.machines, KeptShares(m.store), m.store.Lineage
		cfg.Shows = func() string { return "" }
		cfg.Inherited = inherits
		k, err := NewKeeper(cfg)
		must(t, err)
		return k
	}
	tr := NewWatcher(next, x.outbox, time.Now, nil).Observe()
	if tr == nil {
		t.Fatal("no trigger under the next policy")
	}
	bare, err := New(x.configOf(two.c, func(cfg *Config) { cfg.Held = under(two, nil) }))
	must(t, err)
	if v, err := bare.vouchKey(context.Background(), *tr, ids.KeyID(gen2.KeyID)); err != nil || len(v.shares) != 1 || keyshare.Commitments(v.shares[0].Share.Commitments).ID() != gen2.Custody.Commitments.ID() || v.shares[0].Share.Index != 2 {
		t.Fatalf("the record of a set a replacement left, under the next policy, to a custodian given nothing it inherits: %+v, %v", v.shares, err)
	}

	reports, errs := make([]Report, 2), make([]error, 2)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	for n, m := range []*replacer{two, in1} {
		ex, err := New(x.configOf(m.c, func(cfg *Config) { cfg.Held = under(m, inherited[m]) }))
		must(t, err)
		wg.Add(1)
		go func() {
			defer wg.Done()
			reports[n], errs[n] = ex.Run(ctx)
		}()
	}
	wg.Wait()
	x.restoredBy(reports, errs, gen2, gen2.Custody.Commitments.ID(), two, in1)
	if got := x.restored(gen2.KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
	for _, rep := range reports {
		if rep.PolicySerial != next.Serial {
			t.Fatalf("a failover under policy serial %d; the next policy is %d", rep.PolicySerial, next.Serial)
		}
	}
}

// The operator's next policy names the set a replacement left and pins
// another measurement for custodian one, under its key: it inherits nothing
// of the replacement, for what custodian one accepted in it was attested at
// the measurement before (decision 8). The sentinel seals nothing anew for
// that — the next policy names the machines its newest record names (ADR
// 0042, decision 9) —, and no custodian of the next policy knows the set the
// replacement left: each holds the newest record in its own place (finding
// N7). Custodian two and the machine that came in release their shares of
// generation 2, which the sentinel dealt them, and the standby assembles
// the key from the two, restores the generation and gates it. Were the
// record no word to them, the failover would wait on it for good.
func TestCustodians_UnderANextPolicyThatPinsAnotherMeasurementTheNewestGenerationIsReleased(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	x.lineages = lineagesAt(x.carrier)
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
	x.dealtTo(x.sealedAnewFor(r1), set)
	gen2 := x.next([]*Keeper{one.keeper, two.keeper, in1.keeper}, 3, "weights v2")
	x.dealtTo(gen2, set)
	if gen2.Custody.InForce != r1.ID() {
		t.Fatalf("generation %d's record names the set by %q", gen2.Generation, gen2.Custody.InForce)
	}
	x.compromise(results, gen2)

	// The next policy: the set the replacement left, no reserve, and another
	// measurement for custodian one.
	next := x.pol
	next.Schema, next.Signature, next.Serial = "", nil, x.pol.Serial+1
	custody := *x.pol.Custody
	comes := custody.Reserve[0]
	comes.Index = 3
	moved := custody.Custodians[0]
	moved.Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))}
	custody.Custodians, custody.Reserve = []Custodian{moved, custody.Custodians[1], comes}, nil
	next.Custody = &custody
	next, err = Sign(next, x.operator)
	must(t, err)
	machines, err := next.MachineVerifiers(simulatedAnchor)
	must(t, err)
	verifiers, err := next.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	for _, m := range set {
		got, err := InheritedRedealings(next, machines, m.store, string(m.c.kid), nil)
		must(t, err)
		if len(got) != 0 {
			t.Fatalf("%s inherits %v under a policy that pins another measurement for custodian one", m.c.kid, got)
		}
	}
	x.pol, x.verifiers, x.machines = next, verifiers, machines

	resolver, indices := custodianKeys{}, map[ids.KeyID]uint32{}
	for _, m := range set {
		place := uint32(0)
		for _, c := range next.Custody.Custodians {
			if c.SigningKeyID == string(m.c.kid) {
				place = c.Index
			}
		}
		resolver[m.c.kid], indices[m.c.kid] = m.c.vk, place
	}
	x.serve(resolver, &crosscloud.Custody{Threshold: next.Custody.Threshold, Custodians: indices})
	under := func(m *replacer) *Keeper {
		t.Helper()
		cfg := x.keeperConfigOf(m.c, x.clock)
		cfg.Machines, cfg.Redealt, cfg.Shown = x.machines, KeptShares(m.store), m.store.Lineage
		cfg.Shows = func() string { return "" }
		k, err := NewKeeper(cfg)
		must(t, err)
		return k
	}

	reports, errs := make([]Report, 2), make([]error, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for n, m := range []*replacer{two, in1} {
		ex, err := New(x.configOf(m.c, func(cfg *Config) { cfg.Held = under(m) }))
		must(t, err)
		wg.Add(1)
		go func() {
			defer wg.Done()
			reports[n], errs[n] = ex.Run(ctx)
		}()
	}
	wg.Wait()
	x.restoredBy(reports, errs, gen2, gen2.Custody.Commitments.ID(), two, in1)
	if got := x.restored(gen2.KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
}
