// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// A machine gives whoever asks the part of its lineage it can show (ADR
// 0042, decision 9): the re-dealings up to the last whose step, and every
// step before it, carries the records that it stands of as many members of
// its new set as the policy's threshold — what a reader holds every step
// to. A re-dealing stands for a machine by its own record first, and the
// others' come with later rounds: a lineage with that step in it is one no
// reader takes, the steps before it lost with it. So while a second
// replacement stands for one machine on its own record alone, that machine
// gives the lineage of the first, which holds and ends in the set the first
// left, and the last re-dealing it can show (Replacements.Shows) is the
// first; once the second carries the records of the threshold, every
// machine gives both, and can show the second.
func TestReplacing_AMachineGivesThePartOfItsLineageItCanShow(t *testing.T) {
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

	delete(x.carrier, one.named.Endpoint)
	r2, err := x.pol.Replacement(r1.To, 1, 2)
	must(t, err)
	in2 := x.wire(x.reserve[1], 1, nil)
	named := x.pol.Named(x.machines)
	given := func(m *replacer) replace.Lineage {
		t.Helper()
		raw, err := m.rs.Lineage()
		must(t, err)
		var l replace.Lineage
		must(t, json.Unmarshal(raw, &l))
		return l
	}

	// The rounds of the second replacement, one machine at a time, until it
	// stands for one of them.
	ms := []*replacer{two, in1, in2}
	var first *replacer
	for step := 0; first == nil; step++ {
		if step == 300 {
			t.Fatal("the second replacement did not come to stand for any machine in 300 single rounds")
		}
		m := ms[step%len(ms)]
		x.round(m, r2)
		if x.stands(m, r2) {
			first = m
		}
	}
	// Its keeper reads its own record at its next round, while the others
	// have taken none: the second replacement stands for it, on its own
	// record alone.
	x.round(first, r2)
	if _, by := first.keeper.Lineage(); len(by) == 0 || by[len(by)-1] != r2.ID() {
		t.Fatalf("%s's keeper has not read that the second replacement stands for it: %v", first.c.kid, by)
	}
	member, err := first.rs.c.member(r2, nil)
	must(t, err)
	own, err := member.Standing()
	must(t, err)
	if len(own.Stands) >= x.pol.Custody.Threshold {
		t.Fatalf("the second replacement stands for %s on %d records; the test shows nothing", first.c.kid, len(own.Stands))
	}
	l := given(first)
	set, err := named.Set(l)
	if err != nil || len(l.Steps) != 1 || l.Steps[0].Redealing.ID() != r1.ID() || !slices.Equal(set, r1.To) {
		t.Fatalf("while the second replacement stands for %s on its own record, it gives %d re-dealings, the set %+v: %v", first.c.kid, len(l.Steps), set, err)
	}
	if shows := first.rs.Shows(); shows != r1.ID() {
		t.Fatalf("the last re-dealing %s can show is %.12s; the first replacement is %.12s", first.c.kid, shows, r1.ID())
	}
	// That step in the lineage is one no reader takes, and the first with it.
	whole := replace.Lineage{Schema: replace.LineageSchema, Steps: append(slices.Clone(l.Steps), own)}
	if _, err := named.Set(whole); err == nil || !strings.Contains(err.Error(), "fewer than the policy's threshold") {
		t.Fatalf("a lineage whose last step carries one record that it stands: %v", err)
	}

	// Once it carries the records of the threshold, the machine gives both.
	x.replaced(r2, ms, gen0.KeyID)
	for _, m := range ms {
		l := given(m)
		set, err := named.Set(l)
		if err != nil || len(l.Steps) != 2 || !slices.Equal(set, r2.To) || m.rs.Shows() != r2.ID() {
			t.Fatalf("once the second replacement stands for all, %s gives %d re-dealings, the set %+v, and can show %.12s last: %v", m.c.kid, len(l.Steps), set, m.rs.Shows(), err)
		}
	}
}
