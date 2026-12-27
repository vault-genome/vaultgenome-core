// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"slices"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// What of a replacement keeps the generations a machine holds from coming
// in force for it (Replacements.Waiting). Of a replacement the machine
// keeps nothing of, nothing waits, and asking keeps nothing of it. While
// the machine that comes in takes no part, the generation the custodians
// that stay hold waits, the replacement not standing: on that machine's
// acceptance of the openings, at least. Once every machine takes its
// rounds and the replacement is in force, nothing waits.
func TestReplacing_WhatWaitsInAReplacement(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	waiting := func(m *replacer) replace.Waiting {
		t.Helper()
		held, err := m.keeper.Held()
		must(t, err)
		w, err := m.rs.Waiting(r, held)
		must(t, err)
		return w
	}
	if w := waiting(one); len(w.Generations) != 0 || !w.Stood.IsZero() {
		t.Fatalf("of a replacement custodian one keeps nothing of: %+v", w)
	}
	if got, err := one.rs.Taking(); err != nil || len(got) != 0 {
		t.Fatalf("asked what waits in a replacement it keeps nothing of, custodian one came to keep it: %v %v", idsOf(got), err)
	}

	in := x.wire(x.reserve[0], 3, nil)
	for range 3 {
		x.round(one, r)
		x.round(two, r)
	}
	w := waiting(one)
	if len(w.Generations) != 1 || w.Generations[0].KeyID != gen0.KeyID || !w.Stood.IsZero() || !slices.Contains(w.Agreements, 3) {
		t.Fatalf("what waits at custodian one while the machine that comes in takes no part: %+v", w)
	}

	x.replaced(r, []*replacer{one, two, in}, gen0.KeyID)
	for _, m := range []*replacer{one, two} {
		if w := waiting(m); len(w.Generations) != 0 || w.Stood.IsZero() {
			t.Fatalf("what waits at %s once the replacement is in force: %+v", m.c.kid, w)
		}
	}
}
