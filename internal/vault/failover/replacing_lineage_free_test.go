// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"slices"
	"testing"
)

// A machine gives the lineage of its set to whoever asks (Lineage), and
// reads it from the store with the lock of the rounds free: a round of a
// re-dealing, or the keeper's pass, does not wait while somebody reads it —
// anybody may ask, and as often as it likes (finding A4-8). What it gives
// is the lineage all the same: held to the policy, it shows the set the
// replacement left.
func TestReplacements_TheLineageIsReadWithTheRoundsFree(t *testing.T) {
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)

	read, free := 0, false
	lineageRead = func(rs *Replacements) {
		read++
		if rs.mu.TryLock() {
			free = true
			rs.mu.Unlock()
		}
	}
	t.Cleanup(func() { lineageRead = nil })
	raw, err := two.rs.Lineage()
	must(t, err)
	if read != 1 || !free {
		t.Fatalf("the lineage was read %d time(s); the rounds' lock free while it was: %v", read, free)
	}
	custody, err := x.pol.SentinelCustody(x.machines)
	must(t, err)
	in, err := custody.SetOf(raw)
	must(t, err)
	if !slices.Equal(in.Redealings, []string{r1.ID()}) {
		t.Fatalf("the lineage given shows the re-dealings %v", in.Redealings)
	}
}
