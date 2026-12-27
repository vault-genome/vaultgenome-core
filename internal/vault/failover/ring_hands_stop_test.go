// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"testing"
)

// The statement of a fleet server whose hand runs names the operator's
// stop list the hand's sentinel holds (ADR 0044, decision 3; ADR 0045,
// decision 3): the one the custodians' words brought — serial 1, the
// drill's —, and not what the server's configuration says.
func TestRing_TheStatementOfAServerWhoseHandRunsNamesItsSentinelsStop(t *testing.T) {
	r := newRing(t)
	r.ownCopies, r.hands = true, true
	r.keepsACopy(1)
	ctx := context.Background()
	r.provisions(1)
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := map[int]*Keeper{}
	for i := 1; i <= 3; i++ {
		ks[i] = r.turnKeeper(i, 0, 1)
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, ks[i])
	}
	r.carry()
	tend(t, ks[1], ks[2], ks[3])
	r.givesWords(0, words)
	r.handRun(1, 0, nil)
	r.heard(1, 0, ks)
	r.marked(1, "trained", 1)
	got, err := r.serverAsks(2).Of(ctx, 1)
	must(t, err)
	if n := got.Statement.StopSerial; n == nil || *n != 1 {
		t.Fatalf("fleet server 1's statement, its hand running: stop serial %v", n)
	}
}
