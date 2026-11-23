// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// heldRig makes what keepers hold: genome keys of a generation, sharings
// of them, and what a keeper says it holds of a key.
type heldRig struct{ t *testing.T }

// key is a genome key of generation n; of another key of that generation
// for a seed other than n.
func (heldRig) key(n uint64, seed int) string {
	return fmt.Sprintf("genome-%012x-g%d-%012x", seed, n, seed)
}

// sharing is a sharing of a key, made by the re-dealing named — none for
// what the sentinel dealt —, which stands at the place given under the
// policy serial given.
func (r heldRig) sharing(keyID, redealing string, serial uint64, stood int) HeldSharing {
	r.t.Helper()
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	must(r.t, err)
	_, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
	must(r.t, err)
	return HeldSharing{Holding: statement.Holding{KeyID: keyID, Sharing: cm.ID(), Commitments: cm}, Redealing: redealing, Serial: serial, Stood: stood}
}

// of is what a keeper holds of one generation.
func of(keyID string, n uint64, sharings ...HeldSharing) HeldGeneration {
	return HeldGeneration{KeyID: keyID, Generation: n, Sharings: sharings}
}

// names are the sharings an opening names, by key and ID.
func names(held []statement.Holding) [][2]string {
	var out [][2]string
	for _, h := range held {
		out = append(out, [2]string{h.KeyID, h.Sharing})
	}
	return out
}

// named is a sharing as an opening names it.
func named(s HeldSharing) [2]string { return [2]string{s.KeyID, s.Sharing} }

// A machine's opening is what all its keepers hold, as one machine holds it
// (MergeHeld, OpeningOf; ADR 0042, decision 8). After a failover the keeper
// of the standby's chain is the one the machine answers with; beside it the
// keeper of the primary's chain, closed, and of a chain before the policy.
// The standby's keeper holds generation 2 by what a re-dealing of the
// policy before made, and generation 3 by what its sentinel dealt; the
// closed keeper holds generation 1 by its sentinel's sharing and the one
// the machine joined in this policy's re-dealing, and generation 2 as the
// standby's keeper does; the keeper of the chain before the policy holds
// generation 2 by what a re-dealing of its own policy made and then by the
// other re-dealing's. Given
// in the order a tending has them — the standby's first —, the machine
// holds generation 1 by the sentinel's sharing and then the joined one,
// generation 2 by the two re-dealings' in the order they stand, and
// generation 3 by the sentinel's; its opening names generations 1 and 2 in
// that order, and not generation 3, which it holds by the sentinel's
// sharing alone.
func TestMergeHeld_IsWhatTheMachineHoldsInOneOrder(t *testing.T) {
	r := heldRig{t}
	// The keys of later generations sort first by their names: the order is
	// by the generations.
	g1, g2, g3 := r.key(1, 9), r.key(2, 5), r.key(3, 1)
	before, inherited, own := strings.Repeat("aa", 32), strings.Repeat("bb", 32), strings.Repeat("cc", 32)
	sealed1, joined1 := r.sharing(g1, "", 0, 0), r.sharing(g1, own, 3, 40)
	older2, made2 := r.sharing(g2, before, 1, 7), r.sharing(g2, inherited, 2, 21)
	sealed3 := r.sharing(g3, "", 0, 0)
	standby := []HeldGeneration{of(g2, 2, made2), of(g3, 3, sealed3)}
	closed := []HeldGeneration{of(g1, 1, sealed1, joined1), of(g2, 2, made2)}
	earlier := []HeldGeneration{of(g2, 2, older2, made2)}

	held, err := MergeHeld(standby, closed, earlier)
	must(t, err)
	want := []HeldGeneration{of(g1, 1, sealed1, joined1), of(g2, 2, older2, made2), of(g3, 3, sealed3)}
	if len(held) != len(want) {
		t.Fatalf("the machine holds %d generations; %d were to be", len(held), len(want))
	}
	for i := range want {
		if held[i].KeyID != want[i].KeyID || held[i].Generation != want[i].Generation || !slices.EqualFunc(held[i].Sharings, want[i].Sharings, func(a, b HeldSharing) bool {
			return a.Sharing == b.Sharing && a.Redealing == b.Redealing
		}) {
			t.Fatalf("generation %d: %+v; %+v was to be", want[i].Generation, held[i], want[i])
		}
	}
	said, err := OpeningOf(held)
	must(t, err)
	if got, want := names(said), [][2]string{named(sealed1), named(joined1), named(older2), named(made2)}; !slices.Equal(got, want) {
		t.Fatalf("the opening names %v; %v was to be", got, want)
	}

	// Of one generation an opening names the newest it may: five sharings,
	// the newest four.
	more := []HeldSharing{r.sharing(g1, "", 0, 0)}
	for i := range 4 {
		more = append(more, r.sharing(g1, strings.Repeat(fmt.Sprint(i+1), 64), 3, 10*(i+1)))
	}
	if statement.MaxHeld != 4 {
		t.Fatalf("an opening names %d sharings of a generation: the test is of four", statement.MaxHeld)
	}
	held, err = MergeHeld([]HeldGeneration{of(g1, 1, more[0], more[1], more[2])}, []HeldGeneration{of(g1, 1, more[3], more[4])})
	must(t, err)
	said, err = OpeningOf(held)
	must(t, err)
	if got, want := names(said), [][2]string{named(more[1]), named(more[2]), named(more[3]), named(more[4])}; !slices.Equal(got, want) {
		t.Fatalf("of five sharings the opening names %v; %v was to be", got, want)
	}
}

// What a machine cannot say exactly it does not name (MergeHeld,
// OpeningOf): two sharings of the sentinel's for one key, one sharing at two
// places in what the machine holds, one key at two generations, and two
// keys of one generation each held by a sharing a re-dealing made. Each is
// an error that names the generation. A second key of a generation held by
// the sentinel's sharing alone is not named, and is no error.
func TestMergeHeld_WhatTheMachineCannotSayExactlyIsAnError(t *testing.T) {
	r := heldRig{t}
	g1 := r.key(1, 1)
	redealing := strings.Repeat("aa", 32)
	sealed, made := r.sharing(g1, "", 0, 0), r.sharing(g1, redealing, 2, 9)
	moved := made
	moved.Stood = 11
	for why, c := range map[string]struct {
		of   [][]HeldGeneration
		want string
	}{
		"two sharings of the sentinel's":           {[][]HeldGeneration{{of(g1, 1, sealed)}, {of(g1, 1, r.sharing(g1, "", 0, 0))}}, "two sharings the sentinel dealt"},
		"one sharing at two places":                {[][]HeldGeneration{{of(g1, 1, made)}, {of(g1, 1, moved)}}, "two places in what it holds"},
		"one sharing made by two re-dealings":      {[][]HeldGeneration{{of(g1, 1, made)}, {of(g1, 1, HeldSharing{Holding: made.Holding, Redealing: strings.Repeat("bb", 32), Serial: 2, Stood: 9})}}, "two places in what it holds"},
		"one key at two generations":               {[][]HeldGeneration{{of(g1, 1, made)}, {of(g1, 4, made)}}, "as generation 1 and as generation 4"},
		"the sentinel's sharing as a re-dealing's": {[][]HeldGeneration{{of(g1, 1, sealed)}, {of(g1, 1, HeldSharing{Holding: sealed.Holding, Redealing: redealing, Serial: 2, Stood: 9})}}, "two places in what it holds"},
	} {
		if _, err := MergeHeld(c.of...); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), g1) {
			t.Fatalf("%s: %v", why, err)
		}
	}

	twin := r.key(1, 99)
	held, err := MergeHeld([]HeldGeneration{of(g1, 1, made)}, []HeldGeneration{of(twin, 1, r.sharing(twin, redealing, 2, 12))})
	must(t, err)
	if _, err := OpeningOf(held); err == nil || !strings.Contains(err.Error(), "two genome keys of generation 1") || !strings.Contains(err.Error(), g1) || !strings.Contains(err.Error(), twin) {
		t.Fatalf("two keys of one generation, each held by what a re-dealing made: %v", err)
	}
	held, err = MergeHeld([]HeldGeneration{of(g1, 1, made)}, []HeldGeneration{of(twin, 1, r.sharing(twin, "", 0, 0))})
	must(t, err)
	said, err := OpeningOf(held)
	must(t, err)
	if got, want := names(said), [][2]string{named(made)}; !slices.Equal(got, want) {
		t.Fatalf("a second key of generation 1, held by the sentinel's sharing alone: the opening names %v", got)
	}
}
