// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// sharings is a keeper as its machine's opening is made of it: what it
// holds, or why it cannot say.
type sharings struct {
	held []HeldGeneration
	err  error
}

func (s sharings) Sharings() ([]HeldGeneration, error) { return s.held, s.err }

// The opening of a machine with more than one keeper names what they hold
// together, as one machine holds it (MergeHeld; ADR 0042, decision 8).
// After a failover the keeper of the standby's chain, which the machine
// answers with, holds generation 3 by what a re-dealing made; the keeper of
// the primary's chain, closed, holds generation 2 by its sentinel's sharing
// and by what the machine joined in the re-dealing, and generation 3 as the
// first does. The opening names generation 2 before generation 3, and the
// sentinel's sharing of generation 2 first — not the first keeper's list
// and then the second's, which names generation 3 before generation 2 and
// is no opening (statement). A keeper that cannot say what it holds is the
// opening's error.
func TestKeepers_AnOpeningNamesWhatTheyHoldTogether(t *testing.T) {
	sharing := func(keyID, redealing string, serial uint64, stood int) HeldSharing {
		t.Helper()
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		must(t, err)
		_, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
		must(t, err)
		return HeldSharing{Holding: statement.Holding{KeyID: keyID, Sharing: cm.ID(), Commitments: cm}, Redealing: redealing, Serial: serial, Stood: stood}
	}
	g2, g3 := "genome-000000000002-g2-000000000002", "genome-000000000003-g3-000000000003"
	redealing := strings.Repeat("ab", 32)
	sealed2, joined2, made3 := sharing(g2, "", 0, 0), sharing(g2, redealing, 4, 12), sharing(g3, redealing, 4, 12)
	standby := sharings{held: []HeldGeneration{{KeyID: g3, Generation: 3, Sharings: []HeldSharing{made3}}}}
	closed := sharings{held: []HeldGeneration{
		{KeyID: g2, Generation: 2, Sharings: []HeldSharing{sealed2, joined2}},
		{KeyID: g3, Generation: 3, Sharings: []HeldSharing{made3}},
	}}

	said, err := openingOfAll([]sharer{standby, closed})
	must(t, err)
	if want := []statement.Holding{sealed2.Holding, joined2.Holding, made3.Holding}; !reflect.DeepEqual(said, want) {
		t.Fatalf("the opening names %+v, want %+v", said, want)
	}

	cannot := errors.New("the store of re-dealings is not read")
	if _, err := openingOfAll([]sharer{standby, sharings{err: cannot}}); !errors.Is(err, cannot) {
		t.Fatalf("a keeper that cannot say what it holds: %v", err)
	}
}

// What two keepers hold together after a failover can be more than one
// opening names (statement.MaxGenerations), though each names no more than
// a word does: the opening, and what a round deals, name every generation
// of the first keeper — the chain the sentinel deals on — and of the next
// the newest that fit. A generation both hold costs no room. An opening of
// more was refused by every reader, and the re-dealing stood for nobody.
func TestKeepers_WhatTwoHoldFitsOneOpening(t *testing.T) {
	redealing := strings.Repeat("ab", 32)
	of := func(from, n int) (sharings, []string) {
		var out sharings
		var ids []string
		for g := from; g < from+n; g++ {
			dek := make([]byte, 32)
			_, err := rand.Read(dek)
			must(t, err)
			_, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
			must(t, err)
			keyID := fmt.Sprintf("genome-%012d-g%d-%012d", g, g, g)
			out.held = append(out.held, HeldGeneration{KeyID: keyID, Generation: uint64(g), Sharings: []HeldSharing{
				{Holding: statement.Holding{KeyID: keyID, Sharing: cm.ID(), Commitments: cm}, Redealing: redealing, Serial: 4, Stood: 12}}})
			ids = append(ids, keyID)
		}
		return out, ids
	}
	standby, standbyIDs := of(100, 40)
	closed, closedIDs := of(0, 50)
	// The closed keeper holds two of the standby's too.
	closed.held = append(closed.held, standby.held[:2]...)
	closedIDs = append(closedIDs, standbyIDs[:2]...)
	said, err := openingOfAll([]sharer{standby, closed})
	must(t, err)
	named := map[string]bool{}
	for _, h := range said {
		named[h.KeyID] = true
	}
	if len(named) != statement.MaxGenerations {
		t.Fatalf("the opening names %d generations, want %d", len(named), statement.MaxGenerations)
	}
	for _, id := range standbyIDs {
		if !named[id] {
			t.Fatalf("the opening does not name the first keeper's %s", id)
		}
	}
	for i, id := range closedIDs[:50] {
		if want := i >= 50-(statement.MaxGenerations-40); named[id] != want {
			t.Fatalf("the closed keeper's %s: named %v, want %v", id, named[id], want)
		}
	}
	dealt := roundOf([][]string{standbyIDs, closedIDs})
	if len(dealt) != statement.MaxGenerations {
		t.Fatalf("a round deals %d generations, want %d", len(dealt), statement.MaxGenerations)
	}
	for _, id := range dealt {
		if !named[id] {
			t.Fatalf("a round deals %s, which the opening does not name", id)
		}
	}
}

// chainsRead is a keeper as it says which chain a generation is of: what
// it has read of the machine's log.
type chainsRead map[string]replace.Chain

func (l chainsRead) ChainOf(keyID string) replace.Chain { return l[keyID] }

// Which chain a generation is of — what a machine names in its dealings and
// on its records of a re-dealing (replace.Member.Chain) — its own log says,
// as its keepers have read it: every keeper reads the one log, each as far
// as its last pass, and the first that has the generation says. Nothing
// says it of a generation that is on no keeper's reading of the log.
func TestKeepers_WhichChainAGenerationIsOf(t *testing.T) {
	standbys, primarys := replace.Chain{Sentinel: "sentinel-00000000000000a1"}, replace.Chain{Sentinel: "sentinel-00000000000000a2"}
	// Under a fleet a chain is a sentinel's in a turn (ADR 0044, decision 2):
	// the turn comes with it.
	turn := uint64(4)
	ofATurn := replace.Chain{Sentinel: "sentinel-00000000000000a3", Turn: &turn}
	tends := chainsRead{"taken-from-the-standbys": standbys, "read-by-both": standbys, "read-apart": standbys, "of-a-turn": ofATurn}
	closed := chainsRead{"taken-from-the-primarys": primarys, "read-by-both": standbys, "read-by-the-second-alone": primarys, "read-apart": primarys}
	for keyID, want := range map[string]replace.Chain{
		"taken-from-the-standbys":  standbys,
		"taken-from-the-primarys":  primarys,
		"read-by-both":             standbys,
		"read-by-the-second-alone": primarys,
		"read-apart":               standbys, // the keeper that tends is asked first
		"of-a-turn":                ofATurn,
		"on-no-log":                {},
	} {
		if got := chainAmong(keyID, []chainsRead{tends, closed}); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s is of the chain %+v, want %+v", keyID, got, want)
		}
	}
	if chainAmong("taken-from-the-primarys", []chainsRead{tends}).Named() {
		t.Fatal("a keeper that has not read it says which chain a generation is of")
	}
	if chainAmong("taken-from-the-primarys", []chainsRead(nil)).Named() {
		t.Fatal("with no keeper something says which chain a generation is of")
	}
}

// told is a keeper as the keepers of a machine have it pass: what each of
// its passes puts on the log, in turn; how often it was told that
// something was put there beside it; and how often it had been told when
// each of its passes began.
type told struct {
	puts    []uint64
	put     uint64
	changed int
	began   []int
	err     error
}

func (k *told) Tend(context.Context) error {
	if n := len(k.began); n < len(k.puts) {
		k.put += k.puts[n]
	}
	k.began = append(k.began, k.changed)
	return k.err
}

func (k *told) Recorded() uint64 { return k.put }
func (k *told) Changed()         { k.changed++ }

// The keepers of a machine read one log, the machine's. When a pass of one
// has put something on it — a share taken, a fault, a destruction —, each
// of the others is told before its own next pass, and reads the log on
// then: what one took with a key the others count that key by (Keeper).
// The keeper that put it there is not told of its own records, and nobody
// is told of a pass that put nothing there. A pass that fails is a pass
// still: the others are told of what it put on the log before it failed,
// each passes, and the error is the round's.
func TestKeepers_AKeeperIsToldWhenAnotherPutSomethingOnTheLog(t *testing.T) {
	tends, closed, before := &told{puts: []uint64{1, 0, 2}}, &told{puts: []uint64{0, 3, 0}}, &told{}
	keepers := []*told{tends, closed, before}
	for round, want := range [][3][]int{
		// The keeper that tends took a share: the two beside it are told
		// before they pass.
		{{0}, {1}, {1}},
		// The keeper of the closed chain destroyed a key: the keeper that
		// tends is told for its next pass, the third for this one.
		{{0, 0}, {1, 1}, {1, 2}},
		{{0, 0, 1}, {1, 1, 2}, {1, 2, 3}},
		// A round that put nothing on the log tells nobody.
		{{0, 0, 1, 1}, {1, 1, 2, 2}, {1, 2, 3, 3}},
	} {
		must(t, tendEach(t.Context(), keepers))
		for i, k := range keepers {
			if !slices.Equal(k.began, want[i]) {
				t.Fatalf("round %d, keeper %d: how often it had been told when each of its passes began: %v, want %v", round+1, i+1, k.began, want[i])
			}
		}
	}
	if got := []int{tends.changed, closed.changed, before.changed}; !slices.Equal(got, []int{1, 2, 3}) {
		t.Fatalf("how often each keeper was told: %v", got)
	}

	failing, last := &told{puts: []uint64{1}, err: errors.New("the copy of the standby's outbox is not read")}, &told{}
	if err := tendEach(t.Context(), []*told{failing, last}); !errors.Is(err, failing.err) {
		t.Fatalf("a round with a pass that failed: %v", err)
	}
	if !slices.Equal(last.began, []int{1}) {
		t.Fatalf("the keeper after one whose pass failed: told %v when its passes began; it was to be told of what that pass put on the log, and pass", last.began)
	}
	if failing.changed != 0 {
		t.Fatalf("the keeper whose pass failed was told %d times of its own records", failing.changed)
	}
	must(t, tendEach(t.Context(), []*told(nil)))
}

// A machine with no keeper — one of the reserve that no re-dealing has
// asked in yet — holds nothing: its opening names nothing, a round of it
// deals nothing, it has no record of a generation and says no chain of
// one; asked for a share, it says it holds none, and gives no share of
// nothing.
func TestKeepers_AMachineWithNoKeeperHoldsNothing(t *testing.T) {
	var none Keepers
	keyID := "genome-000000000002-g2-000000000002"
	if opening, err := none.Holdings(); err != nil || len(opening) != 0 {
		t.Fatalf("the opening of a machine with no keeper names %+v (%v)", opening, err)
	}
	if dealt, err := none.Held(); err != nil || len(dealt) != 0 {
		t.Fatalf("a round of a machine with no keeper deals %v (%v)", dealt, err)
	}
	if _, ok := none.Sealed(keyID); ok {
		t.Fatal("a machine with no keeper has the sentinel's record of a generation")
	}
	if c := none.ChainOf(keyID); c.Named() {
		t.Fatalf("a machine with no keeper says the chain %+v", c)
	}
	if _, err := none.ShareOf(keyID, strings.Repeat("ab", 32)); !errors.Is(err, errNoKeeper) {
		t.Fatalf("a machine with no keeper asked for a share: %v", err)
	}
	must(t, none.Tend(t.Context()))
	none.Changed()
}
