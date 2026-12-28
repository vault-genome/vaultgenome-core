// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/hex"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// Under a fleet a custodian destroys its keys on the policy's count by
// what servers in two places hold whole, by its own board's count (ADR
// 0044, decision 8): the keeper of the turn the ring is in, over the chains
// of the turns before. The rig for it is below.

// countingRing is the ring at work in turn 0, as atWork has it, with every
// custodian counting what the fleet holds whole on a board of its own and
// its keeper of turn 0 destroying by that count (countingKeeper; edit, when
// given, changes each keeper's wiring): the boards, the keepers, and the
// record of generation 0. Every server of the fleet answers, and holds the
// chain of turn 0.
func countingRing(t *testing.T, edit ...func(i int, cfg *KeeperConfig)) (*ring, map[int]*Board, map[int]*Keeper, sentinel.SealRecord) {
	t.Helper()
	r := newRing(t)
	boards := map[int]*Board{}
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := map[int]*Keeper{}
	for i := 1; i <= 3; i++ {
		boards[i] = r.board(i, nil)
		ks[i] = r.countingKeeper(i, 0, 1, boards[i], func(cfg *KeeperConfig) {
			for _, e := range edit {
				e(i, cfg)
			}
		})
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, ks[i])
	}
	tend(t, ks[1], ks[2], ks[3])
	r.primary(1, 0, r.state, "", words)
	r.heard(1, 0, ks)
	gen0 := r.sealed(1, 0, 0)
	tend(t, ks[1], ks[2], ks[3])
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	return r, boards, ks, gen0
}

// countingKeeper is custodian i's keeper of a turn on a fleet server,
// destroying by what its board counts the fleet holds whole, and saying
// on the custodian's log why it does not.
func (r *ring) countingKeeper(i int, turn uint64, server uint32, b *Board, edit ...func(*KeeperConfig)) *Keeper {
	r.t.Helper()
	cfg := r.turnKeeperConfig(i, turn, server)
	cfg.Held, cfg.Log = b.HeldWhole, slog.New(slog.NewTextHandler(&r.custodians[i-1].log, nil))
	for _, e := range edit {
		e(&cfg)
	}
	k, err := NewKeeper(cfg)
	must(r.t, err)
	return k
}

// sealsNext has the primary of turn 0 seal generation g, once its sentinel
// holds the keepers' words as they stand, and every keeper take its share:
// each generation goes to a key of its own.
func (r *ring) sealsNext(ks map[int]*Keeper, g uint64, weights string) sentinel.SealRecord {
	r.t.Helper()
	r.wordsTaken(1, 0, ks)
	writeModel(r.t, r.state, weights, 1.5, -2)
	rec := r.sealed(1, 0, g)
	tend(r.t, ks[1], ks[2], ks[3])
	return rec
}

// asksAll has every board ask every server again, the pace passed.
func (r *ring) asksAll(boards map[int]*Board) {
	r.t.Helper()
	r.pass(boards[1].every)
	for i := 1; i <= 3; i++ {
		boards[i].Tend(context.Background())
		boards[i].Wait()
	}
}

// keyHeld says whether custodian i holds the key of that tag.
func (r *ring) keyHeld(i int, tag string) bool {
	key, ok := r.store(r.custodians[i-1]).Lookup(tag)
	return ok && key.Held()
}

// dealtTo is the key custodian i's share of a generation was dealt to.
func dealtTo(rec sentinel.SealRecord, i int) string { return rec.Custody.Custodians[i-1].EscrowKey }

// serversCounted are the servers a destruction's record says were counted.
func serversCounted(f *fleetGround) []uint32 {
	var out []uint32
	for _, h := range f.Holders {
		out = append(out, h.Server)
	}
	return out
}

// A custodian destroys a key the policy no longer has it keep once servers
// in two places hold whole, by the statements its own board verified, a
// later generation than every one the key opens (ADR 0044, decision 8). The
// keeper of the turn the ring is in destroys it, on a record that names the
// turn and every server counted; what opens the generation two places
// hold, and the one before it, is kept — however far the custodian's own
// copy of the outbox is ahead of the servers. Before any server is asked,
// and while the servers of one place alone answer, no key goes, and the
// keeper says why.
func TestRingKeeper_DestroysWhatServersInTwoPlacesHoldWhole(t *testing.T) {
	r, boards, ks, gen0 := countingRing(t)
	gen1 := r.sealsNext(ks, 1, "weights v2")
	gen2 := r.sealsNext(ks, 2, "weights v3")
	for i := 1; i <= 3; i++ {
		if d := destructions(t, r.custodians[i-1]); len(d) != 0 || !r.keyHeld(i, dealtTo(gen0, i)) {
			t.Fatalf("custodian %d destroyed %+v before any server was asked", i, d)
		}
	}

	// Fleet server 3 does not answer: the servers of one place hold
	// generation 2 whole, and no key goes.
	r.sites[2].routes.Store(nil)
	r.asksAll(boards)
	tend(t, ks[1], ks[2], ks[3])
	for i := 1; i <= 3; i++ {
		if d := destructions(t, r.custodians[i-1]); len(d) != 0 {
			t.Fatalf("custodian %d destroyed %+v on the servers of one place", i, d)
		}
	}
	if why := ks[1].waiting; !strings.Contains(why, "the servers counted stand in cloud-2 alone") || !strings.Contains(why, "fleet server 3 is not counted") {
		t.Fatalf("custodian one's keeper, the servers of one place counted, waits because %q", why)
	}

	// It answers again: servers in two places hold generation 2 whole. Each
	// custodian destroys the key of generation 0 and keeps those of
	// generations 1 and 2, on records of turn 0 that name every server it
	// counted.
	r.receives(3, 0, 1)
	r.asksAll(boards)
	tend(t, ks[1], ks[2], ks[3])
	for i := 1; i <= 3; i++ {
		if r.keyHeld(i, dealtTo(gen0, i)) || !r.keyHeld(i, dealtTo(gen1, i)) || !r.keyHeld(i, dealtTo(gen2, i)) {
			t.Fatalf("custodian %d holds the keys of generations 0, 1 and 2: %v, %v, %v", i, r.keyHeld(i, dealtTo(gen0, i)), r.keyHeld(i, dealtTo(gen1, i)), r.keyHeld(i, dealtTo(gen2, i)))
		}
		var of *shareDestroyedPayload
		for _, d := range destructions(t, r.custodians[i-1]) {
			if d.Fleet == nil || d.Standby != nil || d.Turn == nil || *d.Turn != 0 {
				t.Fatalf("custodian %d's record of a destruction under a fleet: %+v", i, d)
			}
			if d.EscrowKey == dealtTo(gen0, i) {
				of = &d
			}
		}
		if of == nil {
			t.Fatalf("custodian %d has no record of the destruction of generation 0's key", i)
		}
		if f := of.Fleet; f.Turn != 0 || f.Primary != 1 || f.Generation != gen2.Generation || string(f.KeyID) != gen2.KeyID || f.BundleSHA256 != gen2.BundleSHA256 ||
			!slices.Equal(serversCounted(f), []uint32{2, 3}) || !slices.Equal(of.Generations, []uint64{0}) ||
			!strings.Contains(of.Reason, "servers in two places or more hold generation 2 whole, or a later one, by statements this custodian verified itself") {
			t.Fatalf("custodian %d's record of the destruction of generation 0's key: %+v, fleet %+v", i, of, f)
		}
	}

	// The primary seals two generations more, and no server is asked: by
	// the statements in hand the fleet holds generation 2 whole. The
	// sentinel's records have the custodians keep generations 3 and 4; what
	// the fleet holds has them keep generations 1 and 2 too.
	gen3 := r.sealsNext(ks, 3, "weights v4")
	gen4 := r.sealsNext(ks, 4, "weights v5")
	tend(t, ks[1], ks[2], ks[3])
	for i := 1; i <= 3; i++ {
		for _, g := range []sentinel.SealRecord{gen1, gen2, gen3, gen4} {
			if !r.keyHeld(i, dealtTo(g, i)) {
				t.Fatalf("custodian %d destroyed the key of generation %d, and servers in two places hold generation 2 whole", i, g.Generation)
			}
		}
	}
	// The servers are asked: they hold generation 4 whole, and the keys of
	// generations 1 and 2 go.
	r.asksAll(boards)
	tend(t, ks[1], ks[2], ks[3])
	for i := 1; i <= 3; i++ {
		if r.keyHeld(i, dealtTo(gen1, i)) || r.keyHeld(i, dealtTo(gen2, i)) || !r.keyHeld(i, dealtTo(gen3, i)) || !r.keyHeld(i, dealtTo(gen4, i)) {
			t.Fatalf("custodian %d, servers in two places holding generation 4 whole, holds the keys of generations 1 to 4: %v, %v, %v, %v", i,
				r.keyHeld(i, dealtTo(gen1, i)), r.keyHeld(i, dealtTo(gen2, i)), r.keyHeld(i, dealtTo(gen3, i)), r.keyHeld(i, dealtTo(gen4, i)))
		}
	}
}

// A custodian destroys nothing while a decision of the turn is open on its
// log — the move needs what it restores — or while the operator's stop is
// in force for the ring (ADR 0045, decisions 3 and 7): one that revokes the
// measurement of the primary's sentinel, which its records attest, though
// it leaves every server that holds a generation whole. Once neither
// stands, it destroys as the others did.
func TestRingKeeper_DestroysNothingWhileAMoveIsOpenOrTheStopStands(t *testing.T) {
	r, boards, ks, gen0 := countingRing(t)
	r.sealsNext(ks, 1, "weights v2")
	r.sealsNext(ks, 2, "weights v3")
	r.asksAll(boards)
	one, two := r.custodians[0], r.custodians[1]
	r.decided(one, "custodian-1-d-dec-1", 0, 2)
	ks[1].Changed()
	primary := hex.EncodeToString(r.servers[0].watch.Measurement()) // its sentinel's, which its records attest
	two.stop = revocation.List{Serial: 2, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {primary}}, Reason: "incident review"}
	tend(t, ks[1], ks[2], ks[3])
	if !r.keyHeld(1, dealtTo(gen0, 1)) || len(destructions(t, one)) != 0 {
		t.Fatalf("custodian one destroyed %+v with its decision of turn 0 open", destructions(t, one))
	}
	if !r.keyHeld(2, dealtTo(gen0, 2)) || len(destructions(t, two)) != 0 {
		t.Fatalf("custodian two destroyed %+v under the operator's stop", destructions(t, two))
	}
	if why := ks[2].waiting; why != "the operator's stop list serial 2 is in force for the ring (it revokes the measurement fleet server 1 attests, the primary of turn 0: incident review)" {
		t.Fatalf("custodian two's keeper under the stop waits because %q", why)
	}
	if r.keyHeld(3, dealtTo(gen0, 3)) {
		t.Fatal("custodian three, with no decision open and no stop, kept the key of generation 0")
	}
	keepsUnder(t, ks[2], two, two.stop)

	// The decision closes as not done, and the stop is lifted: each destroys.
	r.cameToNothing(one, "custodian-1-d-dec-1", 0)
	ks[1].Changed()
	two.stop = revocation.List{Serial: 3}
	r.asksAll(boards)
	tend(t, ks[1], ks[2])
	if r.keyHeld(1, dealtTo(gen0, 1)) || r.keyHeld(2, dealtTo(gen0, 2)) {
		t.Fatalf("once neither stands, custodians one and two hold the key of generation 0: %v, %v", r.keyHeld(1, dealtTo(gen0, 1)), r.keyHeld(2, dealtTo(gen0, 2)))
	}
}

// A keeper destroys by a count of its own turn and primary, of a generation
// it trusts by the same key and bundle: a count of another turn, of
// another primary, or of a generation its copy of the outbox does not hold
// so destroys nothing; and a keeper given no count destroys nothing.
func TestRingKeeper_DestroysByACountOfItsOwnChain(t *testing.T) {
	counts := func(edit func(*FleetHeld)) func(*KeeperConfig) {
		return func(cfg *KeeperConfig) {
			held := cfg.Held
			cfg.Held = func() (FleetHeld, error) {
				h, err := held()
				if err == nil && h.Whole != nil {
					edit(&h)
				}
				return h, err
			}
		}
	}
	for what, edit := range map[string]func(*KeeperConfig){
		"another turn":                     counts(func(h *FleetHeld) { h.Turn = 5 }),
		"another primary":                  counts(func(h *FleetHeld) { h.Primary = 2 }),
		"another bundle of the generation": counts(func(h *FleetHeld) { w := *h.Whole; w.BundleSHA256 = strings.Repeat("0", 64); h.Whole = &w }),
		"no count at all":                  func(cfg *KeeperConfig) { cfg.Held = nil },
	} {
		r, boards, ks, gen0 := countingRing(t, func(i int, cfg *KeeperConfig) {
			if i == 1 {
				edit(cfg)
			}
		})
		r.sealsNext(ks, 1, "weights v2")
		r.sealsNext(ks, 2, "weights v3")
		r.asksAll(boards)
		tend(t, ks[1], ks[2], ks[3])
		if d := destructions(t, r.custodians[0]); len(d) != 0 || !r.keyHeld(1, dealtTo(gen0, 1)) {
			t.Errorf("custodian one, by a count of %s, destroyed %+v", what, d)
		}
		if r.keyHeld(3, dealtTo(gen0, 3)) {
			t.Errorf("custodian three, by its own count, kept the key of generation 0 (beside a count of %s)", what)
		}
	}
}

// The keeper of the turn the ring is in counts the keys of the turns
// before, which its custodian tends closed (counted, Before): a
// generation's number goes on from one turn to the next. Once servers in
// two places hold whole a generation of turn 1, each custodian's keeper of
// turn 1 destroys the keys of turn 0's generations the policy no longer
// keeps, on records of turn 1; the keepers of turn 0, closed, count
// nothing.
func TestRingKeeper_OfTheTurnTheRingIsInCountsTheTurnsBefore(t *testing.T) {
	r, boards, ks, gen0 := countingRing(t)
	gen1 := r.sealsNext(ks, 1, "weights v2")
	next, closed, first, restored := r.movesToServerTwo(boards, gen1)

	// Turn 1 seals another generation, and fleet servers 1 and 3 hold the
	// chain of turn 1: servers in two places hold generation 3 whole.
	r.wordsTaken(2, 1, next)
	writeModel(t, restored, "weights v5, trained on server 2", 1.5, -2)
	gen3 := r.sealed(2, 1, 3)
	tend(t, next[1], next[2], next[3])
	r.receives(1, 1, 2)
	r.receives(3, 1, 2)
	r.asksAll(boards)
	tend(t, closed[1], closed[2], closed[3])
	for i := 1; i <= 3; i++ {
		if d := destructions(t, r.custodians[i-1]); len(d) != 0 {
			t.Fatalf("custodian %d's closed keeper of turn 0 destroyed %+v", i, d)
		}
	}
	tend(t, next[1], next[2], next[3])
	for i := 1; i <= 3; i++ {
		if r.keyHeld(i, dealtTo(gen0, i)) || r.keyHeld(i, dealtTo(gen1, i)) || !r.keyHeld(i, dealtTo(first, i)) || !r.keyHeld(i, dealtTo(gen3, i)) {
			t.Fatalf("custodian %d holds the keys of generations 0, 1, 2 and 3: %v, %v, %v, %v", i,
				r.keyHeld(i, dealtTo(gen0, i)), r.keyHeld(i, dealtTo(gen1, i)), r.keyHeld(i, dealtTo(first, i)), r.keyHeld(i, dealtTo(gen3, i)))
		}
		for _, d := range destructions(t, r.custodians[i-1]) {
			if d.Turn == nil || *d.Turn != 1 || d.Sentinel != r.servers[1].id() || d.Fleet == nil || d.Fleet.Turn != 1 || d.Fleet.Primary != 2 ||
				d.Fleet.Generation != gen3.Generation || !slices.Equal(serversCounted(d.Fleet), []uint32{1, 3}) {
				t.Fatalf("custodian %d's record of a destruction by its keeper of turn 1: %+v, fleet %+v", i, d, d.Fleet)
			}
		}
	}
}

// A server a move went to can be lost after its sentinel sealed the turn's
// first generation, and before any custodian has the move as done: each took
// its share, and the decisions come to nothing. While the ring is in the turn
// before, by this custodian's log, the key of that share stays: the others may
// have it that the move is done, and this custodian follows them. Once the
// turn went to another server nobody goes on from what the first one sealed,
// and the keeper of the turn counts it with its own chain, by the turn the log
// names.
func TestRingKeeper_CountsWhatAServerSealedThatDidNotGoOn(t *testing.T) {
	r, boards, ks, _ := countingRing(t)
	gen1 := r.sealsNext(ks, 1, "weights v2")
	there, lost, _ := r.sealsOnServer(2, "d-0", "weights v2", boards, gen1, map[int]*Keeper{})
	tend(t, there[1], there[2], there[3])
	for i := 1; i <= 3; i++ {
		r.cameToNothing(r.custodians[i-1], "d-0", 0)
		ks[i].Changed()
	}
	holds := func(when string, want map[string]bool, of map[string]sentinel.SealRecord) {
		t.Helper()
		for i := 1; i <= 3; i++ {
			for what, rec := range of {
				if got := r.keyHeld(i, dealtTo(rec, i)); got != want[what] {
					t.Errorf("%s, custodian %d holds the key of %s: %v", when, i, what, got)
				}
			}
		}
	}

	// The primary of turn 0 is heard again and goes on; servers in two places
	// hold what it seals.
	of := map[string]sentinel.SealRecord{"generation 1": gen1, "what the lost server sealed as generation 2": lost,
		"generation 2": r.sealsNext(ks, 2, "weights v3"), "generation 3": r.sealsNext(ks, 3, "weights v4"), "generation 4": r.sealsNext(ks, 4, "weights v5")}
	r.receives(2, 0, 1)
	r.receives(3, 0, 1)
	r.asksAll(boards)
	tend(t, ks[1], ks[2], ks[3])
	holds("in turn 0, generation 4 held whole", map[string]bool{"what the lost server sealed as generation 2": true, "generation 3": true, "generation 4": true}, of)

	// It is lost too, and the ring moves to fleet server 3.
	next, _, first, _ := r.movesTo(3, "d-1", "weights v5", boards, of["generation 4"])
	of["generation 5"] = first
	r.receives(1, 1, 3)
	r.receives(2, 1, 3)
	r.asksAll(boards)
	tend(t, next[1], next[2], next[3])
	holds("in turn 1 on fleet server 3, generation 5 held whole", map[string]bool{"generation 4": true, "generation 5": true}, of)
}

// movesToServerTwo is the counting ring's first move, to fleet server 2, once
// the primary of turn 0 has sealed gen1 of the weights v2 (movesTo).
func (r *ring) movesToServerTwo(boards map[int]*Board, gen1 sentinel.SealRecord, edit ...func(i int, cfg *KeeperConfig)) (next, closed map[int]*Keeper, first sentinel.SealRecord, restored string) {
	r.t.Helper()
	return r.movesTo(2, "d-0", "weights v2", boards, gen1, edit...)
}

// sealsOnServer has every custodian of the counting ring decide, under the
// decision of that ID, on the move of turn 0 from fleet server 1 to server,
// and confirm the restore of last there, a generation of those weights; and the
// sentinel there seal the first generation of turn 1, the one after: what was
// restored, under the custodians' words. The move is on no log as done yet.
// Each custodian's keeper of turn 1 counts by its board, over the chain of turn
// 0, tended by then by the keeper of that custodian's in closed. Edit, when
// given, changes the wiring of the keepers of turn 1. It returns them, that
// generation, and the model on the server.
func (r *ring) sealsOnServer(server uint32, id, weights string, boards map[int]*Board, last sentinel.SealRecord, closed map[int]*Keeper, edit ...func(i int, cfg *KeeperConfig)) (next map[int]*Keeper, first sentinel.SealRecord, restored string) {
	r.t.Helper()
	next = map[int]*Keeper{}
	restored = r.t.TempDir()
	writeModel(r.t, restored, weights, 1.5, -2)
	words1 := &keeperWords{keepers: map[string]*Keeper{}}
	for i := 1; i <= 3; i++ {
		c := r.custodians[i-1]
		r.decided(c, id, 0, server)
		r.restoredThere(c, id, last)
		next[i] = r.countingKeeper(i, 1, server, boards[i], func(cfg *KeeperConfig) {
			cfg.Before = func() map[string]map[ids.KeyID]uint64 { return closed[i].Opens() }
			for _, e := range edit {
				e(i, cfg)
			}
		})
		tend(r.t, next[i])
		words1.answer(r.pol.Custody.Custodians[i-1].Endpoint, next[i])
	}
	r.primary(server, 1, restored, filepath.Join(r.outboxOf(1, 0), last.Bundle), words1)
	r.heard(server, 1, next)
	r.wordsTaken(server, 1, next)
	return next, r.sealed(server, 1, last.Generation+1), restored
}

// movesTo has the counting ring move from fleet server 1 in turn 0 to server,
// under the decision of that ID, from last, the generation restored there
// (sealsOnServer): the move is done, and a closed keeper of each custodian's
// tends the chain of turn 0. Edit, when given, changes the wiring of each
// custodian's keepers of both turns. It returns the keepers of turn 1, the
// closed keepers of turn 0, the first generation of turn 1, and the model on
// the server.
func (r *ring) movesTo(server uint32, id, weights string, boards map[int]*Board, last sentinel.SealRecord, edit ...func(i int, cfg *KeeperConfig)) (next, closed map[int]*Keeper, first sentinel.SealRecord, restored string) {
	r.t.Helper()
	closed = map[int]*Keeper{}
	next, first, restored = r.sealsOnServer(server, id, weights, boards, last, closed, edit...)
	for i := 1; i <= 3; i++ {
		r.continued(r.custodians[i-1], id, 0, server, last, first)
		cfg := r.turnKeeperConfig(i, 0, 1)
		cfg.Closed = true
		for _, e := range edit {
			e(i, &cfg)
		}
		var err error
		closed[i], err = NewKeeper(cfg)
		must(r.t, err)
		next[i].Changed()
	}
	tend(r.t, closed[1], closed[2], closed[3])
	tend(r.t, next[1], next[2], next[3])
	return next, closed, first, restored
}

// A keeper of a turn above 0 holds where its chain begins by its
// custodian's log: the record of the move into its turn names the first
// generation the turn's sentinel sealed (chainBegins). Once that sentinel
// deals to a later key, the run of the key of that first generation shows
// whole — what the keeper of a turn after counts it by, this one closed
// (Opens, Before).
func TestRingKeeper_OfATurnAboveZeroHoldsWhereItsChainBegins(t *testing.T) {
	r, boards, ks, _ := countingRing(t)
	gen1 := r.sealsNext(ks, 1, "weights v2")
	next, _, first, restored := r.movesToServerTwo(boards, gen1)
	for i := 1; i <= 3; i++ {
		if got := next[i].Opens(); len(got) != 0 {
			t.Fatalf("custodian %d's keeper of turn 1, the sentinel dealing to the key of generation %d still, shows its keys open %v", i, first.Generation, got)
		}
	}
	r.wordsTaken(2, 1, next)
	writeModel(t, restored, "weights v5, trained on server 2", 1.5, -2)
	r.sealed(2, 1, 3)
	tend(t, next[1], next[2], next[3])
	for i := 1; i <= 3; i++ {
		want := map[string]map[ids.KeyID]uint64{dealtTo(first, i): {ids.KeyID(first.KeyID): first.Generation}}
		if got := next[i].Opens(); !maps.EqualFunc(got, want, maps.Equal) {
			t.Fatalf("custodian %d's keeper of turn 1 shows its keys open %v; the run of the key of generation %d, the turn's first, is over: %v", i, got, first.Generation, want)
		}
	}
}

// What a keeper is not given: under a fleet, a closed chain's keeper is
// given no count and no keys of the chains before its own — the keeper of the
// turn the ring is in counts —, and no keeper the names of chains to count,
// which the log says by their turns; under a policy that names one standby, no
// count of what a fleet holds whole.
func TestNewKeeper_TheCountOfWhatTheFleetHoldsWhole(t *testing.T) {
	r := newRing(t)
	held := func() (FleetHeld, error) { return FleetHeld{}, nil }
	for what, edit := range map[string]func(*KeeperConfig){
		"a count":                        func(cfg *KeeperConfig) { cfg.Held = held },
		"chains before to count by keys": func(cfg *KeeperConfig) { cfg.Before = func() map[string]map[ids.KeyID]uint64 { return nil } },
	} {
		cfg := r.turnKeeperConfig(1, 0, 1)
		cfg.Closed = true
		edit(&cfg)
		if _, err := NewKeeper(cfg); err == nil || !strings.Contains(err.Error(), "a closed chain's keeper counts nothing: the keeper of the turn the ring is in counts its keys (Held, Before)") {
			t.Errorf("a closed chain's keeper given %s: %v", what, err)
		}
		cfg = r.turnKeeperConfig(1, 0, 1)
		edit(&cfg)
		if _, err := NewKeeper(cfg); err != nil {
			t.Errorf("the keeper of a turn given %s: %v", what, err)
		}
	}
	for _, closed := range []bool{false, true} {
		cfg := r.turnKeeperConfig(1, 0, 1)
		cfg.Closed, cfg.Earlier = closed, chainsNamed(r.servers[2].id())
		if _, err := NewKeeper(cfg); err == nil || !strings.Contains(err.Error(), "it is given no names of chains (Earlier)") {
			t.Errorf("a keeper of a turn (closed: %v) given the names of chains to count: %v", closed, err)
		}
	}
	q := newQuorum(t)
	cfg := q.keeperConfig(1, shared_time.NewSystemClock())
	cfg.Held = held
	if _, err := NewKeeper(cfg); err == nil || !strings.Contains(err.Error(), "names no fleet: there is no count of what a fleet holds whole to destroy by") {
		t.Errorf("a keeper under a policy that names one standby, given a count: %v", err)
	}
}
