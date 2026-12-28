// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// Under a fleet the set of custodians in force is the ring's, not a turn's
// (ADR 0044, decision 9): a keeper of every turn tends what a re-dealing
// of that set put in force of its chain's generations, and what a
// re-dealing has a custodian destroy, the keeper of the turn the ring is
// in destroys as it destroys a key on the count (decision 8). The rig for
// it is below.

// stoodInARing puts on custodian c's log that a re-dealing of the set — a
// renewal: the policy's own set, dealt anew to itself — stands for it in a
// place: the set it deals to is in force for it from here on.
func (r *ring) stoodInARing(c *custodian, index uint32, redealing string) {
	r.t.Helper()
	r.emit(c, audit_event.KindCustodySetChanged, replace.StoodPayload{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()),
		Index: index, Redealing: redealing, From: r.pol.Set(), To: r.pol.Set(), InForce: strings.Repeat("cd", 32), Says: strings.Repeat("ef", 32),
		Acceptances: []statement.AcceptanceRef{}, At: r.clock.Now().UTC()})
}

// inForceInATurn puts on custodian c's log that a re-dealing put the new
// shares of a generation in force for it in a place — the generation of the
// chain the fleet server whose sentinel ID is sid sealed in a turn —, and
// keeps its share of the new sharing where kept keeps it. It returns the
// new sharing's commitments.
func (r *ring) inForceInATurn(c *custodian, index uint32, redealing string, rec sentinel.SealRecord, sid string, turn uint64, kept redealt) keyshare.Commitments {
	r.t.Helper()
	cm := r.keptOnly(kept, index, redealing, rec)
	r.emit(c, audit_event.KindCustodySetChanged, replace.StoodPayload{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()),
		Index: index, Redealing: redealing, Rank: 0, InForce: strings.Repeat("cd", 32), Says: strings.Repeat("ef", 32), Acceptances: []statement.AcceptanceRef{},
		Generations: []replace.RedealtGeneration{{Generation: rec.Generation, KeyID: rec.KeyID, Sentinel: sid, Turn: &turn,
			Sharing: rec.Custody.Commitments.ID(), NewSharing: cm.ID()}},
		At: r.clock.Now().UTC()})
	return cm
}

// keptOnly keeps, where kept keeps it, a custodian's share in a place of a
// new sharing of a generation, made in a re-dealing — a sharing of some
// key, two of three —, and puts nothing on its log: a share made in a
// re-dealing that never put it in force. It returns the sharing's
// commitments.
func (r *ring) keptOnly(kept redealt, index uint32, redealing string, rec sentinel.SealRecord) keyshare.Commitments {
	r.t.Helper()
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	must(r.t, err)
	shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
	must(r.t, err)
	kept[[2]string{redealing, rec.KeyID}] = struct {
		share       keyshare.Share
		commitments keyshare.Commitments
	}{shares[index-1], cm}
	return cm
}

// keysDestroyed are the records of the keys custodian c destroyed, of
// shares a sentinel dealt, in the order of its log: what destructions has,
// less the records of shares kept of re-dealings.
func keysDestroyed(t *testing.T, c *custodian) []shareDestroyedPayload {
	t.Helper()
	var out []shareDestroyedPayload
	for _, d := range destructions(t, c) {
		if d.EscrowKey != "" {
			out = append(out, d)
		}
	}
	return out
}

// aSecondRedealing is a re-dealing of the set beside aRedealing.
const aSecondRedealing = "2222222222222222222222222222222222222222222222222222222222222222"

// ofARedealing wires a keeper as the keeper of a custodian aRedealing
// stands for is wired: kept is where the custodian keeps the shares
// re-dealings made for it — none, when nil —, the machines the policy
// names verify the TEE of every machine of the set in force, and the
// custodian can show aRedealing.
func ofARedealing(t *testing.T, cfg *KeeperConfig, kept RedealtShares) {
	t.Helper()
	machines, err := cfg.Policy.MachineVerifiers(simulatedAnchor)
	must(t, err)
	cfg.Redealt, cfg.Machines, cfg.Shows = kept, machines, func() string { return aRedealing }
}

// redealtRing is the counting ring moved to fleet server 2, turn 1 at
// generation 3, with a re-dealing of the set standing for custodian two
// that put in force for it, by new sharings, generation 1 — of the chain of
// turn 0 — and generation 2, the first of turn 1 (redealtInTurnOne).
type redealtRing struct {
	r                *ring
	boards           map[int]*Board
	next, closed     map[int]*Keeper
	gen0, gen1, gen2 sentinel.SealRecord
	restored         string
	kept             redealt
	in1, in2         keyshare.Commitments
}

// redealtInTurnOne makes the redealtRing. Custodian two's keepers of both
// turns are wired as keepers of a custodian aRedealing stands for
// (ofARedealing), its shares of re-dealings kept in kept by way of a store
// that fails each destruction while *fail is set; they have not read the
// re-dealing's records yet.
func redealtInTurnOne(t *testing.T, fail *error) redealtRing {
	t.Helper()
	kept := redealt{}
	two := func(i int, cfg *KeeperConfig) {
		if i == 2 {
			ofARedealing(t, cfg, failing{kept, fail, nil})
		}
	}
	r, boards, ks, gen0 := countingRing(t, two)
	gen1 := r.sealsNext(ks, 1, "weights v2")
	next, closed, first, restored := r.movesToServerTwo(boards, gen1, two)
	r.wordsTaken(2, 1, next)
	writeModel(t, restored, "weights v5, trained on server 2", 1.5, -2)
	r.sealed(2, 1, 3)
	tend(t, next[1], next[2], next[3])
	c2 := r.custodians[1]
	r.stoodInARing(c2, 2, aRedealing)
	in1 := r.inForceInATurn(c2, 2, aRedealing, gen1, r.servers[0].id(), 0, kept)
	in2 := r.inForceInATurn(c2, 2, aRedealing, first, r.servers[1].id(), 1, kept)
	closed[2].Changed()
	next[2].Changed()
	return redealtRing{r: r, boards: boards, next: next, closed: closed, gen0: gen0, gen1: gen1, gen2: first, restored: restored, kept: kept, in1: in1, in2: in2}
}

// What a re-dealing put in force of a generation of a turn's chain, the
// keeper of that turn tends: its word names the generation by the new
// sharing, and the custodian's log has the generation of that chain, by
// its sentinel and its turn. The keeper of the turn the ring is in says
// in its word the set it can show — whence the turn's sentinel learns it.
// A keeper given no way to the shares of re-dealings names the generation
// no more: it cannot give its share.
func TestRingKeeper_TendsWhatARedealingPutInForce(t *testing.T) {
	r, _, ks, gen0 := countingRing(t)
	gen1 := r.sealsNext(ks, 1, "weights v2")
	c2 := r.custodians[1]
	sid := r.servers[0].id()
	if w := wordOf(t, ks[2].Word()); !equalGenerations(heldGenerations(w), 0, 1) || w.Held[1].Sharing != gen1.Custody.Commitments.ID() {
		t.Fatalf("custodian two's word of turn 0 before the re-dealing: %+v", w)
	}

	// A re-dealing of the set stands for custodian two, and puts generation
	// 1 — of server 1's chain in turn 0 — in force by a new sharing.
	kept := redealt{}
	r.stoodInARing(c2, 2, aRedealing)
	in := r.inForceInATurn(c2, 2, aRedealing, gen1, sid, 0, kept)
	of := func(edit func(*KeeperConfig)) *Keeper {
		t.Helper()
		cfg := r.turnKeeperConfig(2, 0, 1)
		edit(&cfg)
		k, err := NewKeeper(cfg)
		must(t, err)
		tend(t, k)
		return k
	}
	k := of(func(cfg *KeeperConfig) { ofARedealing(t, cfg, kept) })
	w := wordOf(t, k.Word())
	switch {
	case w.Turn == nil || *w.Turn != 0 || w.Primary != 1:
		t.Fatalf("the word is of turn %v, to fleet server %d", w.Turn, w.Primary)
	case !equalGenerations(heldGenerations(w), 0, 1):
		t.Fatalf("the word after the re-dealing holds %v", heldGenerations(w))
	case w.Held[0].Sharing != gen0.Custody.Commitments.ID():
		t.Fatalf("generation 0, which the re-dealing did not touch: %+v", w.Held[0])
	case w.Held[1].Sharing != in.ID():
		t.Fatalf("generation 1 is in force by the re-dealing: the word names the sharing %s, and the new one is %s", w.Held[1].Sharing, in.ID())
	case w.InForce != aRedealing:
		t.Fatalf("the word names the set in force by %q; the re-dealing that stands for custodian two is %q", w.InForce, aRedealing)
	}
	if got := k.ChainOf(gen1.KeyID); got.Sentinel != sid || got.Turn == nil || *got.Turn != 0 {
		t.Fatalf("generation 1 is of the chain %+v on custodian two's log, want %s in turn 0", got, sid)
	}

	// Given no way to the shares of re-dealings, the keeper cannot give its
	// share of generation 1, and names it no more.
	if w := wordOf(t, of(func(cfg *KeeperConfig) { ofARedealing(t, cfg, nil) }).Word()); !equalGenerations(heldGenerations(w), 0) {
		t.Fatalf("with no way to the shares of re-dealings the word holds %v", heldGenerations(w))
	}
}

// The key of a share whose sharing a re-dealing replaced goes under a
// fleet as the count's keys go (ADR 0044, decisions 8 and 9): the keeper of
// the turn the ring is in destroys it — of its own chain, once the run of
// the key is over there, and of the chain of a turn before, once that
// chain's keeper shows the run whole —, never while the operator's stop
// is in force for the ring, and its record names the turn. The closed
// keeper of the turn before destroys nothing.
func TestRingKeeper_OfTheTurnTheRingIsInDestroysTheKeysARedealingReplaced(t *testing.T) {
	var fail error
	s := redealtInTurnOne(t, &fail)
	r, c2 := s.r, s.r.custodians[1]
	old1, old2 := dealtTo(s.gen1, 2), dealtTo(s.gen2, 2)

	// Under the operator's stop, which revokes the measurement the records
	// of turn 1's primary attest, nothing goes.
	primary := hex.EncodeToString(r.servers[1].watch.Measurement())
	c2.stop = revocation.List{Serial: 2, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {primary}}, Reason: "incident review"}
	tend(t, s.closed[2], s.next[2])
	if !r.keyHeld(2, old1) || !r.keyHeld(2, old2) || len(destructions(t, c2)) != 0 {
		t.Fatalf("under the stop custodian two destroyed %+v", destructions(t, c2))
	}
	if said := c2.log.String(); !strings.Contains(said, "a key whose shares a re-dealing replaced is not destroyed yet") ||
		!strings.Contains(said, "the operator's stop list serial 2 is in force for the ring (it revokes the measurement fleet server 2 attests, the primary of turn 1: incident review)") {
		t.Fatalf("custodian two's keeper of turn 1 under the stop said: %s", said)
	}

	// The stop lifted, the closed keeper of turn 0 destroys nothing. The
	// keeper of turn 1 destroys the key of generation 2, of its own chain;
	// that of generation 1 it keeps while the keeper of turn 0 does not show
	// the key's run whole, or shows it to open as well generation 0, which
	// no re-dealing put in force.
	c2.stop = revocation.List{Serial: 3}
	tend(t, s.closed[2])
	if !r.keyHeld(2, old1) || len(destructions(t, c2)) != 0 {
		t.Fatalf("the closed keeper of turn 0 destroyed %+v", destructions(t, c2))
	}
	shows := s.next[2].cfg.Before
	for what, before := range map[string]func() map[string]map[ids.KeyID]uint64{
		"shows nothing whole": func() map[string]map[ids.KeyID]uint64 { return nil },
		"shows the key to open generation 0 as well": func() map[string]map[ids.KeyID]uint64 {
			return map[string]map[ids.KeyID]uint64{old1: {ids.KeyID(s.gen1.KeyID): 1, ids.KeyID(s.gen0.KeyID): 0}}
		},
	} {
		s.next[2].cfg.Before = before
		tend(t, s.next[2])
		if !r.keyHeld(2, old1) {
			t.Fatalf("the keeper of turn 1 destroyed the key of generation 1 while the keeper of turn 0 %s", what)
		}
	}
	if r.keyHeld(2, old2) {
		t.Fatal("the keeper of turn 1 kept the key of generation 2, the first of its chain")
	}
	s.next[2].cfg.Before = shows
	tend(t, s.next[2])
	if r.keyHeld(2, old1) {
		t.Fatal("the keeper of turn 1 kept the key of generation 1, which the keeper of turn 0 shows whole")
	}
	d := keysDestroyed(t, c2)
	if len(d) != 2 {
		t.Fatalf("custodian two recorded %d destructions of keys: %+v", len(d), d)
	}
	for i, want := range []struct {
		tag     string
		of      sentinel.SealRecord
		sharing string
	}{{old2, s.gen2, s.in2.ID()}, {old1, s.gen1, s.in1.ID()}} {
		got := d[i]
		if got.EscrowKey != want.tag || got.Turn == nil || *got.Turn != 1 || got.Sentinel != r.servers[1].id() || got.Fleet != nil || got.Standby != nil ||
			!slices.Equal(got.Generations, []uint64{want.of.Generation}) || len(got.Replaced) != 1 || got.Replaced[0].Redealing != aRedealing ||
			got.Replaced[0].Sharing != want.sharing || got.Replaced[0].KeyID != ids.KeyID(want.of.KeyID) {
			t.Fatalf("the record of the key of generation %d: %+v", want.of.Generation, got)
		}
	}
}

// A share kept of a re-dealing goes under a fleet by the count the keys go
// by (ADR 0044, decision 8): once servers in two places hold a newer
// generation whole, the keeper of the turn the ring is in destroys the
// shares it keeps of the generations the policy no longer keeps — one it
// holds a generation by, and one made in a re-dealing that never put it in
// force —, over the chains of the turns before, each record naming the
// turn and the count; what opens that generation and the one before it,
// it keeps. A record of its own whose act did not finish is
// carried out at the next pass, with nothing recorded again.
func TestRingKeeper_AShareKeptOfARedealingGoesByTheFleetsCount(t *testing.T) {
	var fail error
	s := redealtInTurnOne(t, &fail)
	r, c2 := s.r, s.r.custodians[1]
	r.keptOnly(s.kept, 2, aSecondRedealing, s.gen0)
	tend(t, s.next[2])

	// Fleet servers 1 and 3 hold the chain of turn 1 as it stands, and are
	// asked: servers in two places hold generation 3 whole. Turn 1 seals a
	// generation more, and no server is asked: the sentinel's records no
	// longer have the custodian keep generation 2, and what opens generation
	// 3 and the one before it is kept — the share of generation 2 stays by
	// the count alone. The store fails at the first destruction of a share:
	// that of generation 0, made in the second re-dealing.
	r.receives(1, 1, 2)
	r.receives(3, 1, 2)
	r.asksAll(s.boards)
	r.wordsTaken(2, 1, s.next)
	writeModel(t, s.restored, "weights v6, trained on server 2", 1.5, -2)
	r.sealed(2, 1, 4)
	tend(t, s.next[1], s.next[3])
	fail = errors.New("the disk does not answer")
	wantErr(t, "a store that fails at the destruction", s.next[2].Tend(context.Background()), "the disk does not answer")
	if u := unkept(t, c2); len(u) != 1 || u[0].Redealing != aSecondRedealing || u[0].Generation != 0 {
		t.Fatalf("after the act failed: the records %+v", u)
	}

	// Restarted, custodian two's keeper of turn 1 carries the record out,
	// and destroys the share of generation 1 on a record of its own; the
	// share of generation 2 it keeps.
	fail = nil
	again := r.countingKeeper(2, 1, 2, s.boards[2], func(cfg *KeeperConfig) {
		cfg.Before = s.closed[2].Opens
		ofARedealing(t, cfg, failing{s.kept, &fail, nil})
	})
	tend(t, again)
	if len(s.kept) != 1 || !s.kept.keeps(s.gen2) {
		t.Fatalf("custodian two keeps of re-dealings %v; the share of generation 2 alone stays", s.kept)
	}
	if said := c2.log.String(); !strings.Contains(said, "servers in two places hold generation 3 whole: what opens it and the 1 before it is kept") {
		t.Fatalf("custodian two's keeper of turn 1 said: %s", said)
	}
	// A store that cannot say what it keeps: the pass says so.
	again.cfg.Redealt = unlisted{s.kept}
	wantErr(t, "a store that cannot say what it keeps", again.Tend(context.Background()), "what this custodian keeps of re-dealings: the store is not read")
	u := unkept(t, c2)
	if len(u) != 2 {
		t.Fatalf("custodian two recorded %d destructions of shares kept of re-dealings: %+v", len(u), u)
	}
	for i, want := range []struct {
		redealing string
		of        sentinel.SealRecord
	}{{aSecondRedealing, s.gen0}, {aRedealing, s.gen1}} {
		got := u[i]
		if got.Redealing != want.redealing || got.Generation != want.of.Generation || got.KeyID != ids.KeyID(want.of.KeyID) || got.Index != 2 ||
			got.Turn == nil || *got.Turn != 1 || got.Sentinel != r.servers[1].id() || got.Standby != nil || got.Fleet == nil ||
			got.Fleet.Turn != 1 || got.Fleet.Primary != 2 || got.Fleet.Generation != 3 || !slices.Equal(serversCounted(got.Fleet), []uint32{1, 3}) ||
			!strings.Contains(got.Reason, "servers in two places or more hold generation 3 whole") {
			t.Fatalf("the record of the share of generation %d in %.4s: %+v, fleet %+v", want.of.Generation, want.redealing, got, got.Fleet)
		}
	}
}

// A share kept of a re-dealing, of a generation this custodian's log says
// nothing of, goes on no count under a fleet either: of which turn's chain it
// is, nothing says. One of the same number that the log has of turn 0 goes.
func TestRingKeeper_CountsNoGenerationItsLogSaysNothingOf(t *testing.T) {
	var fail error
	s := redealtInTurnOne(t, &fail)
	r := s.r
	r.keptOnly(s.kept, 2, aSecondRedealing, s.gen0)
	unnamed := s.gen0
	unnamed.KeyID = bundle.NewKeyID("sha256:"+strings.Repeat("5c", 32), 0, []byte(strings.Repeat("d", 32)))
	r.keptOnly(s.kept, 2, aSecondRedealing, unnamed)
	r.receives(1, 1, 2)
	r.receives(3, 1, 2)
	r.asksAll(s.boards)
	tend(t, s.next[2])
	keeps := func(rec sentinel.SealRecord) bool {
		_, ok := s.kept[[2]string{aSecondRedealing, rec.KeyID}]
		return ok
	}
	if keeps(s.gen0) || !keeps(unnamed) {
		t.Fatalf("generation 3 held whole in two places, custodian two keeps its share of generation 0 of turn 0: %v, and of a generation its log says nothing of: %v", keeps(s.gen0), keeps(unnamed))
	}
}

// The keys offered in a re-dealing go under a fleet by the ring's count
// (ADR 0042, decision 8, *Who comes in*; ADR 0044, decision 9): the keeper
// of the turn the ring is in asks, while no decision of its turn is open,
// once what its custodian keeps no longer reaches past its chain into the
// turns before — whose generations were dealt to sets that keeper does not
// see —, and never while the operator's stop is in force for the ring. A
// closed keeper does not ask.
func TestRingKeeper_TheKeysOfARedealingGoByTheRingsCount(t *testing.T) {
	r, boards, ks, _ := countingRing(t)
	gen1 := r.sealsNext(ks, 1, "weights v2")
	c2 := r.custodians[1]
	store := &spendsAsked{redealt: redealt{}}
	asked := func(what string, k *Keeper, trusted []sentinel.SealRecord, from uint64, want ...string) {
		t.Helper()
		k.cfg.Redealt = store
		k.sets = append(k.sets[:1:1], inForce{by: "r"})
		store.asked = nil
		must(t, k.spendOver(trusted, from))
		if !slices.Equal(store.asked, want) {
			t.Fatalf("%s: asked to spend %v", what, store.asked)
		}
	}
	// The chain of turn 0 begins at generation 0: nothing is kept before it,
	// and what is kept, its chain holds, however short.
	asked("the keeper of turn 0, no record of its chain yet", ks[2], nil, 0)
	asked("the keeper of turn 0, one record of its chain", ks[2], ks[2].sc.trusted[:1], gen1.Generation+1, "r")

	next, closed, _, restored := r.movesToServerTwo(boards, gen1)
	r.wordsTaken(2, 1, next)
	writeModel(t, restored, "weights v5, trained on server 2", 1.5, -2)
	gen3 := r.sealed(2, 1, 3)
	tend(t, next[1], next[2], next[3])
	k := next[2]
	trusted := k.sc.trusted
	if len(trusted) != 2 || trusted[0].Generation != 2 || trusted[1].Generation != gen3.Generation {
		t.Fatalf("custodian two's keeper of turn 1 trusts %d records", len(trusted))
	}
	past := gen3.Generation + 1
	asked("everything kept, of turn 0 as well", k, trusted, 0)
	asked("a chain shorter than what the policy keeps", k, trusted[:1], past)
	asked("past what is kept, every generation of the chain", k, trusted, past, "r")
	// Where every generation of the chain went to the set the re-dealing put
	// in force, nothing of the chain holds the re-dealing: what holds it then
	// is that what is kept begins before the chain — as it does while the
	// policy's quarantine has passed none of the chain (keepFrom) —, for the
	// generations of the turns before went to sets this keeper does not see.
	// This ring deals to the policy's own set, and the rule is asked alone.
	if !k.keepsBefore(trusted, trusted[0].Generation-1) || k.keepsBefore(trusted, trusted[0].Generation) {
		t.Fatal("what is kept beginning before the chain of turn 1 is not taken to reach into the turns before, or beginning with the chain is")
	}
	asked("a closed keeper", closed[2], closed[2].sc.trusted, past)

	c2.stop = revocation.List{Serial: 2, StopAll: true, Reason: "incident review"}
	asked("under the operator's stop", k, trusted, past)
	c2.stop = revocation.List{Serial: 3}
	r.decided(c2, "custodian-2-d-dec-1", 1, 3)
	k.Changed()
	tend(t, k)
	asked("with a decision of turn 1 open", k, trusted, past)
	r.cameToNothing(c2, "custodian-2-d-dec-1", 1)
	k.Changed()
	tend(t, k)
	asked("the decision closed and the stop lifted", k, trusted, past, "r")
}
