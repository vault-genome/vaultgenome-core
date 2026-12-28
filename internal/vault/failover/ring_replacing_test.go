// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// ringReplacing is the ring's rig under a policy that names a reserve
// (ADR 0044, decision 9): the machines of the set in force — the ring's
// custodians, and a machine of the reserve once a re-dealing has asked it
// in — take part in re-dealings as the machines of the rig of a
// replacement do (replacingRig), each with the keepers of the turns its
// own log has, as its host has them (Keepers). No standby follows the set:
// under a fleet the fleet servers do.
type ringReplacing struct {
	*ring
	x *replacingRig
}

func newRingReplacing(t *testing.T, reserve, servers int) *ringReplacing {
	t.Helper()
	r := newRingWith(t, 2, servers, eachItsOwnImage)
	r.provideReserve(reserve)
	x := &replacingRig{quorum: r.quorum, clock: shared_time.NewSystemClock(), words: &keeperWords{keepers: map[string]*Keeper{}}, carrier: hands{}}
	x.machines = r.machineVerifiers()
	// The sentinel of a turn asks a machine of the set how the set came to
	// be, from hand to hand.
	r.lineages = lineagesAt(x.carrier)
	return &ringReplacing{ring: r, x: x}
}

// holderOf is the name a machine of the drill reads its copies under: a
// custodian's, by its number, as the ring's rig has it; a machine of the
// reserve's, by its signing key.
func holderOf(m *replacer) string {
	if m.named.Index != 0 {
		return fmt.Sprintf("custodian-%d", m.named.Index)
	}
	return string(m.c.kid)
}

// machineOf is a machine of the ring's rig as it takes part in re-dealings
// (replacingRig.wire, under a fleet): where it keeps them, and its
// Replacements, which ask what it holds of its keepers as one (Keepers) at
// each asking — its keepers are those of the turns its log has, and change
// with the ring's moves (turnKeeperOf) —, and the records of a chain it has no
// keeper of (records). A machine of the reserve that no re-dealing has asked
// in yet has none, and holds nothing. was, when given, is that machine as it
// was before it was started again, under the policy the rig carries out now:
// on what it keeps.
func (rr *ringReplacing) machineOf(c *custodian, was ...*replacer) *replacer {
	t := rr.t
	t.Helper()
	named, ok := rr.pol.machine(string(c.kid))
	if !ok {
		t.Fatalf("the policy names no machine %s", c.kid)
	}
	m := &replacer{c: c, named: named, stood: map[string]int{}}
	if len(was) != 0 {
		m.dir, m.copies = was[0].dir, was[0].copies
	} else {
		m.dir = filepath.Join(t.TempDir(), "re-dealings")
	}
	var err error
	m.store, err = kept.Open(m.dir, sharekeys.Sealing{Sealer: c.chip, Provider: tee.ProviderSimulated, Measurement: c.chip.Measurement()})
	must(t, err)
	m.rs, err = NewReplacements(Replacing{
		Policy: rr.pol, Machines: rr.x.machines, SigningKeyID: c.kid, SigningKey: crypto.SuitePublicKey{Suite: c.vk.Suite, Bytes: c.vk.PublicKey},
		Sign: func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) },
		Chip: c.chip, ChipKind: tee.ProviderSimulated, Store: m.store,
		Holds: func() ([]statement.Holding, error) { return m.machine().Holdings() },
		Share: func(keyID, sharing string) (keyshare.Share, error) { return m.machine().ShareOf(keyID, sharing) },
		Sealed: func(keyID string) (replace.Sealed, bool) {
			if s, ok := m.machine().Sealed(keyID); ok {
				return s, true
			}
			for _, of := range m.records {
				if s, ok := of.Sealed(keyID); ok {
					return s, true
				}
			}
			return replace.Sealed{}, false
		},
		// Its lineage is its log's, which each of its keepers reads alike: the
		// keeper it answers with says it.
		Lineage: func() ([][]statement.Seat, []string) {
			if m.keeper == nil {
				return nil, nil
			}
			return m.keeper.Lineage()
		},
		Chain: func(keyID string) replace.Chain { return m.machine().ChainOf(keyID) }, Stop: rr.stopList(c),
		Journal: rr.keeperConfigOf(c, rr.x.clock).Journal, Clock: rr.x.clock, Unserved: func(string, error) {},
	})
	must(t, err)
	rr.x.carrier[named.Endpoint] = m.rs
	return m
}

// turnKeeperConfigFor is machine m's keeper of the chain of a turn of the
// ring, on the fleet server that is the primary in it — closed, for a turn
// whose move is done —, as its host wires it under a policy that names a
// reserve: the keeper of every turn alike, a closed one too, for each reads
// the one log with the re-dealings on it (DESIGN-11a, 69). It verifies the
// TEEs of the machines a lineage names, tends the shares of its
// re-dealings and the lineage it was shown, says in its words the set it
// can show, and, for a machine of the reserve, holds the place a re-dealing
// gave it. It asks what the policy inherits of the re-dealings of the policies
// before (Inherits), and keeps its chain in the machine's own copy, where it
// has one.
func (rr *ringReplacing) turnKeeperConfigFor(m *replacer, turn uint64, server uint32, closed bool, place uint32) KeeperConfig {
	rr.t.Helper()
	cfg := rr.turnKeeperConfigOf(m.c, holderOf(m), turn, server)
	cfg.Closed = closed
	cfg.Machines, cfg.Redealt, cfg.Shown, cfg.Shows = rr.x.machines, KeptShares(m.store), m.store.Lineage, m.rs.Shows
	cfg.Place, cfg.CopyTo = place, m.copies
	pol, machines := rr.pol, rr.x.machines
	cfg.Inherits = func() ([]string, error) { return InheritedRedealings(pol, machines, m.store, string(m.c.kid), nil) }
	return cfg
}

// turnKeeperOf is the keeper turnKeeperConfigFor wires.
func (rr *ringReplacing) turnKeeperOf(m *replacer, turn uint64, server uint32, closed bool, place uint32) *Keeper {
	rr.t.Helper()
	k, err := NewKeeper(rr.turnKeeperConfigFor(m, turn, server, closed, place))
	must(rr.t, err)
	return k
}

// executorOf is machine m's executor under the fleet, as its host makes it
// under a policy that names a reserve: what it holds, as the keeper it
// answers with knows it; how its set came to be, as its re-dealings show
// it; and, for a machine of the reserve, the place a re-dealing gave it.
func (rr *ringReplacing) executorOf(m *replacer, place uint32) *Executor {
	rr.t.Helper()
	cfg := rr.executorConfigOf(m.c, holderOf(m))
	cfg.Held, cfg.Lineage, cfg.Place = m.keeper, m.rs.Lineage, place
	e, err := New(cfg)
	must(rr.t, err)
	return e
}

// sealedAnew is sealedAnewFor in the outbox a fleet server's sentinel
// writes in a turn.
func (rr *ringReplacing) sealedAnew(server uint32, turn uint64, r statement.Redealing) sentinel.SealRecord {
	rr.t.Helper()
	return sealedAnewIn(rr.t, rr.outboxOf(server, turn), rr.servers[server-1].key.Public(), r)
}

// machineBoard is machine m's board under the set in force, as its host
// keeps it: it asks the fleet's servers from the place m holds (place; 0
// for a custodian's own), reads the set in force as m's keeper holds it,
// and counts by m's log, its stop list and its copies of the outboxes.
func (rr *ringReplacing) machineBoard(m *replacer, place uint32) *Board {
	rr.t.Helper()
	seat := place
	if seat == 0 {
		seat = m.named.Index
	}
	ask := rr.machineAsks(m.c, m.named, seat)
	ask.Set = func() ([]Custodian, CustodianVerifiers) { return m.keeper.InForce() }
	return rr.boardAs(m.c, holderOf(m), ask, func(cfg *BoardConfig) { cfg.Place = place })
}

// countingTurnKeeperOf is machine m's keeper of the turn the ring is in,
// destroying by what board b counts the fleet holds whole, as its host
// wires it beside a board (countingKeeper, for a machine of the set).
func (rr *ringReplacing) countingTurnKeeperOf(m *replacer, turn uint64, server, place uint32, b *Board) *Keeper {
	rr.t.Helper()
	cfg := rr.turnKeeperConfigFor(m, turn, server, false, place)
	cfg.Held, cfg.Log = b.HeldWhole, slog.New(slog.NewTextHandler(&m.c.log, nil))
	// What its keys open in the chains of the turns before, as its host gives
	// it: by the machine's closed keepers of them.
	cfg.Before = func() map[string]map[ids.KeyID]uint64 {
		out := map[string]map[ids.KeyID]uint64{}
		for _, c := range m.beside {
			for tag, of := range c.Opens() {
				if out[tag] == nil {
					out[tag] = map[ids.KeyID]uint64{}
				}
				for id, generation := range of {
					out[tag][id] = generation
				}
			}
		}
		return out
	}
	k, err := NewKeeper(cfg)
	must(rr.t, err)
	return k
}

// spentByTheCount is the drill's last part (ADR 0044, decisions 8 and 9;
// ADR 0042, decision 8, *Who comes in*): the ring in turn 2 on fleet
// server 3, each machine of the set counts what the fleet holds whole on a
// board of its own, and its keeper of turn 2 destroys by that count; the
// keepers of turns 1 and 0 beside it are closed and count nothing. While
// one server holds the chain of turn 2 whole — the primary is no holder,
// and the sentinel of server 2 was compromised —, nothing goes. Once
// servers in two places hold its first generation whole, the keeper of
// turn 2 at each machine destroys its shares of the generations the
// re-dealing dealt anew, older than what the policy keeps — of the chains
// of turns 0 and 1, which it is given the keys of —, and spends the keys
// it offered for them, one record of each on its log; the re-dealing is
// not over while what the policy keeps reaches into the chain of turn 1,
// and its other keys stay. Each board holds the primary's statement of
// turn 2 with the words it went on with, the word of the machine that
// came in among them. Once servers in two places hold a second generation
// of turn 2 whole, the re-dealing is over for each machine, and the keys
// that stayed are spent; the closed keepers, tended first, spend none, and
// what opens the two generations of turn 2 stays.
func (rr *ringReplacing) spentByTheCount(machines map[int]*replacer, placeOf map[int]uint32, r1 statement.Redealing, redealt []string, turn2 sentinel.SealRecord, state string) {
	t, r := rr.t, rr.ring
	t.Helper()
	live := func(m *replacer) int {
		of, err := m.store.Of(r1)
		must(t, err)
		l, err := of.LiveOffers()
		must(t, err)
		return len(l)
	}
	spent := func(m *replacer) int {
		n := 0
		for _, e := range m.c.audit.Events() {
			var p replace.SpentPayload
			if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &p) == nil && p.Act == replace.ActSpent && p.Redealing == r1.ID() {
				n++
			}
		}
		return n
	}
	offered, boards := map[int]int{}, map[int]*Board{}
	for i, m := range machines {
		offered[i] = live(m)
		boards[i] = rr.machineBoard(m, placeOf[i])
		m.keeper = rr.countingTurnKeeperOf(m, 2, 3, placeOf[i], boards[i])
		m.machine().Changed()
	}
	if offered[3] == 0 {
		t.Fatal("the machine that came in holds no key it offered the dealers of the re-dealing")
	}
	stays := func(while string) {
		t.Helper()
		for i, m := range machines {
			tendMachine(t, m.machine())
			if live(m) != offered[i] || spent(m) != 0 {
				t.Fatalf("machine %d spent %d of its %d keys of the re-dealing, %d left, %s", i, spent(m), offered[i], live(m), while)
			}
		}
	}

	r.receives(1, 2, 3)
	r.asksAll(boards)
	stays("while one server holds the chain of turn 2 whole")
	r.receives(4, 2, 3)
	r.asksAll(boards)
	spentThen := map[int]int{}
	for i, m := range machines {
		tendMachine(t, m.machine())
		for _, keyID := range redealt {
			if rr.x.holds(m, r1, keyID) {
				t.Fatalf("machine %d holds its share of %s the re-dealing dealt anew, the first generation of turn 2 held whole in two places", i, keyID)
			}
		}
		spentThen[i] = spent(m)
		if spentThen[i] == 0 || live(m) == 0 || spentThen[i]+live(m) != offered[i] {
			t.Fatalf("machine %d spent %d of its %d keys of the re-dealing, %d left, while the chain of turn 2 holds one generation", i, spentThen[i], offered[i], live(m))
		}
	}
	// Fleet server 3 says it is the primary of turn 2, with the words of
	// the two whose releases it assembled the key from — custodian 1's and
	// the machine that came in's, in place 3 — as its sentinel holds them
	// (the rig gives a server its role, as a hand gives its server's): each
	// board holds that statement, every word to the machine in its place in
	// the set in force.
	outbox := r.outboxOf(3, 2)
	wentOnWith := func() [][]byte {
		var out [][]byte
		for _, place := range []uint32{1, 3} {
			raw, err := os.ReadFile(filepath.Join(outbox, sentinel.WordFile(place)))
			must(t, err)
			out = append(out, raw)
		}
		return out
	}
	r.roles.Store(uint32(3), func() (sentinel.ServerRole, uint64, [][]byte) { return sentinel.RolePrimary, 2, wentOnWith() })
	r.asksAll(boards)
	for i, b := range boards {
		b.mu.Lock()
		var said *AskedStatement
		if k := b.kept[3]; k != nil {
			said = k.last
		}
		b.mu.Unlock()
		places := map[uint32]bool{}
		if said != nil {
			for _, w := range said.Statement.Words {
				var whose struct {
					Index uint32 `json:"index"`
				}
				if json.Unmarshal(w, &whose) == nil {
					places[whose.Index] = true
				}
			}
		}
		if said == nil || said.Statement.Role != sentinel.RolePrimary || !places[3] {
			t.Fatalf("machine %d's board holds no statement of the primary of turn 2 with the word of the machine in place 3: %+v", i, said)
		}
	}

	// Turn 2 seals its second generation, every machine takes its share,
	// and the two servers hold it whole.
	writeModel(t, state, "weights v6, trained on server 3", 1.5, -2)
	g2 := r.sealed(3, 2, turn2.Generation+1)
	for _, m := range machines {
		tendMachine(t, m.machine())
	}
	r.receives(1, 2, 3)
	r.receives(4, 2, 3)
	r.asksAll(boards)
	for i, m := range machines {
		spentThen[i] = spent(m)
		tend(t, m.beside...)
		if spent(m) != spentThen[i] {
			t.Fatalf("machine %d's closed keepers spent %d keys of the re-dealing", i, spent(m)-spentThen[i])
		}
	}
	for i, m := range machines {
		tendMachine(t, m.machine())
		if live(m) != 0 || spent(m) != offered[i] {
			t.Fatalf("machine %d recorded %d keys spent of the %d it offered, %d left", i, spent(m), offered[i], live(m))
		}
		place := placeOf[i]
		if place == 0 {
			place = m.named.Index
		}
		for _, rec := range []sentinel.SealRecord{turn2, g2} {
			if key, ok := r.store(m.c).Lookup(dealtTo(rec, int(place))); !ok || !key.Held() {
				t.Fatalf("machine %d holds no key of generation %d of turn 2", i, rec.Generation)
			}
		}
	}
}

// A custodian replaced in the middle of the ring (ADR 0044, decision 9).
// The ring moves from fleet server 1 to fleet server 2; in turn 1
// custodian three is lost, and the first machine of the reserve takes its
// place by the rounds of the machines themselves: the two that stay deal
// anew every generation of both chains they hold — turn 0's, which they
// tend closed, and turn 1's —, each by its sentinel and its turn. The
// machine they ask in keeps the place the re-dealing gives it, and is a
// custodian in it from then on; its log holds no move, and by it the ring
// is in turn 0. It takes the dealings of turn 0's generations, and those of
// turn 1's wait: it has no record of them until it follows the move of turn
// 0, as a custodian that released nothing does, by the first record of
// turn 1 and the words beside it. Then the re-dealing stands with every
// generation in force: each keeper of the machine holds them all, and
// gives the sentinel's record of its own chain's alone. The sentinel of
// turn 1 learns the set from the words and the lineage, seals the state
// anew for it and deals the next generation to it: every machine of the
// set takes its share, the machine that came in in the place it took,
// and nobody records a fault. Then the ring moves on with that set:
// the sentinel of turn 1 is compromised; fleet server 3 hears the set in
// force by the lineage that sentinel keeps and the machines carry, and
// assembles the key from the shares of custodian 1 and of the machine
// that came in, in its place; custodian 2 follows; the sentinel of turn
// 2 deals to the set in force, and every machine of it takes its share.
// Last, on the fourth server of the fleet, the re-dealing's keys go by the
// ring's count (spentByTheCount).
func TestRing_AReplacementTheRingGoesOnWith(t *testing.T) {
	rr := newRingReplacing(t, 1, 4)
	r := rr.ring
	s1, s2 := r.servers[0], r.servers[1]
	ms := map[int]*replacer{}
	for i := 1; i <= 3; i++ {
		ms[i] = rr.machineOf(r.custodians[i-1])
	}
	keepers := func(of map[int]*Keeper) []*Keeper {
		var out []*Keeper
		for i := 1; i <= 3; i++ {
			out = append(out, of[i])
		}
		return out
	}

	// Turn 0, on fleet server 1: generations 0 and 1, dealt to the policy's
	// set.
	words0, ks0 := &keeperWords{keepers: map[string]*Keeper{}}, map[int]*Keeper{}
	for i, m := range ms {
		m.keeper = rr.turnKeeperOf(m, 0, 1, false, 0)
		ks0[i] = m.keeper
		words0.answer(m.named.Endpoint, m.keeper)
	}
	tend(t, keepers(ks0)...)
	r.primary(1, 0, r.state, "", words0)
	r.heard(1, 0, ks0)
	gen0 := r.sealed(1, 0, 0)
	tend(t, keepers(ks0)...)
	r.wordsTaken(1, 0, ks0)
	writeModel(t, r.state, "weights v2", 1.5, -2)
	gen1 := r.sealed(1, 0, 1)
	tend(t, keepers(ks0)...)

	// The move: the three released generation 1 to fleet server 2 and
	// confirmed its restore there, as their logs have it. That server's
	// sentinel goes on from it under their words of turn 1, and seals what
	// was restored: generation 2, the first of turn 1.
	restored := t.TempDir()
	writeModel(t, restored, "weights v2", 1.5, -2)
	words1, ks1 := &keeperWords{keepers: map[string]*Keeper{}}, map[int]*Keeper{}
	for i, m := range ms {
		r.decided(m.c, "d-0", 0, 2)
		r.restoredThere(m.c, "d-0", gen1)
		ks1[i] = rr.turnKeeperOf(m, 1, 2, false, 0)
		tend(t, ks1[i])
		words1.answer(m.named.Endpoint, ks1[i])
	}
	canary, results := r.primary(2, 1, restored, filepath.Join(r.outboxOf(1, 0), gen1.Bundle), words1)
	r.heard(2, 1, ks1)
	first := r.sealed(2, 1, 2)
	// The move is done on their logs: each answers with its keeper of turn
	// 1, and tends the chain of turn 0 closed beside it. Each holds the two
	// generations of turn 0 and the first of turn 1.
	for i, m := range ms {
		r.continued(m.c, "d-0", 0, 2, gen1, first)
		m.keeper, m.beside = ks1[i], []*Keeper{rr.turnKeeperOf(m, 0, 1, true, 0)}
		m.machine().Changed()
		tendMachine(t, m.machine())
		held, err := m.machine().Held()
		must(t, err)
		for _, rec := range []sentinel.SealRecord{gen0, gen1, first} {
			if !slices.Contains(held, rec.KeyID) {
				t.Fatalf("custodian %d holds %v after the move: generation %d is not among it", i, held, rec.Generation)
			}
		}
	}

	// Custodian three is lost: it answers nothing from here on. The first
	// machine of the reserve takes its place by a re-dealing the two that
	// stay and it carry out, each by its own rounds; nothing is assembled.
	// The two that stay ask it in: it keeps the re-dealing, which gives it
	// place 3 — where its host reads the place it comes into.
	lost := ms[3]
	delete(rr.x.carrier, lost.named.Endpoint)
	words1.answer(lost.named.Endpoint, nil)
	r1, err := r.pol.Replacement(r.pol.Set(), 3, 1)
	must(t, err)
	in := rr.machineOf(r.reserve[0])
	set := []*replacer{ms[1], ms[2], in}
	for _, m := range []*replacer{ms[1], ms[2]} {
		rr.x.round(m, r1)
	}
	keeps, err := in.store.Redealings()
	must(t, err)
	if len(keeps) != 1 || keeps[0].ID() != r1.ID() {
		t.Fatalf("the machine of the reserve, asked in, keeps %d re-dealing(s), not the replacement", len(keeps))
	}
	if come, ok := keeps[0].Comes(); !ok || come.ID != string(in.c.kid) || come.Place != 3 {
		t.Fatalf("the replacement it keeps asks %+v in, not it into place 3", come)
	}

	// It is a custodian in that place from here on, as its host makes it.
	// Its log holds no move, and by it the ring is in turn 0: its keeper is
	// of turn 0's chain, and no keeper of turn 1 is made for it.
	in.keeper = rr.turnKeeperOf(in, 0, 1, false, 3)
	tendMachine(t, in.machine())
	if _, err := NewKeeper(rr.turnKeeperConfigFor(in, 1, 2, false, 3)); err == nil || !strings.Contains(err.Error(), "turn 1 has no chain for a custodian to tend") {
		t.Fatalf("a keeper of turn 1 for the machine that came in, its log holding no move: %v", err)
	}
	// It takes the dealings of the generations of turn 0; that of generation
	// 2 waits, for it has no record of that generation: the record is in
	// turn 1's chain, which no keeper of its reads yet.
	notYet := func(turned replace.Turned, rec sentinel.SealRecord) bool {
		for _, err := range turned.Later {
			if errors.Is(err, replace.ErrNotYet) && strings.HasSuffix(err.Error(), replace.ErrNotYet.Error()+": "+rec.KeyID) {
				return true
			}
		}
		return false
	}
	turned := rr.x.round(in, r1)
	if !notYet(turned, first) || notYet(turned, gen0) || notYet(turned, gen1) {
		t.Fatalf("the machine that came in, its keeper of turn 0, at its first round: %v, want the dealing of generation 2 alone waiting for a record of it", turned.Later)
	}
	// It follows the move of turn 0 as a custodian that released nothing
	// does: by the first record of turn 1, which goes on from generation 1,
	// and the words of the custodians beside its shares. By its log the ring
	// is in turn 1 now: it answers with its keeper of turn 1, and tends the
	// chain of turn 0 closed beside it.
	rep, ok, err := rr.executorOf(in, 3).FollowIfCarriedOut()
	if err != nil || !ok || rep.Status != StatusFollowed || rep.Continued == nil || rep.Continued.Generation != first.Generation {
		t.Fatalf("the machine that came in follows the move of turn 0: %+v, %v, %v", rep, ok, err)
	}
	in.keeper, in.beside = rr.turnKeeperOf(in, 1, 2, false, 3), []*Keeper{rr.turnKeeperOf(in, 0, 1, true, 3)}

	// The re-dealing stands with every generation of both chains in force,
	// each named by the chain it is of: the sentinel of turn 0's and its
	// turn, and that of turn 1's.
	rr.x.replaced(r1, set, gen0.KeyID, gen1.KeyID, first.KeyID)
	for _, m := range set {
		if !rr.x.holds(m, r1, gen0.KeyID, gen1.KeyID, first.KeyID) {
			t.Fatalf("%s does not hold a share of each generation in the sharing the re-dealing made", m.c.kid)
		}
	}
	turn0, turn1 := uint64(0), uint64(1)
	for keyID, want := range map[string]replace.Chain{
		gen0.KeyID:  {Sentinel: s1.id(), Turn: &turn0},
		gen1.KeyID:  {Sentinel: s1.id(), Turn: &turn0},
		first.KeyID: {Sentinel: s2.id(), Turn: &turn1},
	} {
		for _, m := range set {
			if got := m.machine().ChainOf(keyID); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s says %s is of the chain %+v, want %+v", m.c.kid, keyID, got, want)
			}
		}
	}
	// What the re-dealing put in force is the machine's, kept in one place:
	// each keeper of the machine that came in holds every generation of both
	// chains by it. The record of a generation is its own chain's: each
	// keeper gives that of its chain's generations, and of no other.
	for _, of := range []struct {
		turn       uint64
		k          *Keeper
		seals, not []sentinel.SealRecord
	}{
		{1, in.keeper, []sentinel.SealRecord{first}, []sentinel.SealRecord{gen0, gen1}},
		{0, in.beside[0], []sentinel.SealRecord{gen0, gen1}, []sentinel.SealRecord{first}},
	} {
		held, err := of.k.Held()
		must(t, err)
		for _, rec := range []sentinel.SealRecord{gen0, gen1, first} {
			if !slices.Contains(held, rec.KeyID) {
				t.Fatalf("the machine that came in, its keeper of turn %d: holds %v, and not generation %d", of.turn, held, rec.Generation)
			}
		}
		for _, rec := range of.seals {
			if s, ok := of.k.Sealed(rec.KeyID); !ok || s.Commitments.ID() != rec.Custody.Commitments.ID() {
				t.Fatalf("the machine that came in, its keeper of turn %d: does not give the record of generation %d of its chain (%v)", of.turn, rec.Generation, ok)
			}
		}
		for _, rec := range of.not {
			if _, ok := of.k.Sealed(rec.KeyID); ok {
				t.Fatalf("the machine that came in, its keeper of turn %d: gives the record of generation %d, of another turn's chain", of.turn, rec.Generation)
			}
		}
	}

	// The sentinel of turn 1 deals to the set the machines left: their
	// words name the re-dealing, it asks one of them how the set came to be,
	// holds the lineage to the policy, seals the state anew for the set in
	// force, and deals the next generation to it.
	words1.answer(in.named.Endpoint, in.keeper)
	anew := rr.sealedAnew(2, 1, r1)
	rr.x.dealtTo(anew, set)
	writeModel(t, restored, "weights v4, trained on server 2", 1.5, -2)
	next := r.sealed(2, 1, anew.Generation+1)
	if next.Custody == nil || next.Custody.InForce != r1.ID() || next.Custody.Turn == nil || *next.Custody.Turn != 1 {
		t.Fatalf("the generation after the state sealed anew: %+v", next.Custody)
	}
	rr.x.dealtTo(next, set)

	// The ring moves on with the set in force. An intruder reads the canary
	// on fleet server 2: the sentinel of turn 1 reports the compromise and
	// stops, and what it sealed last is what the set releases. Fleet server
	// 3 takes the move.
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of turn 1 ended %+v", res)
	}
	restores := r.receives(3, 1, 2)
	r.goes.Store(3)
	// The set releases: custodian 1 and the machine that came in, each by
	// its executor, to the server chosen; custodian 2 releases nothing.
	ctx := context.Background()
	type ran struct {
		m   *replacer
		ex  *Executor
		rep Report
		err error
	}
	done := make(chan ran, 2)
	for m, place := range map[*replacer]uint32{ms[1]: 0, in: 3} {
		ex := rr.executorOf(m, place)
		go func() {
			rep, err := ex.Run(ctx)
			done <- ran{m, ex, rep, err}
		}()
	}
	runs := map[*replacer]ran{}
	for range 2 {
		select {
		case d := <-done:
			if d.err != nil || d.rep.Status != StatusRestored || d.rep.Genome == nil || d.rep.Genome.Generation != next.Generation || d.rep.Genome.BundleSHA256 != next.BundleSHA256 {
				t.Fatalf("%s's move: %+v, genome %+v (%v); generation %d is the one to restore", d.m.c.kid, d.rep, d.rep.Genome, d.err, next.Generation)
			}
			runs[d.m] = d
		case <-time.After(30 * time.Second):
			t.Fatal("the set in force did not restore on fleet server 3")
		}
	}
	// Fleet server 3 heard the set in force as the machines came to it — by
	// the lineage its copy of turn 1's chain keeps, which the sentinel of
	// turn 1 keeps beside its records, and by the one each machine of the
	// set carries in its handshake —: the re-dealing, the machine that came
	// in in place 3, and no place for the machine that was lost. Its receipt,
	// signed, names the releases the key was assembled from: custodian 1's
	// in place 1 and the machine that came in's in place 3, of the sharing
	// the sentinel of turn 1 dealt to that set.
	view, _ := r.sites[2].taking.Load().CustodyView()
	places := map[string]uint32{}
	for _, c := range view.Custodians {
		places[c.SigningKeyID] = c.Index
	}
	if view.InForce != r1.ID() || len(places) != 3 || places[string(in.c.kid)] != 3 || places[string(lost.c.kid)] != 0 {
		t.Fatalf("the set fleet server 3 holds in force: %+v", view)
	}
	want := []string{"1:" + string(ms[1].c.kid), "3:" + string(in.c.kid)}
	for m, d := range runs {
		c := d.rep.Custody
		if c == nil {
			t.Fatalf("%s's move names no custody", m.c.kid)
		}
		var by []string
		for _, rel := range c.Releases {
			by = append(by, fmt.Sprintf("%d:%s", rel.Index, rel.Custodian))
		}
		if used := c.ShareUsed != nil && *c.ShareUsed; !used || c.Sharing != next.Custody.Commitments.ID() || !slices.Equal(by, want) {
			t.Fatalf("%s's receipt: its share used %v, the sharing %.12s, the releases %v; want its share used, the sharing %.12s, the releases %v", m.c.kid, used, c.Sharing, by, next.Custody.Commitments.ID(), want)
		}
	}

	// Turn 2, on fleet server 3: the two that released give their words of
	// it, and the server's sentinel goes on from the generation restored
	// under them, learns the set in force from the words and the lineage,
	// and deals the turn's first generation to it.
	state, parent := filepath.Join(restores, next.KeyID), filepath.Join(r.outboxOf(2, 1), next.Bundle)
	placeOf := map[int]uint32{1: 0, 2: 0, 3: 3}
	words2, ks2 := &keeperWords{keepers: map[string]*Keeper{}}, map[int]*Keeper{}
	for i, m := range map[int]*replacer{1: ms[1], 3: in} {
		ks2[i] = rr.turnKeeperOf(m, 2, 3, false, placeOf[i])
		tend(t, ks2[i])
		words2.answer(m.named.Endpoint, ks2[i])
	}
	r.primary(3, 2, state, parent, words2)
	r.heard(3, 2, ks2)
	turn2 := r.sealed(3, 2, next.Generation+1)
	if turn2.Custody == nil || turn2.Custody.InForce != r1.ID() || turn2.Custody.Turn == nil || *turn2.Custody.Turn != 2 || turn2.ParentBundleSHA256 != next.BundleSHA256 {
		t.Fatalf("the first generation of turn 2: %+v, custody %+v", turn2, turn2.Custody)
	}
	// The move is done: the two that released record it, and custodian 2
	// follows by their words.
	for m, d := range runs {
		released, err := ReleasedBy(d.rep)
		must(t, err)
		if cr, err := d.ex.Continue(ctx, released); err != nil || cr.Generation != turn2.Generation || cr.ParentGeneration != next.Generation {
			t.Fatalf("%s recorded the move as %+v (%v)", m.c.kid, cr, err)
		}
	}
	if rep, ok, err := rr.executorOf(ms[2], 0).FollowIfCarriedOut(); err != nil || !ok || rep.Status != StatusFollowed || rep.Continued == nil || rep.Continued.Generation != turn2.Generation {
		t.Fatalf("custodian 2 follows the move of turn 1: %+v, %v, %v", rep, ok, err)
	}
	// Each machine of the set answers with its keeper of turn 2 and tends
	// the chains of turns 1 and 0 closed beside it; each takes its share of
	// the first generation of turn 2, and nobody records a fault.
	for i, m := range map[int]*replacer{1: ms[1], 2: ms[2], 3: in} {
		k := ks2[i]
		if k == nil {
			k = rr.turnKeeperOf(m, 2, 3, false, placeOf[i])
		}
		m.keeper, m.beside = k, []*Keeper{rr.turnKeeperOf(m, 1, 2, true, placeOf[i]), rr.turnKeeperOf(m, 0, 1, true, placeOf[i])}
		m.machine().Changed()
		tendMachine(t, m.machine())
	}
	rr.x.dealtTo(turn2, set)
	rr.spentByTheCount(map[int]*replacer{1: ms[1], 2: ms[2], 3: in}, placeOf, r1, []string{gen0.KeyID, gen1.KeyID, first.KeyID}, turn2, state)
}
