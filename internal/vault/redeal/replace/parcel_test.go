// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// wire is the three machines of a re-dealing and what passes between them:
// the offers a custodian that stays holds of the others, which are in its
// memory and no more, and the parcels, of which some are lost on the way.
type wire struct {
	x    *rig
	p    map[uint32]*party
	bids map[uint32]map[uint32]Bid
	rnd  *mrand.Rand
	// lost is how many of a hundred questions and parcels do not arrive, and
	// forgets how many of a hundred turns find the custodian started again:
	// with no offer in its memory.
	lost, forgets int
}

func (x *rig) wire(p map[uint32]*party, seed int64, lost, forgets int) *wire {
	return &wire{x: x, p: p, bids: map[uint32]map[uint32]Bid{2: {}, 3: {}}, rnd: mrand.New(mrand.NewSource(seed)), lost: lost, forgets: forgets}
}

func (w *wire) arrives() bool { return w.rnd.Intn(100) >= w.lost }

// turn is one machine's turn: a custodian that stays asks the members it
// holds no offer of, the machine does what it can, and gives its parcel to
// each of the others. It returns what the turn came to.
func (w *wire) turn(place uint32) Turned {
	t := w.x.t
	t.Helper()
	var bids []Bid
	if held, deals := w.bids[place]; deals {
		if w.rnd.Intn(100) < w.forgets {
			clear(held)
		}
		for to := uint32(1); to <= 3; to++ {
			if _, has := held[to]; to == place || has || !w.arrives() {
				continue
			}
			// A machine that asks nothing more is not asked for it.
			question, err := w.p[place].member().Ask(to, w.x.number())
			if err != nil {
				continue
			}
			d, m := w.x.machines[place], w.x.machines[to]
			q, err := statement.ParseQuestion(question, statement.QuestionCheck{PolicySerial: serial, PolicySHA256: w.x.policy, To: m.id, From: d.id, Place: place, Key: d.key.Public()})
			require.NoError(t, err)
			offer, err := w.p[to].member().Offer(q)
			if err != nil || !w.arrives() {
				continue
			}
			b, err := w.p[place].member().Bid(question, offer)
			require.NoError(t, err)
			held[to] = b
		}
		for _, b := range held {
			bids = append(bids, b)
		}
	}
	out, err := w.p[place].member().Turn(bids, w.x.kids)
	require.NoError(t, err)
	// The parcel goes over the wire as bytes.
	raw, err := json.Marshal(out.Parcel)
	require.NoError(t, err)
	for _, to := range w.rnd.Perm(3) {
		if to := uint32(to + 1); to != place && w.arrives() {
			var parcel Parcel
			require.NoError(t, json.Unmarshal(raw, &parcel))
			w.p[to].member().Take(parcel)
		}
	}
	return out
}

// round is a turn of each machine, in an order of the wire's choosing.
func (w *wire) round() map[uint32]Turned {
	out := map[uint32]Turned{}
	for _, i := range w.rnd.Perm(3) {
		out[uint32(i+1)] = w.turn(uint32(i + 1))
	}
	return out
}

// done says whether the re-dealing stands for every machine with every
// generation of the rig in force.
func (w *wire) done() bool {
	for place := uint32(1); place <= 3; place++ {
		if len(w.p[place].stood()) != 2 {
			return false
		}
	}
	return true
}

// The three machines of a replacement give each other parcels, in whatever
// order, with questions and parcels lost on the way and custodians that
// forget the offers they held: the re-dealing comes to stand for all
// three, every generation comes in force, any two of the new shares give
// each key, and nothing was signed, recorded or dealt twice on the way.
func TestTurn_TheMachinesGiveEachOtherParcelsUntilTheReDealingStands(t *testing.T) {
	// Under the race detector, which slows this eight times and finds
	// nothing in one goroutine, two of the twelve are run.
	seeds := int64(12)
	if raceDetector {
		seeds = 2
	}
	for seed := int64(1); seed <= seeds; seed++ {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			x := newRig(t)
			p := x.parties()
			w := x.wire(p, seed, 40, 20)
			rounds := 0
			for ; !w.done(); rounds++ {
				require.Less(t, rounds, 200, "the re-dealing did not come to stand")
				x.clock.Step(time.Second)
				for place, out := range w.round() {
					require.False(t, out.Stopped || out.Elsewhere, "machine %d", place)
				}
			}
			// With nothing lost on the way any more, every machine comes to hold
			// what the others said; and a turn more of each changes nothing.
			w.lost, w.forgets = 0, 0
			w.round()
			w.round()
			before := map[uint32]int{}
			for place := uint32(1); place <= 3; place++ {
				before[place] = len(p[place].log)
			}
			last := w.round()
			for place := uint32(1); place <= 3; place++ {
				require.Len(t, p[place].log, before[place], "machine %d", place)
				require.Len(t, p[place].said(kept.Dealing), 4, "machine %d: the opening and one dealing of each custodian that stays", place)
				require.Len(t, p[place].said(kept.Acceptance), 6, "machine %d", place)
				require.Len(t, p[place].said(kept.InForce), 6, "machine %d", place)
				require.Empty(t, last[place].Later, "machine %d", place)
				parcel := last[place].Parcel
				require.Equal(t, ParcelSchema, parcel.Schema)
				require.Equal(t, x.r.ID(), parcel.Redealing.ID())
				require.Len(t, parcel.Acceptances, 2, "of the openings, and of the generations")
				require.Len(t, parcel.InForce, 2)
				require.Empty(t, parcel.Charges)
				dealt := 0
				if place != 1 {
					dealt = 2
				}
				require.Len(t, parcel.Dealings, dealt, "the opening and one dealing of a custodian that stays; none of the machine that came in")
				// On its log: what it dealt, what it accepted, what it put in
				// force, each once — and nothing else.
				require.Len(t, p[place].dealer(), dealt)
				require.Len(t, p[place].redealt(), 2)
				require.Len(t, p[place].stood(), 2)
				require.Len(t, p[place].log, dealt+4)
				require.Len(t, p[place].held(), 2)
			}
			generations := accepted1(t, last[1].Parcel.Acceptances[1])
			if len(generations.Generations) == 0 {
				generations = accepted1(t, last[1].Parcel.Acceptances[0])
			}
			for g := range x.kids {
				x.gives(p, g, generations.Generations[g].Commitments)
			}
		})
	}
}

// A sub-share that does not open reaches every machine by the parcels: the
// member accuses, the others judge, and all three name the dealer. Nothing
// of the re-dealing stands, and no generation comes in force.
func TestTurn_AFaultReachesEveryMachine(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	w := x.wire(p, 1, 0, 0)
	// Custodian 2 opens as it should, and then deals the machine that comes
	// in a sub-share that does not open.
	_, err := p[2].member().Open(p[2].bids(p))
	require.NoError(t, err)
	p[2].spoil = func(gens []statement.GenerationDealing, _ map[uint32]escrow.PublicKey) {
		gens[0].SubShares[0].Ciphertext[0] ^= 1
	}
	p[2].deal(p, 0, 1)
	var last map[uint32]Turned
	for i := 0; i < 4; i++ {
		last = w.round()
	}
	for place := uint32(1); place <= 3; place++ {
		require.True(t, last[place].Stopped, "machine %d", place)
		faults := p[place].faults()
		require.Len(t, faults, 1, "machine %d", place)
		require.Equal(t, [2]any{uint32(2), true}, [2]any{faults[0].Wrong, faults[0].AsDealer})
		require.Empty(t, p[place].stood())
		require.Empty(t, last[place].Parcel.InForce)
	}
	// The accuser gives its accusation with the dealing it is of; the
	// others have none of their own to give.
	require.Len(t, last[1].Parcel.Charges, 1)
	require.Empty(t, last[2].Parcel.Charges)
	require.Empty(t, last[3].Parcel.Charges)
}

// A machine that accuses two dealers gives each accusation with the
// dealing it is of, and with no other.
func TestTurn_EachAccusationGoesWithItsDealing(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealings := map[string]bool{}
	for _, dealer := range []uint32{2, 3} {
		p[dealer].spoil = func(gens []statement.GenerationDealing, _ map[uint32]escrow.PublicKey) {
			gens[0].SubShares[0].Ciphertext[0] ^= 1
		}
		raw := p[dealer].deal(p, 0, 1)
		dealings[statement.Digest(raw)] = true
		out, err := p[1].member().Dealt(raw)
		require.NoError(t, err)
		require.NotNil(t, out.Accusation)
	}
	out, err := p[1].member().Turn(nil, x.kids)
	require.NoError(t, err)
	require.True(t, out.Stopped)
	require.Len(t, out.Parcel.Charges, 2)
	for _, c := range out.Parcel.Charges {
		var a statement.Accusation
		require.NoError(t, json.Unmarshal(c.Accusation, &a))
		require.Equal(t, a.Dealing, statement.Digest(c.Dealing))
		require.True(t, dealings[a.Dealing])
		delete(dealings, a.Dealing)
	}
	// And each of the two it accuses takes both: its own dealing, and the
	// other's, which it has not.
	for _, dealer := range []uint32{2, 3} {
		require.Empty(t, p[dealer].member().Take(out.Parcel))
		require.Len(t, p[dealer].faults(), 2)
	}
}

// A turn finishes what a restart cut off: the fault of the machine's own
// accusation and the key it gave up, and the verdict of an accusation of
// another member that it keeps. And a machine for which another re-dealing
// of the set stands says so, and does nothing in this one.
func TestTurn_FinishesWhatARestartCutOffAndSaysWhereItStands(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealing, accusation := x.spoiled(p, 1, 3)
	// Its own accusation: kept, and the log took no record.
	p[3].refuses = audit_event.KindCustodyFault
	_, err := p[3].member().Dealt(dealing)
	require.ErrorContains(t, err, "the audit log does not take the record")
	// And the accusation of the machine that came in, the same way.
	_, err = p[3].member().Accused(dealing, accusation)
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Empty(t, p[3].log)
	p[3].refuses = ""
	out, err := p[3].member().Turn(nil, x.kids)
	require.NoError(t, err)
	require.True(t, out.Stopped)
	require.False(t, out.Elsewhere)
	require.Len(t, p[3].faults(), 2, "its own finding, and its verdict of the other's accusation")
	require.Len(t, out.Parcel.Charges, 1, "its own accusation; the other's is the other's to give")
	spent, err := p[3].member().Kept.Spent(2)
	require.NoError(t, err)
	require.Len(t, spent, 1, "the key it gave up is destroyed")

	// Another re-dealing of the set stands.
	fresh := newRig(t)
	q := fresh.parties()
	y, second := fresh.second(q)
	y.replaced(second)
	for _, place := range []uint32{2, 3} {
		out, err := q[place].member().Turn(nil, fresh.kids)
		require.NoError(t, err)
		require.True(t, out.Elsewhere, "machine %d", place)
		require.False(t, out.Stopped)
		require.Empty(t, out.Later)
		require.Empty(t, out.Parcel.Dealings)
	}
}

// A parcel is taken statement by statement: what is not its maker's is
// said and left, and the rest is taken all the same. A parcel of another
// re-dealing, or of another kind of thing, is not read.
func TestTake_EachStatementAsItsMakersOrNotAtAll(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	bids := p[2].bids(p)
	out, err := p[2].member().Turn(bids, x.kids)
	require.NoError(t, err)
	require.Empty(t, out.Later)
	parcel := out.Parcel
	require.Len(t, parcel.Dealings, 2)

	other := parcel
	other.Schema = "vault-genome/custody-parcel/v0"
	require.ErrorContains(t, p[1].member().Take(other)[0], "a parcel of schema")
	y, _ := x.second(p)
	other = parcel
	other.Redealing = y.r
	require.ErrorContains(t, p[1].member().Take(other)[0], "of another re-dealing than this one")
	require.Empty(t, p[1].said(kept.Dealing))

	// What is no dealing, no accusation, no acceptance and no record, among
	// what is.
	mixed := parcel
	mixed.Dealings = append([][]byte{[]byte("{")}, parcel.Dealings...)
	mixed.Acceptances = [][]byte{[]byte(`{"place": 9}`)}
	mixed.InForce = [][]byte{[]byte(`{"place": 2}`)}
	mixed.Charges = []Charge{{Accusation: []byte(`{"place": 3}`), Dealing: parcel.Dealings[0]}}
	not := p[1].member().Take(mixed)
	require.Len(t, not, 4)
	require.ErrorContains(t, not[0], "dealing 1 of the parcel")
	require.ErrorContains(t, not[1], "accusation 1 of the parcel")
	require.ErrorContains(t, not[2], "acceptance 1 of the parcel")
	require.ErrorContains(t, not[3], "record 1 of the parcel that something is in force")
	require.Len(t, p[1].said(kept.Dealing), 2, "both dealings of custodian 2, taken")
	require.Empty(t, p[1].said(kept.Accusation))
	require.Empty(t, p[1].log)
	// The whole parcel again: nothing is taken twice, and nothing is said.
	require.Empty(t, p[1].member().Take(parcel))
	require.Len(t, p[1].said(kept.Dealing), 2)
}

// A parcel carries nothing that is not on its machine's log: while the log
// takes no record the turn gives nothing, and what was kept meanwhile is in
// the parcel once its record is written.
func TestTurn_GivesNothingThatIsNotOnTheLog(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	for _, dealer := range []uint32{2, 3} {
		out, err := p[dealer].member().Turn(p[dealer].bids(p), x.kids)
		require.NoError(t, err)
		require.Empty(t, p[1].member().Take(out.Parcel))
	}
	p[1].refuses = audit_event.KindKeySharesRedealt
	_, err := p[1].member().Turn(nil, x.kids)
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Len(t, p[1].said(kept.Acceptance), 2, "kept: of the openings, and of the generations")
	require.Empty(t, p[1].log)
	p[1].refuses = ""
	out, err := p[1].member().Turn(nil, x.kids)
	require.NoError(t, err)
	require.Len(t, out.Parcel.Acceptances, 2)
	require.Len(t, p[1].redealt(), 2)
	require.Empty(t, out.Parcel.Dealings, "the machine that comes in deals nothing")
	require.Empty(t, out.Later)

	// What a turn cannot do now is said, and the turn gives what it has: a
	// custodian with no offer of the others yet opens nothing.
	fresh := newRig(t)
	q := fresh.parties()
	waits, err := q[2].member().Turn(nil, fresh.kids)
	require.NoError(t, err)
	require.Len(t, waits.Later, 1)
	require.ErrorContains(t, waits.Later[0], "open the re-dealing: replace: no offer of the member in place 1")
	require.Empty(t, waits.Parcel.Dealings)
	require.False(t, waits.Stopped || waits.Elsewhere)
}

// A machine that put a generation in force and has a fault on its record
// since finishes what it put in force: the share it holds of that
// generation in another re-dealing of the set is destroyed all the same.
func TestStand_AMachineWithAFaultFinishesWhatItPutInForce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where the mode of a directory forbids it")
	}
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	x.opened(p, 0)
	y.opened(q, 0)
	x.hears(p, x.accepts(p))
	y.hears(q, y.accepts(q))
	dir := filepath.Join(p[2].dir, x.r.ID())
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	require.NoError(t, os.Chmod(dir, 0o500))
	_, err := q[2].member().Stand()
	require.ErrorContains(t, err, "destroy the share of "+x.kids[0])
	require.Len(t, q[2].stood(), 2)
	// A fault comes on its record of the re-dealing that stands. While the
	// store still refuses, that is what the machine says; then it finishes,
	// and says that it is stopped.
	_, err = q[2].member().Kept.Put(kept.Accusation, 1, []byte("an accusation"))
	require.NoError(t, err)
	_, err = q[2].member().Stand()
	require.ErrorContains(t, err, "destroy the share of "+x.kids[0])
	require.NoError(t, os.Chmod(dir, 0o700))
	_, err = q[2].member().Stand()
	require.ErrorIs(t, err, ErrStopped)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	require.Len(t, q[2].gone(), 1)
	require.Len(t, q[2].stood(), 2)
	// And its turn gives what it put in force.
	out, err := q[2].member().Turn(nil, y.kids)
	require.NoError(t, err)
	require.True(t, out.Stopped)
	require.Len(t, out.Parcel.InForce, 2)
}
