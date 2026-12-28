// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"fmt"
	"maps"
	mrand "math/rand"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// wire is the three machines of a re-dealing and what passes between them:
// the offers a custodian that stays holds of the others — by member and by
// what each is for, its opening or a generation —, which are in its memory
// and no more, and the parcels, of which some are lost on the way.
type wire struct {
	x    *rig
	p    map[uint32]*party
	bids map[uint32]map[bidOf]Bid
	rnd  *mrand.Rand
	// lost is how many of a hundred questions and parcels do not arrive, and
	// forgets how many of a hundred turns find the custodian started again:
	// with no offer in its memory.
	lost, forgets int
	// gone are the machines that are lost: one takes no turn, answers no
	// question and is given nothing.
	gone map[uint32]bool
	// alter, when not nil, has its way with a parcel on its way from one
	// machine to another: a machine that tells the others different things.
	alter func(from, to uint32, parcel *Parcel)
}

// bidOf names an offer a dealer holds: of the member in a place, for the
// generation of keyID or, for none, for its opening.
type bidOf struct {
	place uint32
	keyID string
}

func (x *rig) wire(p map[uint32]*party, seed int64, lost, forgets int) *wire {
	w := &wire{x: x, p: p, bids: map[uint32]map[bidOf]Bid{}, rnd: mrand.New(mrand.NewSource(seed)), lost: lost, forgets: forgets}
	for _, dealer := range x.r.Dealers() {
		w.bids[dealer.Place] = map[bidOf]Bid{}
	}
	return w
}

func (w *wire) arrives() bool { return w.rnd.Intn(100) >= w.lost }

// turn is one machine's turn: a custodian that stays asks the members it
// holds no offer of for each key it still wants (Wants) — of its opening,
// and of each generation it still deals —, the machine does what it can,
// and gives its parcel to each of the others. It returns what the turn
// came to.
func (w *wire) turn(place uint32) Turned {
	t := w.x.t
	t.Helper()
	var bids []Bid
	if held, deals := w.bids[place]; deals {
		if w.rnd.Intn(100) < w.forgets {
			clear(held)
		}
		// A machine that asks nothing more is not asked for it.
		wants, _ := w.p[place].member().Wants(w.x.kids)
		for to := uint32(1); to <= 3; to++ {
			for _, keyID := range wants {
				if _, has := held[bidOf{to, keyID}]; to == place || has || w.gone[to] || !w.arrives() {
					continue
				}
				question, err := w.p[place].member().Ask(to, keyID, w.x.number())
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
				held[bidOf{to, keyID}] = b
			}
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
		if to := uint32(to + 1); to != place && !w.gone[to] && w.arrives() {
			var parcel Parcel
			require.NoError(t, json.Unmarshal(raw, &parcel))
			if w.alter != nil {
				w.alter(place, to, &parcel)
			}
			w.p[to].member().Take(parcel)
		}
	}
	return out
}

// round is a turn of each machine that is not lost, in an order of the
// wire's choosing.
func (w *wire) round() map[uint32]Turned {
	out := map[uint32]Turned{}
	for _, i := range w.rnd.Perm(3) {
		if place := uint32(i + 1); !w.gone[place] {
			out[place] = w.turn(place)
		}
	}
	return out
}

// held says whether the re-dealing stands for every machine and every
// machine has signed that it holds its share of the new sharing of every
// generation of the rig, checked: each has its record that the re-dealing
// stands, and an acceptance of its own for each generation. Whether the
// acceptances of the others have reached it — whether anything is in force
// for it — it does not say.
func (w *wire) held() bool {
	for place := uint32(1); place <= 3; place++ {
		stands := false
		for _, s := range w.p[place].stood() {
			stands = stands || (s.Redealing == w.x.r.ID() && len(s.Generations) == 0)
		}
		accepted := map[string]bool{}
		for _, s := range w.p[place].said(kept.Acceptance) {
			if s.Place != place {
				continue
			}
			for _, g := range accepted1(w.x.t, s.Raw).Generations {
				accepted[g.KeyID] = true
			}
		}
		if !stands || len(accepted) != len(w.x.kids) {
			return false
		}
	}
	return true
}

// done says whether the re-dealing stands for every machine with every
// generation of the rig in force: each has, of this re-dealing, its record
// that it stands and its records of the generations — one record, or as
// many as the dealings they were dealt in: what the sentinel dealt is
// dealt anew at once, and what a re-dealing made when the openings of all
// the dealers are in.
func (w *wire) done() bool {
	for place := uint32(1); place <= 3; place++ {
		stands, inForce := false, 0
		for _, s := range w.p[place].stood() {
			if s.Redealing != w.x.r.ID() {
				continue
			}
			stands = stands || len(s.Generations) == 0
			inForce += len(s.Generations)
		}
		if !stands || inForce != len(w.x.kids) {
			return false
		}
	}
	return true
}

// after is the replacement that follows this one, once it stands: of the
// set now in force the custodian in a place is lost, and the n-th machine
// of the reserve comes in there. What a custodian that stays deals then is
// the share it holds of the sharing in force — the one this replacement
// made, or the sentinel's for a generation sealed since —, read from where
// the machine keeps it; and the machines that stay are the machines they
// were, with what they keep and their logs.
func (x *rig) after(p map[uint32]*party, lost uint32, n int) (*rig, map[uint32]*party) {
	x.t.Helper()
	y := *x
	y.machines = maps.Clone(x.machines)
	y.machines[lost] = newMachine(x.t, fmt.Sprintf("reserve-%d", n), lost)
	y.r = statement.Redealing{PolicySerial: serial, PolicySHA256: x.policy, Rank: uint32(n), From: x.r.To, To: slices.Clone(x.r.To)}
	y.r.To[lost-1] = statement.Seat{Place: lost, ID: y.machines[lost].id}
	require.NoError(x.t, y.r.Validate())
	y.old, y.shares, y.made = make([]keyshare.Commitments, len(x.kids)), make([]map[uint32]keyshare.Share, len(x.kids)), maps.Clone(x.made)
	for g, keyID := range x.kids {
		y.old[g], y.shares[g] = x.old[g], x.shares[g]
		for at := uint32(1); at <= 3; at++ {
			_, in, err := p[at].member().Kept.Share(keyID)
			if err != nil {
				require.ErrorIs(x.t, err, kept.ErrNoShare)
				continue
			}
			// A sharing that this replacement made, of which the machines keep
			// their shares — in force for them or not —, and which the
			// openings of the next one name.
			y.made[keyID] = true
			y.old[g], y.shares[g] = in, map[uint32]keyshare.Share{}
			for place := uint32(1); place <= 3; place++ {
				if share, held, err := p[place].member().Kept.Share(keyID); err == nil {
					require.Equal(x.t, in.ID(), held.ID())
					y.shares[g][place] = share
				}
			}
			break
		}
	}
	// The machines that stay keep what they kept of the re-dealings they
	// were members of, this one the last of them.
	q := map[uint32]*party{lost: y.party(lost)}
	for place := uint32(1); place <= 3; place++ {
		if place != lost {
			q[place] = &party{x: &y, place: place, box: p[place].box, earlier: append(slices.Clone(p[place].earlier), x.r)}
		}
	}
	return &y, q
}

// One custodian after another is lost, ten of them, and each is replaced
// by the next machine of the reserve — whichever place it held, the
// machines that came in before among them. Meanwhile the sentinel seals new
// generations and deals them to the set in force. After each replacement
// any two shares of the set in force give every key, and a share of the
// sharing replaced gives nothing with one of the new; after the last no
// machine of the first set is a custodian, and what the first set held
// opens nothing.
func TestTurn_TenCustodiansAreLostOneAfterAnotherAndEachIsReplaced(t *testing.T) {
	// Under the race detector, which finds nothing in one goroutine, three.
	steps := 10
	if raceDetector {
		steps = 3
	}
	x := newRig(t)
	p := x.parties()
	first := slices.Clone(x.shares)
	for n := 1; ; n++ {
		w := x.wire(p, int64(100+n), 25, 10)
		for rounds := 0; !w.done(); rounds++ {
			require.Less(t, rounds, 300, "replacement %d did not come to stand", n)
			x.clock.Step(time.Second)
			for place, out := range w.round() {
				require.False(t, out.Stopped || out.Elsewhere, "replacement %d, machine %d", n, place)
			}
		}
		for g, keyID := range x.kids {
			_, in, err := p[1].member().Kept.Share(keyID)
			require.NoError(t, err)
			require.Equal(t, x.old[g][0], in[0], "the same key")
			x.gives(p, g, in)
		}
		// Each custodian that dealt said in its opening what it held by the
		// replacement before, and dealt each generation by the sharing it
		// held it by: the one a replacement made, or the sentinel's for a
		// generation sealed since.
		for _, seat := range x.r.Dealers() {
			held := 0
			for _, s := range p[seat.Place].said(kept.Dealing) {
				d, err := statement.ReadDealing(s.Raw)
				require.NoError(t, err)
				if s.Place != seat.Place {
					continue
				}
				for _, h := range d.Holds {
					held++
					require.True(t, x.made[h.KeyID], "replacement %d: the opening of place %d names %s", n, seat.Place, h.KeyID)
				}
				for _, g := range d.Generations {
					of := x.sealed[g.KeyID].ID()
					for i, keyID := range x.kids {
						if keyID == g.KeyID && x.made[keyID] {
							of = x.old[i].ID()
						}
					}
					require.Equal(t, of, g.Sharing, "replacement %d: place %d deals %s", n, seat.Place, g.KeyID)
				}
			}
			require.Len(t, x.made, held, "replacement %d: what the opening of place %d names", n, seat.Place)
		}
		// What a custodian that stayed held of the sharings replaced, by the
		// replacement before this one, is destroyed: each destruction on its
		// log, and the share gone from where it was kept.
		for place := uint32(1); place <= 3; place++ {
			earlier := p[place].member().Earlier
			for i, before := range p[place].earlier {
				old, err := earlier[i].Shares()
				require.NoError(t, err)
				require.NotEmpty(t, old)
				for _, s := range old {
					require.False(t, s.DestroyedAt.IsZero(), "replacement %d, machine %d: its share of %s in a replacement before", n, place, s.KeyID)
				}
				// And so are the keys it offered there (SpendOffered).
				live, err := earlier[i].LiveOffers()
				require.NoError(t, err)
				require.Empty(t, live, "replacement %d, machine %d: the keys it offered in a replacement before", n, place)
				// Those of the replacement before this one, by this one.
				if i != len(earlier)-1 {
					continue
				}
				destroyed := 0
				for _, gone := range p[place].gone() {
					if gone.Redealing == before.ID() && gone.InForce == x.r.ID() {
						destroyed++
					}
				}
				require.Len(t, old, destroyed, "replacement %d, machine %d", n, place)
			}
		}
		if n == steps {
			break
		}
		// Every third time the sentinel has sealed a generation more, and
		// dealt it to the set in force.
		if n%3 == 0 {
			x.more(1)
		}
		x, p = x.after(p, uint32(n%3+1), n+1)
	}
	for _, seat := range x.r.To {
		require.Contains(t, seat.ID, "reserve-", "place %d", seat.Place)
	}
	// A share of the first sharing is none of the sharing in force.
	for g := range first {
		_, in, err := p[1].member().Kept.Share(x.kids[g])
		require.NoError(t, err)
		for place := uint32(1); place <= 3; place++ {
			var bad *keyshare.BadShareError
			require.ErrorAs(t, in.Check(first[g][place]), &bad)
		}
	}
}

// One custodian after another is lost, ten of them, each as soon as every
// member of the set holds its share of the new sharing of every generation
// and has signed that it does — and no later: the word of all has reached
// whom it has reached, a sharing is in force for one custodian and not for
// the one beside it, and for some it never comes in force at all, the lost
// custodian's word having gone with it. The two that remain go on giving
// each other what they hold of the replacements before, while the next one
// runs. Each replacement deals every generation anew all the same — from
// the newest sharing the two hold a share of —, so that after each of them
// all three machines hold every generation, and the next loss is survived
// as the one before it was. After the last, any two shares of the set in
// force give every key.
func TestTurn_ACustodianIsLostAsSoonAsEveryMemberHoldsItsShare(t *testing.T) {
	// Ten replacements. Under the race detector, which finds nothing in one
	// goroutine, as few as show the case the rule is there for — a
	// custodian lost with a sharing in force for some and not for all —,
	// and three at the least: with a key for each envelope (finding A1-5)
	// generations come in force sooner after they are held, and the case
	// comes later in the run than the third.
	steps := 10
	x := newRig(t)
	p := x.parties()
	// The replacements before the one that runs, the newest last: of each
	// the machines that are not lost go on taking their turns.
	var before []*wire
	apart := 0
	for n := 1; ; n++ {
		w := x.wire(p, int64(300+n), 25, 10)
		for rounds := 0; !w.held(); rounds++ {
			require.Less(t, rounds, 300, "replacement %d: not every member came to hold its share of every generation", n)
			x.clock.Step(time.Second)
			for place, out := range w.round() {
				require.False(t, out.Stopped || out.Elsewhere, "replacement %d, machine %d", n, place)
			}
			for _, earlier := range before {
				for place, out := range earlier.round() {
					require.False(t, out.Stopped, "replacement %d, machine %d in a replacement before it", n, place)
				}
			}
		}
		// Every machine holds a share of the new sharing of every generation,
		// any two give the key — and of each generation it is one sharing,
		// which is of the key the sentinel sealed.
		inForce := 0
		for g, keyID := range x.kids {
			_, in, err := p[1].member().Kept.Share(keyID)
			require.NoError(t, err)
			require.Equal(t, x.sealed[keyID][0], in[0], "replacement %d: the same key", n)
			x.gives(p, g, in)
			for place := uint32(1); place <= 3; place++ {
				if p[place].inForce(keyID) {
					inForce++
				}
			}
		}
		// How often the custodian was lost with a sharing in force for some
		// and not for all: the case the rule is there for.
		if inForce != 3*len(x.kids) {
			apart++
		}
		x.unblamed(p)
		if n == steps || (raceDetector && n >= 3 && apart > 0) {
			// The last replacement is carried to its end: every generation in
			// force for every machine.
			for rounds := 0; !w.done(); rounds++ {
				require.Less(t, rounds, 300, "the last replacement did not put every generation in force")
				x.clock.Step(time.Second)
				w.round()
			}
			break
		}
		if n%3 == 0 {
			x.more(1)
		}
		lost := uint32(n%3 + 1)
		// The custodian is lost to every replacement it was a member of.
		w.gone = map[uint32]bool{lost: true}
		for _, earlier := range before {
			earlier.gone[lost] = true
		}
		// Of the replacements before, those with two machines left go on.
		before = append(before, w)
		before = slices.DeleteFunc(before, func(e *wire) bool { return len(e.gone) > 1 })
		x, p = x.after(p, lost, n+1)
	}
	require.Positive(t, apart, "no custodian was lost with a sharing in force for some and not for all: the test shows nothing")
	for _, seat := range x.r.To {
		require.Contains(t, seat.ID, "reserve-", "place %d", seat.Place)
	}
	for g, keyID := range x.kids {
		_, in, err := p[1].member().Kept.Share(keyID)
		require.NoError(t, err)
		x.gives(p, g, in)
		for place := uint32(1); place <= 3; place++ {
			require.True(t, p[place].inForce(keyID), "machine %d: %s", place, keyID)
		}
	}
	x.unblamed(p)
}

// inOrder is the keys named in the order a statement names generations
// (statement.Order).
func inOrder(keyIDs []string) []string {
	out := slices.Clone(keyIDs)
	slices.SortFunc(out, statement.Order)
	return out
}

// dealtOnce holds what the machine's log says it dealt: it opened the
// re-dealing once, and dealt each generation named once — in as many
// dealings as the offers of the generations' keys came in, for each
// generation waits for the offers of its own key (finding A1-5). It
// returns how many dealings it made, its opening among them.
func (p *party) dealtOnce(keyIDs []string) int {
	t := p.x.t
	t.Helper()
	opened, dealt := 0, []string{}
	records := p.dealer()
	for _, d := range records {
		if d.Act == ActOpened {
			opened++
			require.Empty(t, d.Generations, "machine %d: its opening deals no generation", p.place)
			continue
		}
		require.NotEmpty(t, d.Generations, "machine %d: a dealing that is not its opening deals a generation", p.place)
		for _, g := range d.Generations {
			dealt = append(dealt, g.KeyID)
		}
	}
	require.Equal(t, 1, opened, "machine %d opened the re-dealing once", p.place)
	require.Equal(t, inOrder(keyIDs), inOrder(dealt), "machine %d dealt each generation once", p.place)
	return len(records)
}

// once holds what a machine keeps and records of a re-dealing that has
// stood for it, with nothing lost on the way any more: each thing once. Of
// every dealer named, one opening and dealings that deal each generation
// once; of every member, the acceptance of the openings, acceptances that
// accept each generation once, and a record in force of each acceptance it
// signed; and on the machine's own log what it dealt, what it accepted and
// what it put in force, each once, and nothing else. How many dealings and
// acceptances that is, is the wire's doing: a dealer's generations come in
// as many dealings as the offers of their keys came in (finding A1-5), and
// a member accepts each set of dealings that deal a generation (join.go).
// It returns how many dealings the machine made and how many acceptances
// it signed.
func (p *party) once(dealers []uint32, keyIDs []string) (dealt, signed int) {
	t := p.x.t
	t.Helper()
	want := inOrder(keyIDs)
	opened, generations := map[uint32]int{}, map[uint32][]string{}
	for _, s := range p.said(kept.Dealing) {
		d, err := statement.ReadDealing(s.Raw)
		require.NoError(t, err)
		if len(d.Generations) == 0 {
			opened[d.Place]++
		}
		for _, g := range d.Generations {
			generations[d.Place] = append(generations[d.Place], g.KeyID)
		}
	}
	require.Len(t, opened, len(dealers), "machine %d: the openings of the dealers, and of no one else", p.place)
	require.Len(t, generations, len(dealers), "machine %d: the dealings of the dealers, and of no one else", p.place)
	for _, dealer := range dealers {
		require.Equal(t, 1, opened[dealer], "machine %d: the opening of dealer %d, once", p.place, dealer)
		require.Equal(t, want, inOrder(generations[dealer]), "machine %d: each generation of dealer %d, once", p.place, dealer)
	}
	accepted, inForce := map[uint32][]statement.Acceptance{}, map[uint32]int{}
	for _, s := range p.said(kept.Acceptance) {
		var a statement.Acceptance
		require.NoError(t, json.Unmarshal(s.Raw, &a))
		accepted[s.Place] = append(accepted[s.Place], a)
	}
	for _, s := range p.said(kept.InForce) {
		inForce[s.Place]++
	}
	require.Len(t, accepted, len(p.x.r.To), "machine %d: the acceptances of every member, and of no one else", p.place)
	require.Len(t, inForce, len(p.x.r.To), "machine %d: the records in force of every member, and of no one else", p.place)
	for _, seat := range p.x.r.To {
		openings, of := 0, []string{}
		for _, a := range accepted[seat.Place] {
			if len(a.Generations) == 0 {
				openings++
			}
			for _, g := range a.Generations {
				of = append(of, g.KeyID)
			}
		}
		require.Equal(t, 1, openings, "machine %d: member %d accepted the openings once", p.place, seat.Place)
		require.Equal(t, want, inOrder(of), "machine %d: member %d accepted each generation once", p.place, seat.Place)
		require.Equal(t, len(accepted[seat.Place]), inForce[seat.Place], "machine %d: of member %d, a record in force of each acceptance it signed", p.place, seat.Place)
	}
	// On its own log: what it dealt, what it accepted, what it put in force,
	// each once — and nothing else.
	if slices.Contains(dealers, p.place) {
		dealt = p.dealtOnce(keyIDs)
	} else {
		require.Empty(t, p.dealer(), "machine %d deals nothing", p.place)
	}
	signed = len(accepted[p.place])
	redealt := p.redealt()
	require.Len(t, redealt, signed, "machine %d: a record of each acceptance it signed", p.place)
	openings, of := 0, []string{}
	for _, r := range redealt {
		if len(r.Generations) == 0 {
			openings++
		}
		for _, g := range r.Generations {
			of = append(of, g.KeyID)
		}
	}
	require.Equal(t, 1, openings, "machine %d: on its log, the openings accepted once", p.place)
	require.Equal(t, want, inOrder(of), "machine %d: on its log, each generation accepted once", p.place)
	require.Len(t, p.stood(), signed, "machine %d: on its log, each acceptance it signed in force once", p.place)
	require.Len(t, p.log, dealt+2*signed, "machine %d: on its log, nothing else", p.place)
	return dealt, signed
}

// The three machines of a replacement give each other parcels, in whatever
// order, with questions and parcels lost on the way and custodians that
// forget the offers they held: the re-dealing comes to stand for all
// three, every generation comes in force, any two of the new shares give
// each key, and nothing was signed, recorded or dealt twice on the way —
// in however many dealings a custodian's generations came, as the offers
// of their keys came.
func TestTurn_TheMachinesGiveEachOtherParcelsUntilTheReDealingStands(t *testing.T) {
	// Under the race detector, which slows this eight times and finds
	// nothing in one goroutine, two of the twelve are run.
	seeds := int64(12)
	if raceDetector {
		seeds = 2
	}
	// How many custodians, over the seeds, dealt their generations in more
	// dealings than one: some must, for each generation waits for the offers
	// of its own key (finding A1-5).
	split := 0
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
			var dealers []uint32
			for _, seat := range x.r.Dealers() {
				dealers = append(dealers, seat.Place)
			}
			for place := uint32(1); place <= 3; place++ {
				require.Len(t, p[place].log, before[place], "machine %d", place)
				dealt, signed := p[place].once(dealers, x.kids)
				if dealt > 2 {
					split++
				}
				require.Empty(t, last[place].Later, "machine %d", place)
				parcel := last[place].Parcel
				require.Equal(t, ParcelSchema, parcel.Schema)
				require.Equal(t, x.r.ID(), parcel.Redealing.ID())
				require.Len(t, parcel.Acceptances, signed, "of the openings, and of the generations")
				require.Len(t, parcel.InForce, signed)
				require.Empty(t, parcel.Charges)
				require.Len(t, parcel.Dealings, dealt, "the dealings of a custodian that stays, its opening among them; none of the machine that came in")
				require.Len(t, p[place].held(), 2)
			}
			commitments := map[string]keyshare.Commitments{}
			for _, raw := range last[1].Parcel.Acceptances {
				for _, g := range accepted1(t, raw).Generations {
					commitments[g.KeyID] = g.Commitments
				}
			}
			for g, keyID := range x.kids {
				x.gives(p, g, commitments[keyID])
			}
		})
	}
	require.Positive(t, split, "no custodian dealt its generations in more dealings than one: the test shows nothing of it")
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
	p[2].spoil = func(gens []statement.GenerationDealing) {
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
		p[dealer].spoil = func(gens []statement.GenerationDealing) {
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
	defer noPanic(t)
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
	// The two that deal turn, take each other's parcels and turn again,
	// accepting; the machine that comes in takes what they give then: it
	// accepts the openings after them (internal/vault/redeal).
	bids, given := map[uint32][]Bid{2: p[2].bids(p), 3: p[3].bids(p)}, map[uint32]Parcel{}
	for _, dealer := range []uint32{2, 3} {
		out, err := p[dealer].member().Turn(bids[dealer], x.kids)
		require.NoError(t, err)
		given[dealer] = out.Parcel
	}
	require.Empty(t, p[2].member().Take(given[3]))
	require.Empty(t, p[3].member().Take(given[2]))
	for _, dealer := range []uint32{2, 3} {
		out, err := p[dealer].member().Turn(bids[dealer], x.kids)
		require.NoError(t, err)
		require.Empty(t, p[1].member().Take(out.Parcel))
	}
	own := func() int {
		n := 0
		for _, s := range p[1].said(kept.Acceptance) {
			if s.Place == 1 {
				n++
			}
		}
		return n
	}
	p[1].refuses = audit_event.KindKeySharesRedealt
	_, err := p[1].member().Turn(nil, x.kids)
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Equal(t, 2, own(), "kept: of the openings, and of the generations")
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

// When a generation is in force by a replacement, a custodian that stayed
// destroys what it keeps of the generation in the re-dealings before: its
// share of the sharing replaced, where it keeps that of the replacement
// before — the destruction on its log first, once, and finished after a
// restart that fell between —, and a share it made there of another
// sharing of the key, which never came in force for it and comes in force
// no more.
func TestStand_WhatItKeepsOfTheGenerationInTheReDealingsBeforeIsDestroyed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where the mode of a directory forbids it")
	}
	x := newRig(t)
	p := x.parties()
	x.replaced(p)
	y, q := x.after(p, 2, 2)
	// Custodian 3 keeps, of another re-dealing before this one, a share of
	// another sharing of a key than the one this replacement replaces: one
	// that was made there and never put in force.
	apart := x.r
	apart.Rank = 9
	apart.To = []statement.Seat{{Place: 1, ID: "reserve-9"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(t, apart.Validate())
	q[3].earlier = append(q[3].earlier, apart)
	other := q[3].member().Earlier[1]
	require.NoError(t, other.PutShare(x.kids[0], x.shares[0][3], x.old[0]))
	_, err := other.Offer(1, "", kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	// And of a third, a key it offered a dealer there and no share: that
	// one may stand for it yet and deal it what it is to keep, and is over
	// for it by the count (failover.Keeper).
	waiting := x.r
	waiting.Rank = 8
	waiting.To = []statement.Seat{{Place: 1, ID: "reserve-8"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(t, waiting.Validate())
	q[3].earlier = append(q[3].earlier, waiting)
	asked, err := q[3].member().Earlier[2].Offer(1, "", kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)

	// The second replacement, as far as the certificates. The custodians
	// that deal hold both generations by the sharings the first made: each
	// says so in its opening, and deals when it has the other's.
	dealt, bids := map[uint32][][]byte{}, map[uint32][]Bid{}
	for _, dealer := range []uint32{1, 3} {
		bids[dealer] = q[dealer].bids(q)
		opening, err := q[dealer].member().Open(bids[dealer])
		require.NoError(t, err)
		said, err := statement.ReadDealing(opening)
		require.NoError(t, err)
		require.Equal(t, []statement.Holding{holding(y.kids[0], y.old[0]), holding(y.kids[1], y.old[1])}, said.Holds)
		dealt[dealer] = [][]byte{opening}
		// Before the other's opening is here it deals nothing, and says why.
		none, err := q[dealer].member().Deal(bids[dealer], y.kids)
		if dealer == 1 {
			require.ErrorIs(t, err, ErrNotYet)
			require.ErrorContains(t, err, "the opening of the dealer in place 3 has not come")
			require.Empty(t, none)
		}
	}
	// Every member takes the openings first: what is dealt anew of a sharing
	// that a re-dealing made is what they all name.
	for place := uint32(1); place <= 3; place++ {
		for _, dealer := range []uint32{1, 3} {
			if dealer != place {
				q[place].takes(dealt[dealer][0])
			}
		}
	}
	for _, dealer := range []uint32{1, 3} {
		rest, err := q[dealer].member().Deal(bids[dealer], y.kids)
		require.NoError(t, err)
		require.NotEmpty(t, rest)
		dealt[dealer] = append(dealt[dealer], rest...)
	}
	for place := uint32(1); place <= 3; place++ {
		for _, dealer := range []uint32{1, 3} {
			if dealer != place {
				q[place].takes(dealt[dealer][1:]...)
			}
		}
	}
	y.hears(q, y.accepts(q))
	before := filepath.Join(q[3].dir, x.r.ID())
	t.Cleanup(func() { _ = os.Chmod(before, 0o700) })

	// The log takes no record of a destruction: nothing is destroyed.
	q[3].refuses = audit_event.KindKeyShareDestroyed
	_, err = q[3].member().Stand()
	require.ErrorContains(t, err, "the audit log does not take the record")
	held, err := q[3].member().Earlier[0].Shares()
	require.NoError(t, err)
	require.Len(t, held, 2)
	for _, s := range held {
		require.True(t, s.DestroyedAt.IsZero(), "the share of %s", s.KeyID)
	}
	require.Len(t, q[3].stood(), 4, "of the first replacement, and of this one: in force before anything is destroyed for it")
	q[3].refuses = ""
	// The store refuses the destruction: it is on the log, and the share is
	// there still.
	require.NoError(t, os.Chmod(before, 0o500))
	x.clock.Step(time.Minute)
	logged := x.clock.Now()
	_, err = q[3].member().Stand()
	require.ErrorContains(t, err, "destroy the share of "+x.kids[0])
	require.Len(t, q[3].gone(), 1)
	_, _, err = q[3].member().Earlier[0].Share(x.kids[0])
	require.NoError(t, err)
	require.NoError(t, os.Chmod(before, 0o700))
	// It finishes: both shares of the replacement before are destroyed, each
	// under the time its record has, and each recorded once.
	x.clock.Step(time.Hour)
	_, err = q[3].member().Stand()
	require.NoError(t, err)
	_, err = q[3].member().Stand()
	require.NoError(t, err)
	var gone, apartGone []GoneSharePayload
	for _, g := range q[3].gone() {
		if g.Redealing == x.r.ID() {
			gone = append(gone, g)
		} else {
			apartGone = append(apartGone, g)
		}
	}
	require.Len(t, gone, 2)
	held, err = q[3].member().Earlier[0].Shares()
	require.NoError(t, err)
	for g, s := range held {
		require.False(t, s.DestroyedAt.IsZero())
		require.Equal(t, GoneSharePayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 3, Redealing: x.r.ID(), InForce: y.r.ID(),
			Generation: uint64(4 + g), KeyID: x.kids[g], Sharing: s.Sharing, Reason: gone[g].Reason, DestroyedAt: gone[g].DestroyedAt}, gone[g])
		require.Contains(t, gone[g].Reason, "the sharing is replaced")
		require.Equal(t, y.old[g].ID(), s.Sharing, "the sharing this replacement replaces")
	}
	require.Equal(t, logged, gone[0].DestroyedAt, "the time of the record that the restart found")
	require.Equal(t, logged, held[0].DestroyedAt)
	// The share of the other sharing, in the other re-dealing before, is
	// destroyed too, and its record says why: it is of no sharing this
	// replacement replaces, and of a generation a later set holds.
	require.Len(t, apartGone, 1)
	require.Equal(t, GoneSharePayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 3, Redealing: apart.ID(), InForce: y.r.ID(),
		Generation: 4, KeyID: x.kids[0], Sharing: x.sealed[x.kids[0]].ID(), Reason: "the generation is in force in a re-dealing of a later set: this share comes in force no more",
		DestroyedAt: apartGone[0].DestroyedAt}, apartGone[0])
	_, _, err = other.Share(x.kids[0])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	// The keys it offered in the re-dealings before whose every share it
	// made is gone go with them (SpendOffered); the one it made no share
	// in keeps its key.
	for _, o := range q[3].member().Earlier[:2] {
		live, err := o.LiveOffers()
		require.NoError(t, err)
		require.Empty(t, live, "keys offered in %.12s", o.Redealing().ID())
	}
	_, err = q[3].member().Earlier[2].Offered(1, "", escrow.KeyTag(asked))
	require.NoError(t, err, "the key offered in a re-dealing before this one that it made no share in")
	// The machine that came in by this replacement held nothing before.
	_, err = q[2].member().Stand()
	require.NoError(t, err)
	require.Empty(t, q[2].gone())
}
