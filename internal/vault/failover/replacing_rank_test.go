// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// The ranks of the reserve (finding A4-1; ADR 0042, decision 8). A machine
// came to bind a rank of the reserve to the first re-dealing of that rank it
// knew, for good, and every next re-dealing named the same rank: a machine of
// the reserve that is dead, re-dealings that one custodian began alone, or a
// loss after a replacement that never stood kept every replacement out. Now
// a machine knows and takes part in more than one re-dealing of a rank — of
// those that leave different holders out it accepts the openings of one side
// (internal/vault/redeal) —, and a machine of the reserve that keeps silent
// is gone past.

// replaceToTheEnd has the members take their rounds in the re-dealing until
// it stands for each of them, with every generation given in force; then a
// round more, so that every record of it has reached every member.
func (x *replacingRig) replaceToTheEnd(r statement.Redealing, keyIDs []string, members ...*replacer) {
	x.t.Helper()
	for rounds := 0; ; rounds++ {
		if rounds == 20 {
			x.t.Fatalf("the re-dealing %.12s did not come to stand in 20 rounds", r.ID())
		}
		for _, m := range members {
			x.round(m, r)
		}
		all := true
		for _, m := range members {
			all = all && x.stands(m, r, keyIDs...)
		}
		if all {
			break
		}
	}
	for _, m := range members {
		x.round(m, r)
	}
}

// A custodian is out of reach for a while, and custodian one, which holds it
// lost, takes a round in its replacement by the first machine of the
// reserve: the others keep that re-dealing on its question. The custodian
// answers again before the third has decided anything, and the re-dealing
// never stands. Then the third custodian is lost: its replacement, by the
// same machine of the reserve — the next in the operator's order, none
// having come in —, is one custodian one takes part in, and opens; and it
// comes to stand for custodian one, the one that was away and the machine
// of the reserve (A4-1 (c), the readers' test). It is taken both ways
// round — custodian three away and two lost, and two away and three lost —:
// which of the two re-dealings of the rank comes first among those a
// machine keeps is not what decides.
func TestReplacing_ALossAfterAReplacementThatNeverStood(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ away, lost uint32 }{{3, 2}, {2, 3}} {
		t.Run(fmt.Sprintf("custodian %d away, custodian %d lost", c.away, c.lost), func(t *testing.T) {
			x := newReplacingRig(t, 2)
			ms := map[uint32]*replacer{}
			for place := uint32(1); place <= 3; place++ {
				ms[place] = x.wire(x.custodians[place-1], 0, nil)
			}
			one, away, lost := ms[1], ms[c.away], ms[c.lost]
			ks := []*Keeper{ms[1].keeper, ms[2].keeper, ms[3].keeper}
			tend(t, ks...)
			_ = x.sentinel(context.Background())
			gen0 := x.next(ks, 1, "weights v1")
			tend(t, ks...)
			keyIDs := []string{gen0.KeyID}

			// Custodian one's round in the replacement of the one away: the
			// third custodian and the machine of the reserve keep it on its
			// question.
			first, err := x.pol.Replacement(x.pol.Set(), c.away, 1)
			must(t, err)
			intoAway := x.wire(x.reserve[0], c.away, nil)
			if _, err := one.rs.Round(context.Background(), first, x.carrier, keyIDs, nil); err != nil {
				t.Fatalf("custodian one's round in the replacement of custodian %d: %v", c.away, err)
			}
			if lost.kept(t) != 1 || intoAway.kept(t) != 1 {
				t.Fatalf("after custodian one's round: custodian %d keeps %d re-dealings, the machine of the reserve %d", c.lost, lost.kept(t), intoAway.kept(t))
			}

			// The third custodian is lost. Its replacement is by the first
			// machine of the reserve: nothing stands yet, so that machine is
			// the next.
			delete(x.carrier, lost.named.Endpoint)
			second, err := x.pol.Replacement(x.pol.Set(), c.lost, 1)
			must(t, err)
			if second.ID() == first.ID() || second.Rank != first.Rank {
				t.Fatalf("the two replacements are %.12s and %.12s, of ranks %d and %d", first.ID(), second.ID(), first.Rank, second.Rank)
			}
			if _, err := one.rs.Round(context.Background(), second, x.carrier, keyIDs, nil); err != nil {
				t.Fatalf("custodian one's round in the replacement of custodian %d, after one of custodian %d that never stood: %v", c.lost, c.away, err)
			}
			if opened, err := one.rs.Opened(second); err != nil || !opened {
				t.Fatalf("custodian one has not opened the replacement of custodian %d (%v)", c.lost, err)
			}
			in := x.wire(x.reserve[0], c.lost, intoAway)
			x.replaceToTheEnd(second, keyIDs, one, away, in)
			if x.stands(one, first) || x.stands(in, first) {
				t.Fatalf("the replacement of custodian %d stands as well", c.away)
			}
			// Custodian one accepted the openings of the replacement of the
			// one lost: the replacement of the one away is of the other side,
			// and it takes no part in it, saying so.
			if turned := x.round(one, first); !turned.OtherSide || turned.Elsewhere {
				t.Fatalf("custodian one's round in the replacement of custodian %d, of the other side: %+v", c.away, turned)
			}
		})
	}
}

// A machine of the reserve that answers is not gone past, however long it
// kept silent before: the time is counted from the first round it left
// without an answer since its last one.
func TestReplacing_AMachineOfTheReserveThatAnswersIsNotGonePast(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	x.resign(func(p *Policy) { p.Custody.LostSeconds = 12 })
	clock := shared_time.NewFakeClock(time.Now())
	x.clock = clock
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	_ = x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, one.named.Endpoint)
	first, err := x.pol.Replacement(x.pol.Set(), 1, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 1, nil)
	next := func() (statement.Redealing, []Silence) {
		t.Helper()
		next, past, err := two.rs.Next(1, string(x.custodians[0].kid))
		must(t, err)
		return next, past
	}
	for range 3 {
		// Two rounds without an answer, over the policy's time, and then the
		// machine of the reserve answers.
		delete(x.carrier, in.named.Endpoint)
		x.round(two, first)
		clock.Step(13 * time.Second)
		x.round(two, first)
		x.carrier[in.named.Endpoint] = in.rs
		x.round(two, first)
		x.round(in, first)
		if next, past := next(); next.ID() != first.ID() || len(past) != 0 {
			t.Fatalf("custodian two goes past a machine of the reserve that answered a moment ago: the next is %.12s, rank %d, past %+v", next.ID(), next.Rank, past)
		}
	}
}

// noParcels is a way over which the others' offers come, and nothing of
// their parcels.
type noParcels struct{ Carrier }

func (noParcels) Contents(context.Context, Custodian, string, int) ([]byte, error) {
	return nil, errors.New("nothing of a parcel comes")
}

// One answer is enough: a machine of the reserve that gave its offer, and
// nothing of its parcel, was there. Its silence begins with the round after.
func TestReplacing_AMachineOfTheReserveThatGaveAnOfferWasThere(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	x.resign(func(p *Policy) { p.Custody.LostSeconds = 12 })
	clock := shared_time.NewFakeClock(time.Now())
	x.clock = clock
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	_ = x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, one.named.Endpoint)
	first, err := x.pol.Replacement(x.pol.Set(), 1, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 1, nil)
	// With no generation to deal it is asked for one key, that of its opening.
	if _, err := two.rs.Round(context.Background(), first, noParcels{x.carrier}, nil, nil); err != nil {
		t.Fatalf("custodian two's round in which nothing of a parcel came: %v", err)
	}
	delete(x.carrier, in.named.Endpoint)
	for n := 1; n <= 3; n++ {
		clock.Step(13 * time.Second)
		x.round(two, first)
		next, past, err := two.rs.Next(1, string(x.custodians[0].kid))
		must(t, err)
		if gone := n == 3; gone != (len(past) == 1) || gone == (next.ID() == first.ID()) {
			t.Fatalf("after %d rounds without an answer the next is %.12s, rank %d, past %+v", n, next.ID(), next.Rank, past)
		}
	}
}

// The first machine of the reserve does not answer: once it has left the
// rounds of the custodians that stay without an answer for longer than the
// policy's time to hold a custodian lost, the next replacement is by the
// second machine of the reserve, into the same place, and it comes to stand
// (A4-1 (a)). Before that time the next is still the first: a machine of the
// reserve that is slow is not gone past.
func TestReplacing_ASilentMachineOfTheReserveIsGonePast(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	x.resign(func(p *Policy) { p.Custody.LostSeconds = 12 })
	clock := shared_time.NewFakeClock(time.Now())
	x.clock = clock
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	keyIDs := []string{gen0.KeyID}

	// Custodian one is lost, and the first machine of the reserve is not
	// there: nothing answers at its address.
	delete(x.carrier, one.named.Endpoint)
	first, err := x.pol.Replacement(x.pol.Set(), 1, 1)
	must(t, err)
	lost := string(x.custodians[0].kid)
	rounds := func() {
		t.Helper()
		for _, m := range []*replacer{two, three} {
			x.round(m, first)
		}
	}
	rounds()
	began := clock.Now()
	for range 4 {
		clock.Step(3 * time.Second)
		rounds()
	}
	for _, m := range []*replacer{two, three} {
		next, past, err := m.rs.Next(1, lost)
		must(t, err)
		if next.ID() != first.ID() || len(past) != 0 {
			t.Fatalf("%s goes past the first machine of the reserve at the policy's time: %.12s, rank %d, past %+v", m.c.kid, next.ID(), next.Rank, past)
		}
	}

	// The policy's time passes with no answer of it: the first is gone past,
	// silent since the first round.
	clock.Step(time.Second)
	rounds()
	second, err := x.pol.Replacement(x.pol.Set(), 1, 2)
	must(t, err)
	for _, m := range []*replacer{two, three} {
		next, past, err := m.rs.Next(1, lost)
		must(t, err)
		if next.ID() != second.ID() || len(past) != 1 || past[0].Redealing.ID() != first.ID() || !past[0].Since.Equal(began) {
			t.Fatalf("%s does not go past the first machine of the reserve, silent for longer than the policy's time: the next is %.12s, rank %d, past %+v", m.c.kid, next.ID(), next.Rank, past)
		}
	}
	in := x.wire(x.reserve[1], 1, nil)
	x.replaceToTheEnd(second, keyIDs, two, three, in)
	if x.stands(two, first) || x.stands(three, first) {
		t.Fatal("the replacement by the first machine of the reserve stands as well")
	}
}

// Custodian one, astray, begins re-dealings of its own: of custodian three,
// and of custodian two, each by the first machine of the reserve. The others
// keep them on its questions, and open none — a custodian that stays opens a
// replacement on its own decision alone —, and they hold nothing back: when
// custodian one is lost, its replacement by the same machine of the reserve
// is opened by custodians two and three, and comes to stand (A4-1 (b)).
func TestReplacing_ReDealingsOneCustodianBeganAloneHoldNothingBack(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	keyIDs := []string{gen0.KeyID}

	in := x.wire(x.reserve[0], 1, nil)
	for _, place := range []uint32{3, 2} {
		r, err := x.pol.Replacement(x.pol.Set(), place, 1)
		must(t, err)
		if _, err := one.rs.Round(context.Background(), r, x.carrier, keyIDs, nil); err != nil {
			t.Fatalf("custodian one's round in the replacement of place %d: %v", place, err)
		}
		// The custodian of the other place stays in it, and keeps it on its
		// question; the one it replaces is no member of it.
		for _, m := range []*replacer{two, three} {
			if m.named.Index == place {
				continue
			}
			if opened, err := m.rs.Opened(r); err != nil || opened {
				t.Fatalf("%s opened the replacement of place %d that custodian one began alone (%v)", m.c.kid, place, err)
			}
		}
	}
	if two.kept(t) != 1 || three.kept(t) != 1 || in.kept(t) != 2 {
		t.Fatalf("custodian two keeps %d re-dealings, custodian three %d, the machine of the reserve %d", two.kept(t), three.kept(t), in.kept(t))
	}

	// Custodian one is lost; the two that stay replace it.
	delete(x.carrier, one.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 1, 1)
	must(t, err)
	x.replaceToTheEnd(r, keyIDs, two, three, in)
}

// Every machine of the reserve keeps silent: past the last there is none to
// open, and the custodian that stays is told why, and what it went past.
// The replacement it took its round in it keeps.
func TestReplacing_PastTheLastMachineOfTheReserveThereIsNone(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	x.resign(func(p *Policy) { p.Custody.LostSeconds = 12 })
	clock := shared_time.NewFakeClock(time.Now())
	x.clock = clock
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	_ = x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, one.named.Endpoint)
	first, err := x.pol.Replacement(x.pol.Set(), 1, 1)
	must(t, err)
	x.round(two, first)
	began := clock.Now()
	for range 2 {
		clock.Step(7 * time.Second)
		x.round(two, first)
	}
	_, past, err := two.rs.Next(1, string(x.custodians[0].kid))
	if err == nil || !strings.Contains(err.Error(), "the machine at rank 1 of the reserve has kept silent") || !strings.Contains(err.Error(), "none at rank 2") {
		t.Fatalf("the next replacement past the last machine of the reserve: %v", err)
	}
	if len(past) != 1 || past[0].Redealing.ID() != first.ID() || !past[0].Since.Equal(began) {
		t.Fatalf("what custodian two went past: %+v, want the replacement by the first machine of the reserve, silent since %v", past, began)
	}
	if two.kept(t) != 1 {
		t.Fatalf("custodian two keeps %d re-dealings, want the replacement it took its round in", two.kept(t))
	}
}
