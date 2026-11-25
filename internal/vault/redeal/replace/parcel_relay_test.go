// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// A dealer that tells two members different things is shown wrong by both
// (finding A3-7). Custodian 2 gives custodian 3 another dealing than the
// one it gives the machine that comes in — another opening, or another
// dealing of the generations it deals —: its own, of another moment, under
// its own signature. Each member takes the one it was given, and neither
// is given both by the dealer: their acceptances say different things, and
// the re-dealing does not stand. Every machine's parcel carries the
// dealings of the others it keeps, so each member comes to hold both, and
// by the two under custodian 2's signature names custodian 2 at fault as a
// dealer — a custodian opens a re-dealing once, and deals its share of a
// generation once. Nothing of the re-dealing stands for either.
func TestTurn_ADealerThatTellsTwoMembersDifferentThingsIsShownWrong(t *testing.T) {
	for name, opening := range map[string]bool{"another opening": true, "another dealing of the generations": false} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			p := x.parties()
			w := x.wire(p, 1, 0, 0)
			anew := map[string][]byte{}
			w.alter = func(from, to uint32, parcel *Parcel) {
				if from != 2 || to != 3 {
					return
				}
				for i, raw := range parcel.Dealings {
					d, err := statement.ReadDealing(raw)
					require.NoError(t, err)
					if (len(d.Generations) == 0) != opening {
						continue
					}
					was := statement.Digest(raw)
					if anew[was] == nil {
						if opening {
							anew[was], err = x.machines[2].maker().Open(x.r, d.Offers, d.Holds, d.At.Add(time.Second))
						} else {
							anew[was], err = x.machines[2].maker().Deal(x.r, d.Offers, d.Generations, d.At.Add(time.Second))
						}
						require.NoError(t, err)
					}
					parcel.Dealings[i] = anew[was]
				}
			}
			var last map[uint32]Turned
			for i := 0; i < 8; i++ {
				x.clock.Step(time.Second)
				last = w.round()
			}
			require.NotEmpty(t, anew, "custodian 2 dealt nothing to alter")
			for _, place := range []uint32{1, 3} {
				faults := p[place].faults()
				require.Len(t, faults, 1, "machine %d", place)
				require.Equal(t, [2]any{uint32(2), true}, [2]any{faults[0].Wrong, faults[0].AsDealer}, "machine %d", place)
				require.True(t, last[place].Stopped, "machine %d", place)
				require.Empty(t, p[place].stood(), "machine %d", place)
			}
		})
	}
}

// The dealings of other dealers a parcel carries are each taken as its
// dealer's (Member.Dealt), whoever carries it. One of the place of the
// machine that takes the parcel is one it made, and is passed over; one of
// its place that it did not make is said, and nothing is made of it; what
// is no dealing is said, and the rest is taken all the same.
func TestTake_TheDealingsOfOtherDealersAParcelCarries(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	// Custodian 2 opens and deals; custodian 3 takes its parcel, and gives
	// custodian 2's two dealings in its own.
	out2, err := p[2].member().Turn(p[2].bids(p), x.kids)
	require.NoError(t, err)
	require.Len(t, out2.Parcel.Dealings, 2)
	require.Empty(t, p[3].member().Take(out2.Parcel))
	out3, err := p[3].member().Turn(nil, x.kids)
	require.NoError(t, err)
	require.Empty(t, out3.Parcel.Dealings, "custodian 3 holds no offer and deals nothing yet")
	require.ElementsMatch(t, out2.Parcel.Dealings, out3.Parcel.Taken)
	carried := Parcel{Schema: ParcelSchema, Redealing: x.r, Taken: out3.Parcel.Taken}
	// The machine that comes in takes them as custodian 2's.
	require.Empty(t, p[1].member().Take(carried))
	require.Len(t, p[1].said(kept.Dealing), 2, "custodian 2's opening and dealing, taken from custodian 3's parcel")
	// Custodian 2 is given its own back: passed over, and nothing said.
	require.Empty(t, p[2].member().Take(carried))
	// One of custodian 2's place that it did not make is said.
	d, err := statement.ReadDealing(out2.Parcel.Dealings[0])
	require.NoError(t, err)
	foreign, err := x.machines[2].maker().Open(x.r, d.Offers, d.Holds, d.At.Add(time.Second))
	require.NoError(t, err)
	not := p[2].member().Take(Parcel{Schema: ParcelSchema, Redealing: x.r, Taken: [][]byte{foreign}})
	require.Len(t, not, 1)
	require.ErrorContains(t, not[0], "dealing 1 of another dealer in the parcel: one of this machine's place that it did not make")
	// What is no dealing is said, and the rest is taken all the same.
	not = p[1].member().Take(Parcel{Schema: ParcelSchema, Redealing: x.r, Taken: [][]byte{[]byte("{"), out2.Parcel.Dealings[1]}})
	require.Len(t, not, 1)
	require.ErrorContains(t, not[0], "dealing 1 of another dealer in the parcel")
}

// A dealer shown wrong by two dealings that reached one member reaches
// every member by the parcels. Custodian 2 gives the machine that comes in
// two openings, and custodian 3 one of them: the machine that comes in
// names custodian 2 at fault by the two, keeps the second apart, and gives
// it in its parcel with the first; custodian 3, given the second so, names
// custodian 2 by the same two, keeps it apart likewise, and has nothing of
// that parcel left to fetch.
func TestTurn_ADealerShownWrongByTwoDealingsOfOneMemberReachesEveryMember(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	w := x.wire(p, 1, 0, 0)
	var second []byte
	w.alter = func(from, to uint32, parcel *Parcel) {
		if from != 2 || to != 1 || len(parcel.Dealings) == 0 {
			return
		}
		if second == nil {
			d, err := statement.ReadDealing(parcel.Dealings[0])
			require.NoError(t, err)
			require.Empty(t, d.Generations, "the first dealing of a parcel is the opening")
			second, err = x.machines[2].maker().Open(x.r, d.Offers, d.Holds, d.At.Add(time.Second))
			require.NoError(t, err)
		}
		parcel.Dealings = append(parcel.Dealings, second)
	}
	var last map[uint32]Turned
	for i := 0; i < 8; i++ {
		x.clock.Step(time.Second)
		last = w.round()
	}
	require.NotNil(t, second, "custodian 2 opened nothing to give twice")
	for _, place := range []uint32{1, 3} {
		faults := p[place].faults()
		require.Len(t, faults, 1, "machine %d", place)
		require.Equal(t, [2]any{uint32(2), true}, [2]any{faults[0].Wrong, faults[0].AsDealer}, "machine %d", place)
		require.True(t, last[place].Stopped, "machine %d", place)
		require.True(t, slices.ContainsFunc(p[place].said(kept.Refused), func(s kept.Statement) bool { return s.Digest == statement.Digest(second) }), "machine %d keeps the second opening apart", place)
	}
	missing, err := p[3].member().Missing(1, onTheWire(t, last[1].Parcel))
	require.NoError(t, err)
	require.Empty(t, missing, "custodian 3 keeps all of the parcel of the machine that comes in, the second opening apart")
}
