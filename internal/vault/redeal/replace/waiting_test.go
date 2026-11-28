// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// What of a re-dealing keeps the generations a member holds from coming in
// force for it (Member.Waiting). Before anything, everything: no dealer has
// opened it, no member has accepted the openings, and each generation waits
// on the dealings of both dealers. Once the openings are taken and
// accepted, each generation waits on the members whose acceptance of it
// the member has not seen — here custodian three, which accepts the
// openings and takes no part after —; and once the re-dealing stands for
// the member, since its record of that. A generation in force waits for
// nothing, nor does one the sentinel dealt to the set the re-dealing deals
// to; each is said once, oldest first; and a name that is no genome key is
// an error.
func TestWaiting_OnTheAcceptancesOfAMemberThatTakesNoPart(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	w, err := p[2].member().Waiting(x.kids)
	require.NoError(t, err)
	require.Equal(t, Waiting{Openings: []uint32{2, 3}, Agreements: []uint32{1, 2, 3}, Generations: []Awaited{
		{KeyID: x.kids[0], Generation: 4, Dealings: []uint32{2, 3}},
		{KeyID: x.kids[1], Generation: 5, Dealings: []uint32{2, 3}},
	}}, w, "before anything")

	x.opened(p, 0, 1)
	accepted := x.accepts(p)
	for place := uint32(1); place <= 3; place++ {
		for from := uint32(1); from <= 3; from++ {
			if from == place {
				continue
			}
			require.NoError(t, p[place].member().Accepted(accepted[from][0]))
			if from != 3 {
				require.NoError(t, p[place].member().Accepted(accepted[from][1]))
			}
		}
	}
	want := []Awaited{
		{KeyID: x.kids[0], Generation: 4, Acceptances: []uint32{3}},
		{KeyID: x.kids[1], Generation: 5, Acceptances: []uint32{3}},
	}
	w, err = p[2].member().Waiting(x.kids)
	require.NoError(t, err)
	require.Equal(t, Waiting{Generations: want}, w, "the openings taken and accepted, before the record that it stands")

	x.clock.Step(time.Minute)
	at := x.clock.Now()
	_, err = p[2].member().Stand()
	require.NoError(t, err)
	x.clock.Step(time.Minute)
	w, err = p[2].member().Waiting(x.kids)
	require.NoError(t, err)
	require.Equal(t, Waiting{Stood: at, Generations: want}, w)
	w, err = p[2].member().Waiting([]string{x.kids[1], x.kids[0], x.kids[1]})
	require.NoError(t, err)
	require.Equal(t, want, w.Generations, "each once, oldest first")
	_, err = p[2].member().Waiting([]string{"no genome key"})
	require.Error(t, err)

	// A generation the sentinel dealt to the set the re-dealing leaves, as
	// that set — by the re-dealing under its policy, or as the own set of the
	// policy after it —, is none it deals anew. One it dealt to those
	// machines in those places before the re-dealing, under its policy, is
	// waited for as any other.
	for what, as := range map[string]Sealed{
		"by the re-dealing":            {To: x.r.To, InForce: x.r.ID(), PolicySerial: x.r.PolicySerial},
		"as the next policy's own set": {To: x.r.To, PolicySerial: x.r.PolicySerial + 1},
	} {
		p[2].dealtTo = map[string]Sealed{x.kids[1]: as}
		w, err = p[2].member().Waiting(x.kids)
		require.NoError(t, err, what)
		require.Equal(t, want[:1], w.Generations, what)
	}
	p[2].dealtTo = map[string]Sealed{x.kids[1]: {To: x.r.To, PolicySerial: x.r.PolicySerial}}
	w, err = p[2].member().Waiting(x.kids)
	require.NoError(t, err)
	require.Equal(t, want, w.Generations, "those machines in those places, before the re-dealing")
	p[2].dealtTo = nil

	// Custodian three's acceptance comes: both generations come in force,
	// and nothing waits.
	require.NoError(t, p[2].member().Accepted(accepted[3][1]))
	_, err = p[2].member().Stand()
	require.NoError(t, err)
	w, err = p[2].member().Waiting(x.kids)
	require.NoError(t, err)
	require.Equal(t, Waiting{Stood: at}, w)
}

// Of a generation the member holds no share of the new sharing of, what
// holds it back is a dealing: here custodian three opens the re-dealing,
// and deals no generation after. Before the acceptances of the others come,
// the re-dealing waits on them; then it stands on the acceptances of the
// openings, and each generation waits on custodian three's dealing — at
// custodian two, which dealt its own, and at the machine that came in.
func TestWaiting_OnTheDealingOfADealerThatTakesNoPart(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	open2, open3 := p[2].deal(p), p[3].deal(p)
	gens2 := p[2].deal(p, 0, 1)
	for place := uint32(1); place <= 3; place++ {
		if place != 2 {
			p[place].takes(open2, gens2)
		}
		if place != 3 {
			p[place].takes(open3)
		}
	}
	accepted := x.accepts(p)
	for place := uint32(1); place <= 3; place++ {
		require.Len(t, accepted[place], 1, "the openings alone are accepted")
	}
	want := []Awaited{
		{KeyID: x.kids[0], Generation: 4, Dealings: []uint32{3}},
		{KeyID: x.kids[1], Generation: 5, Dealings: []uint32{3}},
	}
	w, err := p[2].member().Waiting(x.kids)
	require.NoError(t, err)
	require.Equal(t, Waiting{Agreements: []uint32{1, 3}, Generations: want}, w, "its own acceptance of the openings alone")
	x.hears(p, accepted)
	for _, place := range []uint32{1, 2} {
		_, err := p[place].member().Stand()
		require.NoError(t, err)
		w, err := p[place].member().Waiting(x.kids)
		require.NoError(t, err)
		require.False(t, w.Stood.IsZero())
		require.Empty(t, w.Openings)
		require.Empty(t, w.Agreements)
		require.Equal(t, want, w.Generations, "at place %d", place)
	}
}
