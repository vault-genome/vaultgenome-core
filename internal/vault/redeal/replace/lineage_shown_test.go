// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// A lineage read again by whoever held it before (Named.Shown) shows the
// set that Set gives of it. What Set refuses of the re-dealings themselves —
// another policy, another set than the one in force before, a machine the
// reserve has not at that rank, the reserve out of its order — Shown
// refuses in the same words. And no statement of the lineage is held to its
// maker: nothing of a machine is asked for, and a step whose acceptances
// and records are gone, or are no statements, shows its set all the same —
// which is why Shown is for the holder's own record of a lineage, and never
// for a lineage that is given.
func TestLineage_ShownIsTheSetOfALineageHeldBefore(t *testing.T) {
	defer noPanic(t)
	x := newRig(t)
	by := map[string]*machine{}
	for _, id := range []string{"custodian-1", "custodian-2", "custodian-3", "reserve-1", "reserve-2", "reserve-3"} {
		by[id] = newMachine(t, id, 1)
	}
	reserve := []string{"reserve-1", "reserve-2", "reserve-3"}
	policy := x.named(reserve, slices.Collect(maps.Values(by))...)
	// Whoever reads a lineage again asks nothing of a machine.
	again := policy
	again.Machine = func(id string, place uint32) (statement.Check, bool) {
		t.Errorf("a lineage read again asked what the statements of %s in place %d are held to", id, place)
		return statement.Check{}, false
	}
	seats := func(ids ...string) []statement.Seat {
		out := make([]statement.Seat, len(ids))
		for i, id := range ids {
			out[i] = statement.Seat{Place: uint32(i + 1), ID: id}
		}
		return out
	}
	re := func(rank uint32, from, to []statement.Seat) Step {
		return stands(t, statement.Redealing{PolicySerial: serial, PolicySHA256: x.policy, Rank: rank, From: from, To: to}, by, x.clock.Now())
	}
	first, after, on := seats("custodian-1", "custodian-2", "custodian-3"), seats("reserve-2", "custodian-2", "custodian-3"), seats("reserve-2", "reserve-3", "custodian-3")
	replaced, renewed, next := re(2, first, after), re(0, after, after), re(3, after, on)

	// The set a lineage that holds shows.
	for name, c := range map[string]struct {
		lineage Lineage
		want    []statement.Seat
	}{
		"no re-dealing":                     {lineage(), first},
		"a replacement":                     {lineage(replaced), after},
		"a replacement and a renewal":       {lineage(replaced, renewed), after},
		"a renewal and a replacement":       {lineage(re(0, first, first), replaced), after},
		"two replacements, a renewal among": {lineage(replaced, renewed, next), on},
	} {
		held, err := policy.Set(c.lineage)
		require.NoError(t, err, name)
		require.Equal(t, c.want, held, name)
		shown, err := again.Shown(c.lineage)
		require.NoError(t, err, name)
		require.Equal(t, held, shown, name)
	}

	// No statement of it is held to its maker.
	bare := func(s Step) Step { return Step{Redealing: s.Redealing} }
	none := func(s Step) Step {
		return Step{Redealing: s.Redealing, Acceptances: [][]byte{[]byte("{"), nil, []byte("no acceptance")}, Stands: [][]byte{[]byte("no record")}}
	}
	for name, l := range map[string]Lineage{
		"steps with no statement":          lineage(bare(replaced), bare(renewed), bare(next)),
		"steps whose statements are none":  lineage(none(replaced), none(renewed), none(next)),
		"one step of them with statements": lineage(bare(replaced), renewed, none(next)),
	} {
		_, err := policy.Set(l)
		require.Error(t, err, name)
		shown, err := again.Shown(l)
		require.NoError(t, err, name)
		require.Equal(t, on, shown, name)
		// The new sharing of a generation is held to a lineage that is
		// held, and to none that is only read.
		_, err = policy.Sharing(l, 1, nil, "", nil)
		require.ErrorContains(t, err, "re-dealing 1 of the lineage: replace: ", name)
	}

	// What shows no set by its re-dealings, read again or held.
	change := func(with func(s *Step)) Lineage {
		s := Step{Redealing: replaced.Redealing, Acceptances: replaced.Acceptances, Stands: replaced.Stands}
		s.Redealing.From, s.Redealing.To = slices.Clone(replaced.Redealing.From), slices.Clone(replaced.Redealing.To)
		with(&s)
		return lineage(s)
	}
	back := re(1, after, seats("reserve-2", "reserve-1", "custodian-3"))
	turned := x.named([]string{"reserve-2", "reserve-1", "reserve-3"}, slices.Collect(maps.Values(by))...)
	loose := policy
	loose.Threshold = 1
	for name, c := range map[string]struct {
		policy  Named
		lineage Lineage
		want    string
	}{
		"a policy of no threshold":                {loose, lineage(replaced), "a lineage is held to the policy's threshold"},
		"another schema":                          {policy, Lineage{Schema: "vault-genome/custody-lineage/v0", Steps: []Step{replaced}}, "a lineage of schema"},
		"more re-dealings than a lineage has":     {policy, Lineage{Schema: LineageSchema, Steps: make([]Step, MaxSteps+1)}, "at most"},
		"a re-dealing to fewer places":            {policy, change(func(s *Step) { s.Redealing.To = s.Redealing.To[:2] }), "re-dealing 1 of the lineage: statement: a re-dealing from 3 custodians to 2"},
		"two places changed at once":              {policy, change(func(s *Step) { s.Redealing.To[1].ID = "reserve-3" }), "re-dealing 1 of the lineage: statement: a replacement changes one seat, and this one changes 2"},
		"under another policy":                    {policy, change(func(s *Step) { s.Redealing.PolicySerial++ }), "is under policy serial 8 (abababababab)"},
		"under a policy of another digest":        {policy, change(func(s *Step) { s.Redealing.PolicySHA256 = "cd" + s.Redealing.PolicySHA256[2:] }), "is under policy serial 7 (cdababababab), and the set is held to serial 7 (abababababab)"},
		"of another set than the policy's":        {policy, change(func(s *Step) { s.Redealing.From[1].ID, s.Redealing.To[1].ID = "custodian-9", "custodian-9" }), "of another set than the one in force before it"},
		"a machine the reserve has not there":     {turned, lineage(replaced), "is not the machine the policy's reserve has there"},
		"a rank past the reserve":                 {x.named(nil, slices.Collect(maps.Values(by))...), lineage(replaced), "is not the machine the policy's reserve has there"},
		"the same re-dealing a second time":       {policy, lineage(replaced, replaced), "re-dealing 2 of the lineage"},
		"a step left out":                         {policy, lineage(next), "re-dealing 1 of the lineage: replace: the re-dealing is of another set"},
		"two steps in another order":              {policy, lineage(next, replaced), "re-dealing 1 of the lineage: replace: the re-dealing is of another set"},
		"back to an earlier rank of the reserve":  {policy, lineage(replaced, back), "re-dealing 2 of the lineage: replace: the re-dealing is to the machine at rank 1 of the reserve, after one to rank 2"},
		"back to an earlier rank after a renewal": {policy, lineage(replaced, renewed, back), "re-dealing 3 of the lineage: replace: the re-dealing is to the machine at rank 1 of the reserve, after one to rank 2"},
	} {
		_, held := c.policy.Set(c.lineage)
		require.ErrorContains(t, held, c.want, name)
		_, shown := c.policy.Shown(c.lineage)
		require.EqualError(t, shown, held.Error(), name)
	}
}
