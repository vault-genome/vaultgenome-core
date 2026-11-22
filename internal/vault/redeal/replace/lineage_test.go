// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// policy is the operator's policy of the rig as whoever was no part of a
// re-dealing holds a set to it: the three custodians it names, the reserve
// in the operator's order, and every machine it names by its signing key
// ID — the machines of the rig, and those given beside them.
func (x *rig) named(reserve []string, more ...*machine) Named {
	known := map[string]*machine{}
	for _, m := range x.machines {
		known[m.id] = m
	}
	for _, m := range more {
		known[m.id] = m
	}
	return Named{PolicySerial: serial, PolicySHA256: x.policy, Threshold: 2, Reserve: reserve,
		Custodians: []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}},
		Machine: func(id string, place uint32) (statement.Check, bool) {
			m, ok := known[id]
			if !ok {
				return statement.Check{}, false
			}
			return statement.Check{PolicySerial: serial, PolicySHA256: x.policy, From: m.id, Place: place, Key: m.key.Public(),
				Verifier: tee.NewSimulatedVerifier(m.chip.PublicKey(), m.chip.Measurement()), Measurements: []string{hex.EncodeToString(m.chip.Measurement())}}, true
		}}
}

func lineage(steps ...Step) Lineage { return Lineage{Schema: LineageSchema, Steps: steps} }

// A re-dealing that stands is a step of the set's lineage, which any of its
// members gives: the re-dealing and the acceptances of its openings.
// Whoever was no part of it holds the lineage to the policy and takes the
// set it ends in; and takes the new sharing of a generation by its
// certificate in that step, as a sharing of the same key.
func TestLineage_TheSetInForceAsWhoeverWasNoPartOfItHoldsIt(t *testing.T) {
	defer noPanic(t)
	x := newRig(t)
	p := x.parties()
	// Before the re-dealing stands, no member gives it as a step.
	_, err := p[2].member().Standing()
	require.ErrorContains(t, err, "does not stand for this machine")
	_, err = p[2].member().Certificate(x.kids[0])
	require.ErrorContains(t, err, "is not in force for this machine")
	x.replaced(p)
	policy := x.named([]string{"reserve-1", "reserve-2"})

	// With no re-dealing, the policy's own custodians.
	set, err := policy.Set(lineage())
	require.NoError(t, err)
	require.Equal(t, x.r.From, set)

	step, err := p[1].member().Standing()
	require.NoError(t, err)
	require.Equal(t, x.r, step.Redealing)
	require.Len(t, step.Acceptances, 3)
	// With it, the records that it stands: its own, and those of the other
	// members that it keeps, in the order of their places.
	require.Len(t, step.Stands, 3)
	for i, raw := range step.Stands {
		at, err := place("a record", raw, statement.MaxBytes)
		require.NoError(t, err)
		require.Equal(t, uint32(i+1), at)
	}
	for place := uint32(2); place <= 3; place++ {
		theirs, err := p[place].member().Standing()
		require.NoError(t, err)
		require.Equal(t, step, theirs, "every member gives the same step")
	}
	set, err = policy.Set(lineage(step))
	require.NoError(t, err)
	require.Equal(t, x.r.To, set)
	require.Equal(t, "reserve-1", set[0].ID)

	// The new sharing of each generation.
	for g, keyID := range x.kids {
		certificate, err := p[3].member().Certificate(keyID)
		require.NoError(t, err)
		require.Len(t, certificate, 3)
		in, err := policy.Sharing(lineage(step), 1, certificate, keyID, x.old[g])
		require.NoError(t, err)
		_, kept, err := p[1].member().Kept.Share(keyID)
		require.NoError(t, err)
		require.Equal(t, kept.ID(), in.ID())
		require.Equal(t, x.old[g][0], in[0])
		x.gives(p, g, in)
	}
	_, err = p[3].member().Certificate("genome-000000000000-g9-000000000000")
	require.ErrorContains(t, err, "is not in force for this machine")

	// What is no certificate of the new sharing of that key, to that
	// lineage.
	certificate, err := p[3].member().Certificate(x.kids[0])
	require.NoError(t, err)
	for name, c := range map[string]struct {
		step        int
		certificate [][]byte
		keyID       string
		old         keyshare.Commitments
		want        string
	}{
		"a step the lineage has not":           {2, certificate, x.kids[0], x.old[0], "the lineage has no re-dealing 2"},
		"no step":                              {0, certificate, x.kids[0], x.old[0], "the lineage has no re-dealing 0"},
		"the certificate of the openings":      {1, step.Acceptances, x.kids[0], x.old[0], "names no new sharing of"},
		"a key the certificate does not name":  {1, certificate, "genome-000000000000-g9-000000000000", x.old[0], "names no new sharing of"},
		"another sharing than the one before":  {1, certificate, x.kids[0], x.old[1], "the one in force before it is"},
		"two of the three acceptances":         {1, certificate[:2], x.kids[0], x.old[0], "a certificate is the acceptances of all 3 members"},
		"the acceptances in another order":     {1, [][]byte{certificate[1], certificate[0], certificate[2]}, x.kids[0], x.old[0], "the acceptance of the member in place 1"},
		"one acceptance of the openings in it": {1, [][]byte{certificate[0], certificate[1], step.Acceptances[2]}, x.kids[0], x.old[0], "says another thing"},
	} {
		_, err := policy.Sharing(lineage(step), c.step, c.certificate, c.keyID, c.old)
		require.ErrorContains(t, err, c.want, name)
	}
	// A lineage that shows no set shows no sharing either.
	_, err = x.named(nil).Sharing(lineage(step), 1, certificate, x.kids[0], x.old[0])
	require.ErrorContains(t, err, "is not the machine the policy's reserve has there")

	// Every member of the new set signs for a sharing of another key: under
	// the name of the sharing replaced, with other commitments. It is none.
	_, foreign, err := keyshare.Split(make([]byte, 32), 2, 3, rand.Reader)
	require.NoError(t, err)
	var signed [][]byte
	accepted := accepted1(t, certificate[0])
	for place := uint32(1); place <= 3; place++ {
		raw, err := x.machines[place].maker().Accept(x.r, accepted.Dealings,
			[]statement.AcceptedGeneration{{KeyID: x.kids[0], Sharing: x.old[0].ID(), Commitments: foreign}}, x.clock.Now())
		require.NoError(t, err)
		signed = append(signed, raw)
	}
	_, err = policy.Sharing(lineage(step), 1, signed, x.kids[0], x.old[0])
	require.ErrorContains(t, err, "is of another key than the sharing it replaces")
}

// What shows no set: a lineage that is not of this policy, or not of the
// set before it, or that brings in a machine the reserve has not at that
// rank; a step whose acceptances are not those of the openings by every
// member of its new set, each under its own signature.
func TestLineage_WhatShowsNoSet(t *testing.T) {
	defer noPanic(t)
	x := newRig(t)
	p := x.parties()
	accepted := x.replaced(p)
	step, err := p[1].member().Standing()
	require.NoError(t, err)
	require.Len(t, step.Stands, 3)
	policy := x.named([]string{"reserve-1", "reserve-2"})
	change := func(with func(s *Step)) Lineage {
		s := Step{Redealing: step.Redealing, Acceptances: slices.Clone(step.Acceptances), Stands: slices.Clone(step.Stands)}
		s.Redealing.From, s.Redealing.To = slices.Clone(step.Redealing.From), slices.Clone(step.Redealing.To)
		with(&s)
		return lineage(s)
	}
	// placed has a statement say it is of another place.
	placed := func(raw []byte, place int) []byte {
		var s map[string]any
		require.NoError(t, json.Unmarshal(raw, &s))
		s["place"] = place
		out, err := json.Marshal(s)
		require.NoError(t, err)
		return out
	}
	// The record of a member that a generation is in force: its second.
	records, err := p[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, records, 2)
	require.Equal(t, step.Stands[1], records[0])
	unsigned := func(raw []byte) []byte {
		var s map[string]any
		require.NoError(t, json.Unmarshal(raw, &s))
		s["signature"] = "AAAA" + s["signature"].(string)[4:]
		out, err := json.Marshal(s)
		require.NoError(t, err)
		return out
	}
	generations := accepted[1][1]
	for name, c := range map[string]struct {
		policy  Named
		lineage Lineage
		want    string
	}{
		"another schema":                      {policy, Lineage{Schema: "vault-genome/custody-lineage/v0", Steps: []Step{step}}, "a lineage of schema"},
		"more re-dealings than a lineage has": {policy, Lineage{Schema: LineageSchema, Steps: make([]Step, MaxSteps+1)}, "at most"},
		"a re-dealing to fewer places":        {policy, change(func(s *Step) { s.Redealing.To = s.Redealing.To[:2] }), "re-dealing 1 of the lineage: statement: a re-dealing from 3 custodians to 2"},
		"two places changed at once":          {policy, change(func(s *Step) { s.Redealing.To[1].ID = "reserve-2" }), "re-dealing 1 of the lineage: statement: a replacement changes one seat, and this one changes 2"},
		"a custodian moved to another place": {policy, change(func(s *Step) {
			s.Redealing.To[0].ID, s.Redealing.To[1].ID = "custodian-2", "reserve-1"
		}), "re-dealing 1 of the lineage: statement: custodian-2 moves from one place to another"},
		"under another policy":                   {policy, change(func(s *Step) { s.Redealing.PolicySerial++ }), "is under policy serial 8 (abababababab)"},
		"under a policy of another digest":       {policy, change(func(s *Step) { s.Redealing.PolicySHA256 = "cd" + s.Redealing.PolicySHA256[2:] }), "is under policy serial 7 (cdababababab), and the set is held to serial 7 (abababababab)"},
		"of another set than the policy's":       {policy, change(func(s *Step) { s.Redealing.From[1].ID, s.Redealing.To[1].ID = "custodian-9", "custodian-9" }), "of another set than the one in force before it"},
		"a machine the reserve has not there":    {x.named([]string{"reserve-2", "reserve-1"}), lineage(step), "is not the machine the policy's reserve has there"},
		"a rank past the reserve":                {x.named(nil), lineage(step), "is not the machine the policy's reserve has there"},
		"a machine the policy does not name":     {Named{PolicySerial: serial, PolicySHA256: x.policy, Threshold: 2, Custodians: policy.Custodians, Reserve: policy.Reserve}, lineage(step), "the policy names no machine"},
		"two of the three acceptances":           {policy, change(func(s *Step) { s.Acceptances = s.Acceptances[:2] }), "a certificate is the acceptances of all 3 members"},
		"the acceptances in another order":       {policy, change(func(s *Step) { s.Acceptances[0], s.Acceptances[1] = s.Acceptances[1], s.Acceptances[0] }), "the acceptance of the member in place 1"},
		"an acceptance under no signature":       {policy, change(func(s *Step) { s.Acceptances[2] = unsigned(s.Acceptances[2]) }), "the acceptance of the member in place 3"},
		"the acceptances of generations":         {policy, change(func(s *Step) { s.Acceptances = [][]byte{accepted[1][1], accepted[2][1], accepted[3][1]} }), "and not of the openings by which a re-dealing stands"},
		"one acceptance of generations among it": {policy, change(func(s *Step) { s.Acceptances[1] = generations }), "the acceptance of the member in place 2"},
		"no record that it stands":               {policy, change(func(s *Step) { s.Stands = nil }), "0 members of the new set record that the re-dealing stands for them; fewer than the policy's threshold of 2"},
		"one member's record that it stands":     {policy, change(func(s *Step) { s.Stands = s.Stands[2:] }), "1 members of the new set record that the re-dealing stands for them"},
		"one member's record, twice":             {policy, change(func(s *Step) { s.Stands = [][]byte{s.Stands[0], s.Stands[0]} }), "1 members of the new set record that the re-dealing stands for them"},
		"a record under no signature":            {policy, change(func(s *Step) { s.Stands[1] = unsigned(s.Stands[1]) }), "the record of the member in place 2 that the re-dealing stands"},
		"a record under another member's place":  {policy, change(func(s *Step) { s.Stands[0] = placed(s.Stands[0], 3) }), "the record of the member in place 3 that the re-dealing stands"},
		"a record of a place the set has not":    {policy, change(func(s *Step) { s.Stands[0] = placed(s.Stands[0], 4) }), "names the place 4; the new set has 3"},
		"a record of no place":                   {policy, change(func(s *Step) { s.Stands[0] = placed(s.Stands[0], 0) }), "names the place 0; the new set has 3"},
		"a record that is no statement":          {policy, change(func(s *Step) { s.Stands[0] = []byte("{") }), "a record that the re-dealing stands"},
		"a record that a generation is in force": {policy, change(func(s *Step) { s.Stands = [][]byte{s.Stands[0], records[1]} }), "the record of the member in place 2 is of another certificate than that of the openings"},
		"an acceptance in a record's place":      {policy, change(func(s *Step) { s.Stands[1] = s.Acceptances[1] }), "the record of the member in place 2 that the re-dealing stands"},
	} {
		_, err := c.policy.Set(c.lineage)
		require.ErrorContains(t, err, c.want, name)
	}
	// The same re-dealing a second time: it is not of the set the first
	// left.
	_, err = policy.Set(lineage(step, step))
	require.ErrorContains(t, err, "re-dealing 2 of the lineage")
}

// A lineage of several replacements: each of the set the one before it
// left, each to a later machine of the reserve. A step left out, two in
// another order, and a step back to an earlier machine of the reserve show
// no set. The sharing of a generation is followed through it step by step.
func TestLineage_OneReplacementAfterAnother(t *testing.T) {
	const steps = 4
	x := newRig(t)
	p := x.parties()
	first := x.old[0]
	every := map[string]*machine{}
	var (
		chain    []Step
		reserve  []string
		sharings []keyshare.Commitments
	)
	for n := 1; ; n++ {
		w := x.wire(p, int64(200+n), 0, 0)
		for rounds := 0; !w.done(); rounds++ {
			require.Less(t, rounds, 50, "replacement %d did not come to stand", n)
			x.clock.Step(time.Second)
			w.round()
		}
		maps.Copy(every, func() map[string]*machine {
			out := map[string]*machine{}
			for _, m := range x.machines {
				out[m.id] = m
			}
			return out
		}())
		step, err := p[2].member().Standing()
		require.NoError(t, err)
		chain, reserve = append(chain, step), append(reserve, fmt.Sprintf("reserve-%d", n))
		policy := x.named(reserve, slices.Collect(maps.Values(every))...)
		set, err := policy.Set(lineage(chain...))
		require.NoError(t, err)
		require.Equal(t, x.r.To, set, "after replacement %d", n)
		// The sharing of the first generation, by this step's certificate,
		// from the one the step before left.
		before := first
		if n > 1 {
			before = sharings[n-2]
		}
		certificate, err := p[2].member().Certificate(x.kids[0])
		require.NoError(t, err)
		in, err := policy.Sharing(lineage(chain...), n, certificate, x.kids[0], before)
		require.NoError(t, err)
		require.Equal(t, first[0], in[0], "the same key through every replacement")
		sharings = append(sharings, in)
		if n > 1 {
			// Not from the sharing two steps back.
			earlier := first
			if n > 2 {
				earlier = sharings[n-3]
			}
			_, err = policy.Sharing(lineage(chain...), n, certificate, x.kids[0], earlier)
			require.ErrorContains(t, err, "the one in force before it is")
		}
		if n == steps {
			break
		}
		x, p = x.after(p, uint32(n%3+1), n+1)
	}
	policy := x.named(reserve, slices.Collect(maps.Values(every))...)
	for name, c := range map[string]struct {
		lineage Lineage
		want    string
	}{
		"a step left out":            {lineage(chain[0], chain[2], chain[3]), "re-dealing 2 of the lineage: replace: the re-dealing is of another set"},
		"the first step left out":    {lineage(chain[1:]...), "re-dealing 1 of the lineage: replace: the re-dealing is of another set"},
		"two steps in another order": {lineage(chain[1], chain[0], chain[2], chain[3]), "re-dealing 1 of the lineage"},
	} {
		_, err := policy.Set(c.lineage)
		require.ErrorContains(t, err, c.want, name)
	}
	// A shorter lineage shows the set as it was then.
	set, err := policy.Set(lineage(chain[:2]...))
	require.NoError(t, err)
	require.Equal(t, chain[1].Redealing.To, set)
	// The reserve is gone through in the operator's order: a policy whose
	// reserve has the machines of the second and the third replacement the
	// other way round has the third come in at an earlier rank than the
	// second.
	turned := slices.Clone(reserve)
	turned[1], turned[2] = turned[2], turned[1]
	_, err = x.named(turned, slices.Collect(maps.Values(every))...).Set(lineage(chain...))
	require.ErrorContains(t, err, "is not the machine the policy's reserve has there")
}

// A step back to an earlier machine of the reserve is none: the reserve is
// gone through in the operator's order.
func TestLineage_TheReserveInItsOrder(t *testing.T) {
	x := newRig(t)
	// The first replacement goes to the second machine of the reserve.
	x.machines[1] = newMachine(t, "reserve-2", 1)
	x.r.To[0].ID, x.r.Rank = "reserve-2", 2
	require.NoError(t, x.r.Validate())
	p := x.parties()
	x.replaced(p)
	first, err := p[1].member().Standing()
	require.NoError(t, err)
	// And the one after it to the first.
	y, q := x.after(p, 2, 1)
	require.Equal(t, "reserve-1", y.machines[2].id)
	w := y.wire(q, 7, 0, 0)
	for rounds := 0; !w.done(); rounds++ {
		require.Less(t, rounds, 50)
		w.round()
	}
	second, err := q[1].member().Standing()
	require.NoError(t, err)
	// The policy names every machine: the custodian lost since among them.
	policy := y.named([]string{"reserve-1", "reserve-2"}, x.machines[2])
	_, err = policy.Set(lineage(first))
	require.NoError(t, err)
	_, err = policy.Set(lineage(first, second))
	require.ErrorContains(t, err, "after one to rank 2: the reserve is gone through in the operator's order")
}

// A renewal is the same act with the same members: every custodian deals,
// the set stays, and each generation has a new sharing of the same key —
// any two of the new shares give it, and a share of the sharing renewed is
// none of the new. In a lineage a renewal changes no place and takes no
// machine of the reserve; a replacement after it goes to the first.
func TestLineage_ARenewalLeavesTheSetAndRenewsTheSharings(t *testing.T) {
	defer noPanic(t)
	x := newRig(t)
	x.machines[1] = newMachine(t, "custodian-1", 1)
	x.r.To, x.r.Rank = slices.Clone(x.r.From), 0
	require.NoError(t, x.r.Validate())
	require.Len(t, x.r.Dealers(), 3)
	p := x.parties()
	w := x.wire(p, 3, 20, 10)
	for rounds := 0; !w.done(); rounds++ {
		require.Less(t, rounds, 200, "the renewal did not come to stand")
		x.clock.Step(time.Second)
		w.round()
	}
	renewal, err := p[2].member().Standing()
	require.NoError(t, err)
	policy := x.named([]string{"reserve-1"})
	set, err := policy.Set(lineage(renewal))
	require.NoError(t, err)
	require.Equal(t, x.r.From, set, "the set is the one it was")
	for place := uint32(1); place <= 3; place++ {
		require.Len(t, p[place].dealer(), 2, "custodian %d opened, and dealt", place)
	}
	renewed := make([]keyshare.Commitments, len(x.kids))
	for g, keyID := range x.kids {
		certificate, err := p[1].member().Certificate(keyID)
		require.NoError(t, err)
		renewed[g], err = policy.Sharing(lineage(renewal), 1, certificate, keyID, x.old[g])
		require.NoError(t, err)
		require.NotEqual(t, x.old[g].ID(), renewed[g].ID())
		x.gives(p, g, renewed[g])
	}

	// Custodian 1 is lost after it: the first machine of the reserve comes
	// in, and the lineage is the renewal and then the replacement.
	y, q := x.after(p, 1, 1)
	w = y.wire(q, 4, 20, 10)
	for rounds := 0; !w.done(); rounds++ {
		require.Less(t, rounds, 200, "the replacement did not come to stand")
		y.clock.Step(time.Second)
		w.round()
	}
	replacement, err := q[2].member().Standing()
	require.NoError(t, err)
	policy = y.named([]string{"reserve-1"}, x.machines[1])
	set, err = policy.Set(lineage(renewal, replacement))
	require.NoError(t, err)
	require.Equal(t, y.r.To, set)
	require.Equal(t, "reserve-1", set[0].ID)
	certificate, err := q[3].member().Certificate(y.kids[0])
	require.NoError(t, err)
	in, err := policy.Sharing(lineage(renewal, replacement), 2, certificate, y.kids[0], renewed[0])
	require.NoError(t, err)
	require.Equal(t, x.old[0][0], in[0], "the same key through the renewal and the replacement")
	// The replacement alone is of another set than the policy's? It is of
	// the same set, and stands by itself too: a renewal changes no place.
	set, err = policy.Set(lineage(replacement))
	require.NoError(t, err)
	require.Equal(t, y.r.To, set)
	// But the sharing it replaces is the renewed one, and not the first.
	_, err = policy.Sharing(lineage(replacement), 1, certificate, y.kids[0], x.old[0])
	require.ErrorContains(t, err, "the one in force before it is")
}

// A machine that keeps a re-dealing of another set among those of this one
// gives no step and no certificate: what it keeps is not to be read.
func TestLineage_TheReDealingsOfOneSet(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.replaced(p)
	other := x.r
	other.From = []statement.Seat{{Place: 1, ID: "custodian-9"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(t, other.Validate())
	q := p[2].copy()
	q.knows = []statement.Redealing{other}
	_, err := q.member().Standing()
	require.ErrorContains(t, err, "is of another set than this one")
	_, err = q.member().Certificate(x.kids[0])
	require.ErrorContains(t, err, "is of another set than this one")
}

// stands makes by hand the step a re-dealing is in a lineage: every member
// of its new set signs that it accepts the openings of its dealers, which
// are named here and no more.
func stands(t *testing.T, r statement.Redealing, by map[string]*machine, at time.Time, for_ ...uint32) Step {
	t.Helper()
	s := accepts(t, r, by, at)
	var (
		refs []statement.AcceptanceRef
		says string
	)
	for i, raw := range s.Acceptances {
		a := accepted1(t, raw)
		refs, says = append(refs, statement.AcceptanceRef{Place: uint32(i + 1), SHA256: statement.Digest(raw)}), a.Says()
	}
	for _, seat := range r.To {
		if len(for_) > 0 && !slices.Contains(for_, seat.Place) {
			continue
		}
		m := by[seat.ID]
		raw, err := statement.Maker{Place: seat.Place, Key: m.key.Public(), Sign: m.key.Sign, Producer: m.chip, Kind: tee.ProviderSimulated}.PutInForce(r, says, refs, at)
		require.NoError(t, err)
		s.Stands = append(s.Stands, raw)
	}
	return s
}

// accepts signs, by hand, the acceptances of a re-dealing's openings by
// every member of its new set, and nothing more: nobody has said that the
// re-dealing stands.
func accepts(t *testing.T, r statement.Redealing, by map[string]*machine, at time.Time) Step {
	t.Helper()
	var refs []statement.DealingRef
	for _, dealer := range r.Dealers() {
		refs = append(refs, statement.DealingRef{Place: dealer.Place, SHA256: strings.Repeat("ab", 32)})
	}
	s := Step{Redealing: r}
	for _, seat := range r.To {
		m := by[seat.ID]
		raw, err := statement.Maker{Place: seat.Place, Key: m.key.Public(), Sign: m.key.Sign, Producer: m.chip, Kind: tee.ProviderSimulated}.Accept(r, refs, nil, at)
		require.NoError(t, err)
		s.Acceptances = append(s.Acceptances, raw)
	}
	return s
}

// An acceptance binds nobody. Two re-dealings of the policy's set, to the
// first machine of the reserve and to the second: every member of each new
// set has accepted its openings — a custodian that stays accepts those of
// both — and at most one of the two comes to stand. So the acceptances
// alone show whoever was no part of them neither set. The members' own
// records that a re-dealing stands for them do: of as many of them as the
// policy's threshold.
func TestLineage_AnAcceptanceShowsNoReDealingThatStands(t *testing.T) {
	x := newRig(t)
	first, second := x.r, x.r
	second.To = slices.Clone(x.r.To)
	second.To[0].ID, second.Rank = "reserve-2", 2
	require.NoError(t, second.Validate())
	other := newMachine(t, "reserve-2", 1)
	by := map[string]*machine{other.id: other}
	for _, m := range x.machines {
		by[m.id] = m
	}
	policy := x.named([]string{"reserve-1", "reserve-2"}, other)
	now := x.clock.Now()
	for _, r := range []statement.Redealing{first, second} {
		_, err := policy.Set(lineage(accepts(t, r, by, now)))
		require.ErrorContains(t, err, "0 members of the new set record that the re-dealing stands for them; fewer than the policy's threshold of 2 show it to nobody")
		// One member's word is one custodian's, and not enough.
		_, err = policy.Set(lineage(stands(t, r, by, now, 3)))
		require.ErrorContains(t, err, "1 members of the new set record that the re-dealing stands for them")
	}
	// The second came to stand: the two custodians that stay say so, and the
	// machine that came in has not been heard from since.
	set, err := policy.Set(lineage(stands(t, second, by, now, 2, 3)))
	require.NoError(t, err)
	require.Equal(t, second.To, set)
	// A policy of three of three is shown a set by all three.
	strict := policy
	strict.Threshold = 3
	_, err = strict.Set(lineage(stands(t, second, by, now, 2, 3)))
	require.ErrorContains(t, err, "2 members of the new set record that the re-dealing stands for them; fewer than the policy's threshold of 3")
	_, err = strict.Set(lineage(stands(t, second, by, now)))
	require.NoError(t, err)
	// And a lineage is held to no policy that gives no threshold.
	for _, none := range []int{0, 1} {
		loose := policy
		loose.Threshold = none
		_, err = loose.Set(lineage(stands(t, second, by, now)))
		require.ErrorContains(t, err, "a lineage is held to the policy's threshold, and none of at least 2 was given")
		_, err = loose.Set(lineage())
		require.ErrorContains(t, err, "a lineage is held to the policy's threshold")
	}
}

// A renewal takes no machine of the reserve, and does not turn the reserve
// back: after a replacement to the second machine and a renewal, a
// replacement to the first is none, and one to the third stands.
func TestLineage_ARenewalDoesNotTurnTheReserveBack(t *testing.T) {
	defer noPanic(t)
	x := newRig(t)
	by := map[string]*machine{}
	for _, id := range []string{"custodian-1", "custodian-2", "custodian-3", "reserve-1", "reserve-2", "reserve-3"} {
		by[id] = newMachine(t, id, 1)
	}
	policy := x.named([]string{"reserve-1", "reserve-2", "reserve-3"}, slices.Collect(maps.Values(by))...)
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
	first, after := seats("custodian-1", "custodian-2", "custodian-3"), seats("reserve-2", "custodian-2", "custodian-3")
	replaced, renewed := re(2, first, after), re(0, after, after)
	set, err := policy.Set(lineage(replaced, renewed))
	require.NoError(t, err)
	require.Equal(t, after, set)
	back := re(1, after, seats("reserve-2", "reserve-1", "custodian-3"))
	_, err = policy.Set(lineage(replaced, renewed, back))
	require.ErrorContains(t, err, "re-dealing 3 of the lineage: replace: the re-dealing is to the machine at rank 1 of the reserve, after one to rank 2")
	_, err = policy.Set(lineage(replaced, back))
	require.ErrorContains(t, err, "re-dealing 2 of the lineage: replace: the re-dealing is to the machine at rank 1 of the reserve, after one to rank 2")
	on := seats("reserve-2", "reserve-3", "custodian-3")
	set, err = policy.Set(lineage(replaced, renewed, re(3, after, on)))
	require.NoError(t, err)
	require.Equal(t, on, set)
	// A renewal of the policy's own set, and then the first replacement.
	set, err = policy.Set(lineage(re(0, first, first), replaced))
	require.NoError(t, err)
	require.Equal(t, after, set)
}
