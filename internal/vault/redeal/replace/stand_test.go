// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// second is the re-dealing of the same set to the second machine of the
// reserve, with its machines: the two custodians that stay are the
// machines they are in the first — what they keep and their logs are one —
// and each knows of both re-dealings.
func (x *rig) second(p map[uint32]*party) (*rig, map[uint32]*party) {
	y := *x
	y.machines = maps.Clone(x.machines)
	y.machines[1] = newMachine(x.t, "reserve-2", 1)
	y.r.Rank, y.r.To = 2, []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(x.t, y.r.Validate())
	q := map[uint32]*party{1: y.party(1)}
	for _, place := range []uint32{2, 3} {
		q[place] = &party{x: &y, place: place, box: p[place].box, knows: []statement.Redealing{x.r}}
		p[place].knows = []statement.Redealing{y.r}
	}
	return &y, q
}

// opened has the two custodians open the re-dealing, and deal the
// generations given in a dealing of their own; every member takes what the
// others dealt.
func (x *rig) opened(p map[uint32]*party, gens ...int) {
	x.t.Helper()
	dealt := map[uint32][][]byte{}
	for _, dealer := range []uint32{2, 3} {
		dealt[dealer] = append(dealt[dealer], p[dealer].deal(p))
		if len(gens) > 0 {
			dealt[dealer] = append(dealt[dealer], p[dealer].deal(p, gens...))
		}
	}
	for place := uint32(1); place <= 3; place++ {
		for _, dealer := range []uint32{2, 3} {
			if dealer != place {
				p[place].takes(dealt[dealer]...)
			}
		}
	}
}

// accepts has every member join and accept — the holders that deal first,
// and the machine that comes in once it has taken their acceptances of the
// openings: it accepts the openings after every holder that deals has
// (internal/vault/redeal) —; it returns each member's acceptances: that of
// the openings first.
func (x *rig) accepts(p map[uint32]*party) map[uint32][][]byte {
	x.t.Helper()
	come, comes := p[1].member().Redealing.Comes()
	var order []uint32
	for place := uint32(1); place <= 3; place++ {
		if !comes || place != come.Place {
			order = append(order, place)
		}
	}
	if comes {
		order = append(order, come.Place)
	}
	out := map[uint32][][]byte{}
	for _, place := range order {
		if comes && place == come.Place {
			for _, raws := range out {
				require.NoError(x.t, p[place].member().Accepted(raws[0]))
			}
		}
		got, err := p[place].member().Join()
		require.NoError(x.t, err)
		for _, set := range []bool{true, false} {
			for _, raw := range got {
				var a statement.Acceptance
				require.NoError(x.t, json.Unmarshal(raw, &a))
				if (len(a.Generations) == 0) == set {
					out[place] = append(out[place], raw)
				}
			}
		}
	}
	return out
}

// hears has every member take the acceptances of the others.
func (x *rig) hears(p map[uint32]*party, accepted map[uint32][][]byte) {
	x.t.Helper()
	for place := uint32(1); place <= 3; place++ {
		for from := uint32(1); from <= 3; from++ {
			if from == place {
				continue
			}
			for _, raw := range accepted[from] {
				require.NoError(x.t, p[place].member().Accepted(raw))
			}
		}
	}
}

// stood are the records of the machine's log that a re-dealing stands for
// it, or that it put generations in force; gone those that it destroyed a
// share of another re-dealing.
func (p *party) stood() []StoodPayload {
	p.x.t.Helper()
	out := []StoodPayload{}
	for _, e := range p.log {
		if e.Kind == audit_event.KindCustodySetChanged {
			var s StoodPayload
			require.NoError(p.x.t, json.Unmarshal(e.Payload, &s))
			out = append(out, s)
		}
	}
	return out
}

func (p *party) gone() []GoneSharePayload {
	p.x.t.Helper()
	out := []GoneSharePayload{}
	for _, e := range p.log {
		if e.Kind == audit_event.KindKeyShareDestroyed {
			var g GoneSharePayload
			require.NoError(p.x.t, json.Unmarshal(e.Payload, &g))
			out = append(out, g)
		}
	}
	return out
}

func accepted1(t *testing.T, raw []byte) statement.Acceptance {
	t.Helper()
	var a statement.Acceptance
	require.NoError(t, json.Unmarshal(raw, &a))
	return a
}

// A re-dealing stands for a member on the acceptances of its openings by
// every member of the new set, and a generation comes in force on the
// acceptances of every member for it. Of each the member signs a record
// that names the acceptances it went by: kept, and on the log.
func TestStand_TheReDealingStandsAndItsGenerationsComeInForce(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.opened(p, 0, 1)
	accepted := x.accepts(p)
	for place := uint32(1); place <= 3; place++ {
		require.Len(t, accepted[place], 2)
	}
	// On its own acceptances alone nothing stands for a custodian that
	// deals; nor with those of one other member. (The machine that comes in
	// accepts the openings once it has the acceptances of the two that
	// deal: internal/vault/redeal.)
	for _, from := range []uint32{0, 3} {
		for _, raw := range accepted[from] {
			require.NoError(t, p[2].member().Accepted(raw))
		}
		none, err := p[2].member().Stand()
		require.NoError(t, err)
		require.Empty(t, none)
		require.Empty(t, p[2].said(kept.InForce))
		require.Empty(t, p[2].stood())
	}
	x.hears(p, accepted)
	refs := func(i int) []statement.AcceptanceRef {
		out := make([]statement.AcceptanceRef, 3)
		for place := uint32(1); place <= 3; place++ {
			out[place-1] = statement.AcceptanceRef{Place: place, SHA256: statement.Digest(accepted[place][i])}
		}
		return out
	}
	opening, generations := accepted1(t, accepted[1][0]), accepted1(t, accepted[1][1])
	require.Empty(t, opening.Generations)
	require.Len(t, generations.Generations, 2)
	records := map[uint32][][]byte{}
	for place := uint32(1); place <= 3; place++ {
		x.clock.Step(time.Minute)
		at := x.clock.Now()
		got, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Len(t, got, 2, "that the re-dealing stands, and its generations")
		records[place] = got
		check := statement.RedealingCheck{Check: x.check(place), Redealing: x.r}
		set, err := statement.ParseInForce(got[0], check)
		require.NoError(t, err)
		require.Equal(t, opening.Says(), set.Says)
		require.Equal(t, refs(0), set.Acceptances)
		require.Equal(t, at, set.At)
		gens, err := statement.ParseInForce(got[1], check)
		require.NoError(t, err)
		require.Equal(t, generations.Says(), gens.Says)
		require.Equal(t, refs(1), gens.Acceptances)

		// Kept as they leave, and on the log: that the re-dealing stands
		// first.
		said := p[place].said(kept.InForce)
		require.Len(t, said, 2)
		require.ElementsMatch(t, got, [][]byte{said[0].Raw, said[1].Raw})
		want := StoodPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: place, Redealing: x.r.ID(), Rank: 1, From: x.r.From, To: x.r.To,
			InForce: statement.Digest(got[0]), Says: opening.Says(), Acceptances: refs(0), Generations: []RedealtGeneration{}, At: at}
		of := want
		of.InForce, of.Says, of.Acceptances = statement.Digest(got[1]), generations.Says(), refs(1)
		for g, keyID := range x.kids {
			of.Generations = append(of.Generations, RedealtGeneration{Generation: uint64(4 + g), KeyID: keyID, Sharing: x.old[g].ID(), NewSharing: generations.Generations[g].Commitments.ID()})
		}
		require.Equal(t, []StoodPayload{want, of}, p[place].stood())
		require.Empty(t, p[place].gone(), "there is no other re-dealing to destroy a share of")
		// Done again, later and after a restart: the same records, once.
		x.clock.Step(time.Second)
		again, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Equal(t, got, again)
		require.Len(t, p[place].stood(), 2)
		require.Len(t, p[place].said(kept.InForce), 2)
		// What it holds: its shares of the new sharings, as before.
		require.Len(t, p[place].held(), 2)
	}
	for g := range x.kids {
		x.gives(p, g, generations.Generations[g].Commitments)
	}
	// Every member takes the records of the others, and keeps them: they
	// are not its own to send.
	for place := uint32(1); place <= 3; place++ {
		for from := uint32(1); from <= 3; from++ {
			if from == place {
				continue
			}
			for _, raw := range records[from] {
				require.NoError(t, p[place].member().InForce(raw))
				require.NoError(t, p[place].member().InForce(raw), "taken again")
			}
		}
		require.Len(t, p[place].said(kept.InForce), 6)
		again, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Equal(t, records[place], again)
		require.Len(t, p[place].stood(), 2)
	}
}

// The acceptances of the openings alone: the re-dealing stands, and no
// generation is in force — not on an acceptance that says another thing,
// and not while one member's is missing.
func TestStand_WhatIsNoCertificate(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.opened(p, 0, 1)
	accepted := x.accepts(p)
	// Custodian 2, which deals, takes the acceptances of the machine that
	// comes in.
	for _, raw := range accepted[1] {
		require.NoError(t, p[2].member().Accepted(raw))
	}
	// Custodian 3 accepts other dealings than this machine joined from: its
	// acceptance is its own, and it is taken — and it is no part of a
	// certificate with this machine's.
	theirs := accepted1(t, accepted[3][0])
	other := append([]statement.DealingRef{}, theirs.Dealings...)
	other[0].SHA256 = x.policy
	odd, err := x.machines[3].maker().Accept(x.r, other, nil, start)
	require.NoError(t, err)
	require.NoError(t, p[2].member().Accepted(odd))
	none, err := p[2].member().Stand()
	require.NoError(t, err)
	require.Empty(t, none)
	require.Empty(t, p[2].stood())

	// Its acceptance of the openings: the re-dealing stands, and that is all.
	require.NoError(t, p[2].member().Accepted(accepted[3][0]))
	got, err := p[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 1)
	stood := p[2].stood()
	require.Len(t, stood, 1)
	require.Empty(t, stood[0].Generations)
	require.Equal(t, x.r.To, stood[0].To)
	// And its acceptance of the generations: they come in force.
	require.NoError(t, p[2].member().Accepted(accepted[3][1]))
	got, err = p[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 2)
	stood = p[2].stood()
	require.Len(t, stood, 2)
	require.Len(t, stood[1].Generations, 2)

	// With a fault on its record of the re-dealing a machine has nothing
	// stand: not again what it has, and not what it could have.
	for _, q := range []*party{p[2], p[1]} {
		if q == p[1] {
			x.hears(p, accepted)
		}
		_, err := q.member().Kept.Put(kept.Accusation, 3, []byte("the accusation of custodian 3, as this machine took it"))
		require.NoError(t, err)
		was := len(q.stood())
		got, err := q.member().Stand()
		require.ErrorIs(t, err, ErrStopped)
		require.Nil(t, got)
		require.Len(t, q.stood(), was)
	}
}

// Of the re-dealings of one set, one comes to stand for a machine, and
// from then on it takes part in no other. Its shares of a generation in
// the others are destroyed when the generation comes in force.
func TestStand_OneReDealingOfASet(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	// Both custodians open both re-dealings and deal a generation in each —
	// in the earlier one a second generation too —; every member of each
	// takes, joins and accepts.
	x.opened(p, 0, 1)
	y.opened(q, 0)
	first, second := x.accepts(p), y.accepts(q)
	x.hears(p, first)
	y.hears(q, second)
	share := accepted1(t, first[2][1]).Generations[0].Commitments.ID()

	// Each of the two custodians has opened the later re-dealing: the
	// earlier one stands for neither. There is no other dealer of the later
	// one to go behind.
	for _, place := range []uint32{2, 3} {
		got, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Empty(t, got)
		require.Empty(t, p[place].stood())
	}
	// For the machine that was to come in it stands, as it may: it deals in
	// nothing. That is nobody to go behind.
	r1, err := p[1].member().Stand()
	require.NoError(t, err)
	require.Len(t, r1, 2)
	for _, place := range []uint32{2, 3} {
		for _, raw := range r1 {
			require.NoError(t, p[place].member().InForce(raw))
		}
		got, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Empty(t, got)
	}

	// The later one stands for custodian 2, and its generation comes in
	// force there: the share of that generation in the earlier re-dealing is
	// destroyed, after the record that it is in force.
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.NoError(t, err)
	x.clock.Step(time.Minute)
	got, err := q[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 2)
	stood := q[2].stood()
	require.Len(t, stood, 2)
	require.Equal(t, []string{y.r.ID(), y.r.ID()}, []string{stood[0].Redealing, stood[1].Redealing})
	require.EqualValues(t, 2, stood[1].Rank)
	require.Equal(t, y.r.To, stood[0].To)
	require.Empty(t, stood[0].Generations)
	require.Len(t, stood[1].Generations, 1)
	require.Equal(t, []GoneSharePayload{{PolicySerial: serial, PolicySHA256: x.policy, Index: 2, Redealing: x.r.ID(), InForce: y.r.ID(), Generation: 4, KeyID: x.kids[0],
		Sharing: share, Reason: "the generation is in force in another re-dealing of the set", DestroyedAt: start.Add(time.Minute)}}, q[2].gone())
	kinds := []audit_event.Kind{}
	for _, e := range q[2].log {
		if e.Kind != audit_event.KindKeySharesRedealt {
			kinds = append(kinds, e.Kind)
		}
	}
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodySetChanged, audit_event.KindCustodySetChanged, audit_event.KindKeyShareDestroyed}, kinds)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	// Its share of the earlier re-dealing's second generation is kept
	// there: that re-dealing is not over for it, and the keys it offered a
	// dealer there for its opening and for that generation still open
	// (SpendOffered). The key it offered there for the generation in force
	// in the later goes with its share, on the log once, as joined
	// (SpendGeneration).
	for _, keyID := range []string{"", x.kids[1]} {
		offered, err := p[2].member().Kept.Offer(3, keyID, kms.PolicyForThisProcess().Writes())
		require.NoError(t, err, "the key for %q", keyID)
		_, err = p[2].member().Kept.Offered(3, keyID, escrow.KeyTag(offered))
		require.NoError(t, err, "the key offered in a re-dealing a share is kept of, for %q", keyID)
	}
	_, err = p[2].member().Kept.Offer(3, x.kids[0], kms.PolicyForThisProcess().Writes())
	require.ErrorIs(t, err, kept.ErrSpent, "the key of the generation whose share went")
	var spent []SpentPayload
	for _, e := range q[2].log {
		var s SpentPayload
		if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &s) == nil && s.Act == ActSpent {
			spent = append(spent, s)
		}
	}
	require.Len(t, spent, 1)
	require.Equal(t, [4]any{x.r.ID(), uint32(3), x.kids[0], kept.WhyJoined}, [4]any{spent[0].Redealing, spent[0].Dealer, spent[0].KeyID, spent[0].Why})
	_, _, err = q[2].member().Kept.Share(x.kids[0])
	require.NoError(t, err, "its share in the re-dealing that stands is as it was")
	_, _, err = p[2].member().Kept.Share(x.kids[1])
	require.NoError(t, err, "and so is its share of the generation that is in force nowhere")
	// Done again: nothing twice.
	again, err := q[2].member().Stand()
	require.NoError(t, err)
	require.Equal(t, got, again)
	require.Len(t, q[2].log, len(kinds)+4+len(spent), "two acceptances in each re-dealing, the key that went, and nothing more")

	// From then on it takes part in no other re-dealing of the set: it
	// offers no key in one, joins nothing, and has none stand.
	_, err = p[2].member().Join()
	require.ErrorIs(t, err, ErrElsewhere)
	_, err = p[2].member().Stand()
	require.ErrorIs(t, err, ErrElsewhere)
	_, err = p[2].member().Offer(x.asks(3, 2, x.r, ""))
	require.ErrorIs(t, err, ErrElsewhere)
	// In the one that stands it goes on.
	_, err = q[2].member().Offer(y.asks(3, 2, y.r, ""))
	require.NoError(t, err)
	_, err = q[2].member().Join()
	require.NoError(t, err)

	// The same re-dealing stands for custodian 3.
	got3, err := q[3].member().Stand()
	require.NoError(t, err)
	require.Len(t, got3, 2)
	require.Len(t, q[3].gone(), 1)

	// The other generation comes to the re-dealing that stands, later: the
	// two custodians deal it there too, and it is put in force as the first
	// was — its share in the earlier re-dealing destroyed, and that
	// destruction on the log beside the first.
	late := map[uint32][]byte{2: q[2].deal(q, 1), 3: q[3].deal(q, 1)}
	q[1].takes(late[2], late[3])
	q[2].takes(late[3])
	q[3].takes(late[2])
	y.hears(q, y.accepts(q))
	x.clock.Step(time.Minute)
	got, err = q[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 3)
	gone := q[2].gone()
	require.Len(t, gone, 2)
	require.Equal(t, []string{x.kids[0], x.kids[1]}, []string{gone[0].KeyID, gone[1].KeyID})
	require.Equal(t, start.Add(2*time.Minute), gone[1].DestroyedAt)
	_, _, err = p[2].member().Kept.Share(x.kids[1])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	for _, keyID := range x.kids {
		_, _, err = q[2].member().Kept.Share(keyID)
		require.NoError(t, err)
	}
}

// A custodian that has opened a later re-dealing has an earlier one stand
// only behind another dealer of the later one for which the earlier one
// stands — which has not opened the later one, and never does.
func TestStand_BehindADealerOfTheLaterReDealing(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	x.opened(p, 0)
	x.hears(p, x.accepts(p))
	// Custodian 2 opens the later re-dealing too; custodian 3 has not.
	opening := q[2].deal(q)
	got, err := p[2].member().Stand()
	require.NoError(t, err)
	require.Empty(t, got, "custodian 3, the other dealer of the later one, has no record yet that the earlier one stands for it")
	// What custodian 3 keeps of the later re-dealing and is no opening of
	// its own: custodian 2's, which it took; the same under its own place;
	// its own opening of the earlier re-dealing; and what would be its
	// opening of the later one, were it in the form of a dealing.
	q[3].takes(opening)
	_, err = q[3].member().Kept.Put(kept.Dealing, 3, opening)
	require.NoError(t, err)
	for _, s := range p[3].said(kept.Dealing) {
		if s.Place == 3 {
			_, err = q[3].member().Kept.Put(kept.Dealing, 3, s.Raw)
			require.NoError(t, err)
		}
	}
	var formless map[string]any
	require.NoError(t, json.Unmarshal(y.party(3).deal(q), &formless))
	formless["offers"] = []any{}
	offerless, err := json.Marshal(formless)
	require.NoError(t, err)
	_, err = q[3].member().Kept.Put(kept.Dealing, 3, offerless)
	require.NoError(t, err)
	// The record of the machine that comes in is nobody's to go behind: it
	// does not deal in the later one.
	r1, err := p[1].member().Stand()
	require.NoError(t, err)
	require.Len(t, r1, 2)
	for _, raw := range r1 {
		require.NoError(t, p[2].member().InForce(raw))
	}
	got, err = p[2].member().Stand()
	require.NoError(t, err)
	require.Empty(t, got)
	// Nor is its record custodian 3's for lying under custodian 3's place.
	_, err = p[2].member().Kept.Put(kept.InForce, 3, r1[0])
	require.NoError(t, err)
	got, err = p[2].member().Stand()
	require.NoError(t, err)
	require.Empty(t, got)
	// Custodian 3 has opened nothing later: the earlier one stands for it.
	r3, err := p[3].member().Stand()
	require.NoError(t, err)
	require.Len(t, r3, 2)
	// Its record that a generation is in force is not that the re-dealing
	// stands for it.
	require.NoError(t, p[2].member().InForce(r3[1]))
	got, err = p[2].member().Stand()
	require.NoError(t, err)
	require.Empty(t, got)
	// Behind its record that the re-dealing stands, it stands for custodian 2.
	require.NoError(t, p[2].member().InForce(r3[0]))
	got, err = p[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 2)
	// And custodian 3 takes part in the later one no more: it offers no key
	// there, so that nobody deals to it, and the later one stands for nobody.
	_, err = q[3].member().Offer(y.asks(2, 3, y.r, ""))
	require.ErrorIs(t, err, ErrElsewhere)
}

// What a restart may fall into: a record is kept before it is on the log,
// it is on the log before a share is destroyed for it, and the destruction
// is on the log before the share is gone.
func TestStand_ARestartFallsBetween(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	x.opened(p, 0)
	y.opened(q, 0)
	first, second := x.accepts(p), y.accepts(q)
	x.hears(p, first)
	y.hears(q, second)
	before := len(q[2].log)

	// The key does not sign: nothing is kept.
	q[2].mute = true
	_, err := q[2].member().Stand()
	require.ErrorContains(t, err, "the key does not sign")
	require.Empty(t, q[2].said(kept.InForce))
	q[2].mute = false

	// The log takes no record: the records are kept, the caller does not
	// have them, and nothing is destroyed.
	q[2].broken = true
	_, err = q[2].member().Stand()
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Len(t, q[2].log, before)
	kept1 := q[2].said(kept.InForce)
	require.NotEmpty(t, kept1)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.NoError(t, err)

	// The log takes the records that it stands and is in force, and not
	// that of the destruction: the share is not destroyed.
	q[2].broken, q[2].refuses = false, audit_event.KindKeyShareDestroyed
	x.clock.Step(time.Hour)
	_, err = q[2].member().Stand()
	require.ErrorContains(t, err, "the audit log does not take the record")
	stood := q[2].stood()
	require.Len(t, stood, 2)
	require.Equal(t, start, stood[0].At, "the record says when the machine signed, not when the log took it")
	require.Empty(t, q[2].gone())
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.NoError(t, err)

	// Started again: the records are those that were kept, each on the log
	// once, and what was begun is finished.
	q[2].refuses = ""
	got, err := q[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 2)
	said := q[2].said(kept.InForce)
	require.Len(t, said, 2)
	require.ElementsMatch(t, got, [][]byte{said[0].Raw, said[1].Raw})
	require.Len(t, q[2].stood(), 2)
	require.Len(t, q[2].gone(), 1)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	// What else a log holds is not those records: a record of another kind
	// with the same payload, and what is no payload.
	// The keys custodian 2 offered in the earlier re-dealing went with its
	// one share there (SpendOffered): those records follow these, and are
	// not taken again.
	end := len(q[2].log)
	for end > 0 && q[2].log[end-1].Kind != audit_event.KindKeyShareDestroyed {
		end--
	}
	mine := q[2].log[end-3 : end]
	q[2].log = append(q[2].log[:before:before],
		entry{Kind: audit_event.KindKeySharesRedealt, Payload: mine[0].Payload}, entry{Kind: audit_event.KindCustodyFault, Payload: mine[2].Payload},
		entry{Kind: audit_event.KindCustodySetChanged, Payload: []byte("no payload")}, entry{Kind: audit_event.KindKeyShareDestroyed, Payload: []byte("no payload")})
	_, err = q[2].member().Stand()
	require.NoError(t, err)
	require.Equal(t, mine[:2], q[2].log[len(q[2].log)-2:], "the two records, again; the share is gone, and its destruction is not recorded twice")
}

// What a member takes of the others, and what it does not: an acceptance,
// or a record that something is in force, is taken as its member's — under
// its signature and its TEE's report — of this re-dealing, or not at all.
func TestMember_TakesTheStatementsOfTheOthers(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.opened(p, 0)
	accepted := x.accepts(p)
	for _, from := range []uint32{1, 3} {
		for _, raw := range accepted[from] {
			require.NoError(t, p[2].member().Accepted(raw))
		}
	}
	records, err := p[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, records, 2)
	next := x.r
	next.Rank, next.To = 2, []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	for kind, c := range map[kept.Kind]struct {
		raw  []byte
		take func(m Member, raw []byte) error
		what string
		long int
	}{
		kept.Acceptance: {accepted[2][1], Member.Accepted, "an acceptance", statement.MaxDealingBytes},
		kept.InForce:    {records[0], Member.InForce, "a record that the re-dealing is in force", statement.MaxBytes},
	} {
		fresh := p[1].copy()
		// What the machine that comes in keeps of the others before: the
		// acceptances of the openings by the two that deal, which it took
		// before it accepted them itself.
		before := p[1].said(kind)
		for name, bad := range map[string]struct {
			raw    []byte
			member func(m *Member)
			says   string
		}{
			"that another machine signed":        {resigned(t, c.raw, x.machines[3].key, func(map[string]any) {}), nil, "does not verify"},
			"changed after its chip reported":    {resigned(t, c.raw, x.machines[2].key, func(d map[string]any) { d["at"] = "2026-11-21T00:00:00Z" }), nil, "does not verify"},
			"of another re-dealing":              {c.raw, func(m *Member) { m.Redealing = next }, "is of another re-dealing than this one"},
			"said to be of this machine's place": {resigned(t, c.raw, x.machines[2].key, func(d map[string]any) { d["place"] = 1 }), nil, c.what + " of place 1, where no other member"},
			"of a place past the set":            {resigned(t, c.raw, x.machines[2].key, func(d map[string]any) { d["place"] = 4 }), nil, c.what + " of place 4, where no other member"},
			"of a place past the set, where the policy is said to have a machine": {resigned(t, c.raw, x.machines[2].key, func(d map[string]any) { d["place"] = 4 }), func(m *Member) {
				m.Machines = func(place uint32) (statement.Check, kms.Suite, bool) {
					if place == 4 {
						return x.check(2), x.suite, true
					}
					return x.seats(place)
				}
			}, c.what + " of place 4, where no other member"},
			"with nobody known to the machine": {c.raw, func(m *Member) { m.Machines = nil }, c.what + " of place 2, where no other member"},
			"that is no statement":             {[]byte("a statement"), nil, "replace: " + c.what + ":"},
			"longer than one is":               {bytes.Repeat([]byte(" "), c.long+1), nil, "one is at most"},
			"whose chip's maker does not answer": {c.raw, func(m *Member) {
				m.Machines = func(place uint32) (statement.Check, kms.Suite, bool) {
					check, s, ok := x.seats(place)
					check.Verifier = unreachable{}
					return check, s, ok
				}
			}, "no route to the chip maker"},
		} {
			m := p[1].member()
			if bad.member != nil {
				bad.member(&m)
			}
			require.ErrorContains(t, c.take(m, bad.raw), bad.says, "%s %s", kind, name)
			require.Equal(t, before, p[1].said(kind), "%s %s: nothing more of another member is kept", kind, name)
		}
		// As it came it is taken, and kept once. One that is kept is not held
		// to its chip's report again: the maker of the chip may not answer
		// then, and what was taken is not lost for that.
		require.NoError(t, c.take(p[1].member(), c.raw), kind)
		require.NoError(t, c.take(p[1].member(), c.raw), kind)
		once := 0
		for _, s := range p[1].said(kind) {
			if s.Place == 2 && bytes.Equal(s.Raw, c.raw) {
				once++
			}
		}
		require.Equal(t, 1, once, kind)
		require.Len(t, p[1].said(kind), len(before)+1, kind)
		deaf := p[1].member()
		deaf.Machines = func(place uint32) (statement.Check, kms.Suite, bool) {
			check, s, ok := x.seats(place)
			check.Verifier = unreachable{}
			return check, s, ok
		}
		require.NoError(t, c.take(deaf, c.raw), kind)
		// A statement that lies under another member's place is not this
		// one taken before: it is held to its chip's report as one that comes
		// for the first time.
		_, err := fresh.member().Kept.Put(kind, 3, c.raw)
		require.NoError(t, err)
		lost := fresh.member()
		lost.Machines = deaf.Machines
		require.ErrorIs(t, c.take(lost, c.raw), tee.ErrUnreachable, kind)
	}
}

// The rules are of the re-dealings of one set. What a machine keeps of a
// re-dealing of another set is not theirs to read; two re-dealings of one
// rank — one machine of the reserve, into two places — are both of the
// set, and of those that leave different holders out a holder accepts the
// openings of one side (internal/vault/redeal). The re-dealings are in the
// order of their policies and, under one policy, of their ranks.
func TestStand_TheReDealingsOfOneSet(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	acts := func(m Member) []error {
		_, stand := m.Stand()
		_, join := m.Join()
		_, offer := m.Offer(x.asks(3, 2, x.r, ""))
		return []error{stand, join, offer}
	}
	other := x.r
	other.From = []statement.Seat{{Place: 1, ID: "custodian-9"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(t, other.Validate())
	p[2].knows = []statement.Redealing{other}
	for _, err := range acts(p[2].member()) {
		require.ErrorContains(t, err, "is of another set than this one")
	}
	wider := x.r
	wider.From, wider.To = append(append([]statement.Seat{}, x.r.From...), statement.Seat{Place: 4, ID: "custodian-4"}), append(append([]statement.Seat{}, x.r.To...), statement.Seat{Place: 4, ID: "custodian-4"})
	require.NoError(t, wider.Validate())
	p[2].knows = []statement.Redealing{wider}
	for _, err := range acts(p[2].member()) {
		require.ErrorContains(t, err, "is of another set than this one")
	}
	require.Empty(t, p[2].log)
	// The first machine of the reserve in the place of custodian 3, and not
	// of custodian 1: the same rank, another new set. It holds custodian 2
	// to nothing while custodian 2 has accepted the openings of neither (the
	// rule of one side): what it does beside it is what it does without it.
	twin := x.r
	twin.To = []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "reserve-1"}}
	require.NoError(t, twin.Validate())
	alone, beside := p[2].copy(), p[2].copy()
	alone.knows, beside.knows = nil, []statement.Redealing{twin}
	said := func(errs []error) []string {
		out := make([]string, len(errs))
		for i, err := range errs {
			out[i] = fmt.Sprint(err)
		}
		return out
	}
	require.Equal(t, said(acts(alone.member())), said(acts(beside.member())), "what custodian 2 does beside another re-dealing of the set to the same machine")

	// The order: the re-dealing to the second machine under this policy, and
	// the one to the first machine under the operator's next.
	second, next := x.r, x.r
	second.Rank, second.To = 2, []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	next.PolicySerial = serial + 1
	for _, knows := range [][]statement.Redealing{{next, second}, {second, next}} {
		p[2].knows = knows
		_, parts, rank, err := p[2].member().family()
		require.NoError(t, err)
		require.Equal(t, 0, rank)
		require.Len(t, parts, 3)
		require.Equal(t, []string{x.r.ID(), second.ID(), next.ID()}, []string{parts[0].r.ID(), parts[1].r.ID(), parts[2].r.ID()})
	}
	p[2].knows = []statement.Redealing{second}
	m := p[2].member()
	m.Redealing, m.Kept, m.Others = second, m.Others[0], []*kept.Redealing{m.Kept}
	_, _, rank, err := m.family()
	require.NoError(t, err)
	require.Equal(t, 1, rank)
	// A machine with no place in the new set has no part in any of it.
	for _, none := range []uint32{0, 4} {
		m := p[2].member()
		m.Place = none
		var errs []error
		require.NotPanics(t, func() { errs = acts(m) }, "place %d", none)
		for _, err := range errs {
			require.ErrorContains(t, err, "in the set this re-dealing deals to")
		}
	}
}

// What lies among the statements of the others and is none is nobody's.
// And an acceptance that lies under a member's place, says what this
// machine's says, and is another machine's makes no certificate: the
// certificate is held as whoever reads the record will hold it.
func TestStand_WhatLiesAmongTheStatementsOfTheOthers(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.opened(p, 0)
	accepted := x.accepts(p)
	// Custodian 2, which deals, takes the acceptances of the machine that
	// comes in.
	for _, raw := range accepted[1] {
		require.NoError(t, p[2].member().Accepted(raw))
	}
	for kind, raw := range map[kept.Kind]string{kept.Acceptance: "what is no acceptance", kept.InForce: "what is no record"} {
		_, err := p[2].member().Kept.Put(kind, 3, []byte(raw))
		require.NoError(t, err)
	}
	elsewhere, err := json.Marshal(statement.InForce{Head: statement.Head{Place: 1}, Redealing: x.policy, Says: accepted1(t, accepted[2][0]).Says()})
	require.NoError(t, err)
	_, err = p[2].member().Kept.Put(kept.InForce, 3, elsewhere)
	require.NoError(t, err)
	// The acceptance of the machine that comes in under custodian 3's place
	// is not custodian 3's; and a record that says what this machine's
	// acceptance says, of a place past the set, is nobody's.
	_, err = p[2].member().Kept.Put(kept.Acceptance, 3, accepted[1][0])
	require.NoError(t, err)
	past, err := json.Marshal(statement.InForce{Head: statement.Head{Place: 4}, Redealing: x.r.ID(), Says: accepted1(t, accepted[2][0]).Says()})
	require.NoError(t, err)
	_, err = p[2].member().Kept.Put(kept.InForce, 4, past)
	require.NoError(t, err)
	none, err := p[2].member().Stand()
	require.NoError(t, err)
	require.Empty(t, none)

	forged := accepted1(t, accepted[2][0])
	forged.Place, forged.From = 3, "custodian-9"
	raw, err := json.Marshal(forged)
	require.NoError(t, err)
	_, err = p[2].member().Kept.Put(kept.Acceptance, 3, raw)
	require.NoError(t, err)
	got, err := p[2].member().Stand()
	require.ErrorContains(t, err, "acceptance 3 is not that of the member in place 3")
	require.Nil(t, got)
	for _, s := range p[2].said(kept.InForce) {
		require.NotEqualValues(t, 2, s.Place, "it has signed no record of its own")
	}
	require.Empty(t, p[2].stood())
}

// Nothing in the directory is taken on its word, of this re-dealing or of
// another of the set: a file that is not what its name says stops the
// machine.
func TestStand_AFileThatIsNotWhatItsNameSays(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	x.opened(p, 0)
	y.opened(q, 0)
	x.hears(p, x.accepts(p))
	names := []string{"share-" + strings.Repeat("0", 20) + "-" + strings.Repeat("a", 16) + ".json"}
	for _, kind := range []kept.Kind{kept.Dealing, kept.Refused, kept.Accusation, kept.Acceptance, kept.InForce} {
		names = append(names, string(kind)+"-003-"+strings.Repeat("0", 64)+".json")
	}
	for _, in := range []statement.Redealing{x.r, y.r} {
		for _, name := range names {
			if in.ID() == y.r.ID() && (strings.HasPrefix(name, "refused-") || strings.HasPrefix(name, "accusation-")) {
				continue // a fault on its record of another re-dealing is of that one
			}
			at := filepath.Join(p[2].dir, in.ID(), name)
			require.NoError(t, os.WriteFile(at, []byte("not what its name says"), 0o600))
			got, err := p[2].member().Stand()
			require.ErrorContains(t, err, name, "in %.8s", in.ID())
			require.NotErrorIs(t, err, ErrStopped)
			require.Nil(t, got)
			_, err = p[2].member().Join()
			require.ErrorContains(t, err, name, "in %.8s", in.ID())
			require.NoError(t, os.Remove(at))
		}
	}
	require.Empty(t, p[2].stood())
}

// The key does not sign when a generation is to be put in force in a
// re-dealing that stands: what stands, stands; nothing of the generation
// is kept or recorded.
func TestStand_TheGenerationIsNotInForceUntilItsRecordIsSigned(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.opened(p, 0)
	accepted := x.accepts(p)
	for _, from := range []uint32{2, 3} {
		require.NoError(t, p[1].member().Accepted(accepted[from][0]))
	}
	got, err := p[1].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 1)
	for _, from := range []uint32{2, 3} {
		require.NoError(t, p[1].member().Accepted(accepted[from][1]))
	}
	p[1].mute = true
	_, err = p[1].member().Stand()
	require.ErrorContains(t, err, "the key does not sign")
	require.Len(t, p[1].said(kept.InForce), 1)
	require.Len(t, p[1].stood(), 1)
	p[1].mute = false
	// Nor is a generation put in force whose share the machine does not
	// hold: one that is destroyed is not held.
	gone := p[1].copy()
	require.NoError(t, gone.member().Kept.DestroyShare(x.kids[0], x.clock.Now()))
	got, err = gone.member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 1)
	got, err = p[1].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Len(t, p[1].stood(), 2)
}

// The store refuses the destruction of a share: its destruction is on the
// log, the machine stops there, and goes on when the store takes it — the
// destruction is not recorded twice.
func TestStand_TheStoreRefusesADestruction(t *testing.T) {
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
	got, err := q[2].member().Stand()
	require.ErrorContains(t, err, "destroy the share of "+x.kids[0])
	require.Nil(t, got)
	require.Len(t, q[2].stood(), 2)
	require.Len(t, q[2].gone(), 1)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.NoError(t, err, "the share is there still")
	require.NoError(t, os.Chmod(dir, 0o700))
	x.clock.Step(time.Hour)
	got, err = q[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Len(t, q[2].gone(), 1)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	// The destruction has one time: the one on the log.
	held := p[2].held()
	require.Len(t, held, 1)
	require.Equal(t, start, q[2].gone()[0].DestroyedAt)
	require.Equal(t, start, held[0].DestroyedAt)
}

// A generation comes in force on its own certificate (ADR 0042, decision
// 8), and the generations one dealing deals share theirs. The policy's
// count of generations may take a member's share of one of them while that
// certificate is on its way: the generation is past what the policy keeps
// (failover.Keeper). The others come in force all the same: the record
// names those, and what is destroyed for it is destroyed for those alone —
// the member's share of the generation the count took, in the other
// re-dealing of the set, stays for the count. Done again, and by a machine
// started again, it is the same. A record on the log is finished as it
// names: a share that went after the record changes nothing of what is
// destroyed for it. A certificate whose every share went puts nothing in
// force: it has no record, and there is none to send.
func TestStand_AGenerationWhoseShareWentHoldsBackNoneOfTheOthers(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	// Both custodians open both re-dealings and deal both generations in
	// each, in one dealing; every member of each takes, joins and accepts.
	x.opened(p, 0, 1)
	y.opened(q, 0, 1)
	first, second := x.accepts(p), y.accepts(q)
	x.hears(p, first)
	y.hears(q, second)
	generations := accepted1(t, second[2][1])
	require.Len(t, generations.Generations, 2, "one certificate of both generations")
	took := start.Add(30 * time.Second)

	// The count takes custodian 2's share of generation 4 in the later
	// re-dealing, the one that comes to stand for it; generation 5 comes in
	// force there.
	require.NoError(t, q[2].member().Kept.DestroyShare(x.kids[0], took))
	x.clock.Step(time.Minute)
	got, err := q[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 2, "that the re-dealing stands, and the generation that came in force")
	stood := q[2].stood()
	require.Len(t, stood, 2)
	require.Empty(t, stood[0].Generations)
	require.Equal(t, []RedealtGeneration{{Generation: 5, KeyID: x.kids[1], Sharing: x.old[1].ID(), NewSharing: generations.Generations[1].Commitments.ID()}}, stood[1].Generations)
	require.True(t, q[2].inForce(x.kids[1]))
	require.False(t, q[2].inForce(x.kids[0]))
	gone := q[2].gone()
	require.Len(t, gone, 1, "destroyed for it: the share of generation 5 in the earlier re-dealing, alone")
	require.Equal(t, x.kids[1], gone[0].KeyID)
	_, _, err = p[2].member().Kept.Share(x.kids[1])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.NoError(t, err, "its share of generation 4 in the earlier re-dealing is the count's to take")
	x.clock.Step(time.Minute)
	again, err := q[2].member().Stand()
	require.NoError(t, err)
	require.Equal(t, got, again)
	require.Equal(t, stood, q[2].stood())
	require.Len(t, q[2].gone(), 1)

	// Custodian 3 holds both shares, and both come in force; a restart falls
	// between its record and what is destroyed for it, and the count takes
	// its share of generation 4 meanwhile. What its record names is
	// destroyed for it all the same: its share of both generations in the
	// earlier re-dealing.
	q[3].refuses = audit_event.KindKeyShareDestroyed
	_, err = q[3].member().Stand()
	require.Error(t, err)
	stood3 := q[3].stood()
	require.Len(t, stood3, 2)
	require.Len(t, stood3[1].Generations, 2)
	require.Empty(t, q[3].gone())
	require.NoError(t, q[3].member().Kept.DestroyShare(x.kids[0], took))
	q[3].refuses = ""
	got3, err := q[3].member().Stand()
	require.NoError(t, err)
	require.Len(t, got3, 2)
	require.Equal(t, stood3, q[3].stood())
	gone3 := q[3].gone()
	require.Len(t, gone3, 2)
	require.Equal(t, []string{x.kids[0], x.kids[1]}, []string{gone3[0].KeyID, gone3[1].KeyID})
	for _, keyID := range x.kids {
		_, _, err = p[3].member().Kept.Share(keyID)
		require.ErrorIs(t, err, kept.ErrShareDestroyed)
	}

	// The machine that comes in: the count took both its shares. The
	// re-dealing stands for it, and nothing of it is in force.
	for _, keyID := range x.kids {
		require.NoError(t, q[1].member().Kept.DestroyShare(keyID, took))
	}
	got1, err := q[1].member().Stand()
	require.NoError(t, err)
	require.Len(t, got1, 1, "that the re-dealing stands, and no record of generations")
	stood1 := q[1].stood()
	require.Len(t, stood1, 1)
	require.Empty(t, stood1[0].Generations)
	require.Len(t, q[1].said(kept.InForce), 1)
	again1, err := q[1].member().Stand()
	require.NoError(t, err)
	require.Equal(t, got1, again1)
	require.Len(t, q[1].stood(), 1)

	// The machine that was to come in by the earlier re-dealing, which
	// stands for it: it puts its certificate in force, a restart falls
	// before its records are on the log, and the count takes both its shares
	// meanwhile. The re-dealing stands for it, and nothing of its
	// generations is in force: there is no record of them, and none to send.
	p[1].refuses = audit_event.KindCustodySetChanged
	_, err = p[1].member().Stand()
	require.Error(t, err)
	require.Len(t, p[1].said(kept.InForce), 2, "both certificates put in force, kept")
	require.Empty(t, p[1].stood())
	for _, keyID := range x.kids {
		require.NoError(t, p[1].member().Kept.DestroyShare(keyID, took))
	}
	p[1].refuses = ""
	gotP, err := p[1].member().Stand()
	require.NoError(t, err)
	require.Len(t, gotP, 1, "that the re-dealing stands, and nothing of its generations")
	stoodP := p[1].stood()
	require.Len(t, stoodP, 1)
	require.Empty(t, stoodP[0].Generations)
	againP, err := p[1].member().Stand()
	require.NoError(t, err)
	require.Equal(t, gotP, againP)
	require.Len(t, p[1].stood(), 1)
}
