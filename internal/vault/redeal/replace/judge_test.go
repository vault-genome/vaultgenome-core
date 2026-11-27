// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// faults are the records of the machine's log that somebody is shown wrong.
func (p *party) faults() []FaultPayload {
	p.x.t.Helper()
	out := []FaultPayload{}
	for _, e := range p.log {
		if e.Kind != audit_event.KindCustodyFault {
			continue
		}
		var f FaultPayload
		require.NoError(p.x.t, json.Unmarshal(e.Payload, &f))
		out = append(out, f)
	}
	return out
}

// spoiled has custodian 2 deal, with both generations, a sub-share that
// does not open to each member named, and the machine that comes in accuse
// it: the dealing, and the accusation.
func (x *rig) spoiled(p map[uint32]*party, members ...uint32) (dealing, accusation []byte) {
	x.t.Helper()
	p[2].spoil = func(gens []statement.GenerationDealing) {
		for i, s := range gens[0].SubShares {
			for _, member := range members {
				if s.Member == member {
					gens[0].SubShares[i].Ciphertext[0] ^= 1
				}
			}
		}
	}
	dealing = p[2].deal(p, 0, 1)
	p[2].spoil = nil
	out, err := p[1].member().Dealt(dealing)
	require.NoError(x.t, err)
	require.NotNil(x.t, out.Accusation)
	return dealing, out.Accusation
}

// stopped says that the machine accepts nothing more of the re-dealing,
// deals nothing in it and has nothing of it stand.
func (p *party) stopped() {
	p.x.t.Helper()
	_, err := p.member().Join()
	require.ErrorIs(p.x.t, err, ErrStopped)
	_, err = p.member().Stand()
	require.ErrorIs(p.x.t, err, ErrStopped)
	if p.place != 1 {
		_, err = p.member().Ask(1, "", p.x.number())
		require.ErrorIs(p.x.t, err, ErrStopped)
		_, err = p.member().Open(nil)
		require.ErrorIs(p.x.t, err, ErrStopped)
		_, err = p.member().Deal(nil, p.x.kids)
		require.ErrorIs(p.x.t, err, ErrStopped)
	}
}

// A member is dealt a sub-share that does not open, and accuses the dealer.
// Every other member takes the accusation with the dealing, judges by the
// two alone, and names the dealer on its log — the dealer among them, of
// itself. From then on each accepts nothing of the re-dealing.
func TestAccused_EveryMemberNamesTheDealerThatIsWrong(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealing, accusation := x.spoiled(p, 1)
	// Custodian 3 has not been sent the dealing; custodian 2 made it.
	for _, place := range []uint32{3, 2} {
		x.clock.Step(time.Minute)
		at := x.clock.Now()
		v, err := p[place].member().Accused(dealing, accusation)
		require.NoError(t, err)
		require.Equal(t, statement.Verdict{Place: 2, ID: "custodian-2", Dealer: true, Reason: v.Reason}, v)
		require.Contains(t, v.Reason, "does not open")
		// Kept: the accusation as its member's, and the dealing where this
		// machine had it not.
		said := p[place].said(kept.Accusation)
		require.Len(t, said, 1)
		require.Equal(t, uint32(1), said[0].Place)
		require.Equal(t, accusation, said[0].Raw)
		refused := p[place].said(kept.Refused)
		if place == 3 {
			require.Len(t, refused, 1)
			require.Equal(t, uint32(2), refused[0].Place)
			require.Equal(t, dealing, refused[0].Raw)
		} else {
			require.Empty(t, refused, "its own dealing is kept as its own")
		}
		// On the log.
		want := FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: place, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
			Dealing: statement.Digest(dealing), Accusation: statement.Digest(accusation), Reason: v.Reason, FoundAt: at}
		require.Equal(t, []FaultPayload{want}, p[place].faults())
		p[place].stopped()
		// It comes again, later, when this machine could judge nothing: the
		// verdict that is on the log, and no second record.
		x.clock.Step(time.Hour)
		m := p[place].member()
		m.Sharing = nil
		again, err := m.Accused(dealing, accusation)
		require.NoError(t, err)
		require.Equal(t, v, again)
		require.Len(t, p[place].faults(), 1)
		require.Len(t, p[place].said(kept.Accusation), 1)
	}
}

// A member that accuses the sub-share of a generation it was dealt in a
// dealing, and that sub-share opens and checks, is the one named: by every
// other member, on the key of that generation's envelope it gave up
// itself. The re-dealing is over for them all the same.
func TestAccused_AnAccuserThatIsWrongIsNamed(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealing := p[2].deal(p, 0, 1)
	p[1].takes(dealing)
	p[3].takes(dealing)
	d, err := statement.ReadDealing(dealing)
	require.NoError(t, err)
	_, offered, ok := d.Offer(1, x.kids[0])
	require.True(t, ok)
	key, err := p[1].member().Kept.Offered(2, x.kids[0], escrow.KeyTag(offered))
	require.NoError(t, err)
	accusation, err := x.machines[1].maker().Accuse(x.r, 2, statement.Digest(dealing), x.kids[0], key, x.clock.Now())
	require.NoError(t, err)

	// A custodian 3 whose log takes no record at first: the accusation is
	// kept, and Judge finishes by the dealing it keeps among those it took
	// — that one, and not its own, which it keeps beside it.
	p[3].deal(p, 0)
	require.Len(t, p[3].said(kept.Dealing), 2)
	cut := p[3].copy()
	cut.refuses = audit_event.KindCustodyFault
	_, err = cut.member().Accused(dealing, accusation)
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Empty(t, cut.said(kept.Refused))
	cut.refuses = ""
	x.clock.Step(time.Minute)
	finished := x.clock.Now()
	require.NoError(t, cut.member().Judge())
	require.Len(t, cut.faults(), 1)
	require.Equal(t, [3]any{uint32(1), false, finished}, [3]any{cut.faults()[0].Wrong, cut.faults()[0].AsDealer, cut.faults()[0].FoundAt})

	for _, place := range []uint32{3, 2} {
		x.clock.Step(time.Minute)
		at := x.clock.Now()
		v, err := p[place].member().Accused(dealing, accusation)
		require.NoError(t, err)
		require.Equal(t, statement.Verdict{Place: 1, ID: "reserve-1", Reason: "the sub-share of " + x.kids[0] + " it was dealt in that dealing opens and checks"}, v)
		require.Equal(t, []FaultPayload{{PolicySerial: serial, PolicySHA256: x.policy, Index: place, Redealing: x.r.ID(), Wrong: 1, WrongMachine: "reserve-1",
			Dealing: statement.Digest(dealing), Accusation: statement.Digest(accusation), Reason: v.Reason, FoundAt: at}}, p[place].faults())
		require.Len(t, p[place].said(kept.Accusation), 1)
		require.Empty(t, p[place].said(kept.Refused), "the dealing stays among those it took, or made")
		p[place].stopped()
	}
}

// What shows nothing is not taken: nothing is kept of it, nothing is on
// the log, nobody is named, and the machine goes on.
func TestAccused_WhatShowsNothing(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealing, accusation := x.spoiled(p, 1)
	other := p[3].deal(p, 0)
	fresh, err := escrow.GenerateKey(x.suite)
	require.NoError(t, err)
	anotherKey, err := x.machines[1].maker().Accuse(x.r, 2, statement.Digest(dealing), x.kids[0], fresh, x.clock.Now())
	require.NoError(t, err)
	unsigned := func(raw []byte) []byte {
		var s map[string]any
		require.NoError(t, json.Unmarshal(raw, &s))
		s["signature"] = "AAAA" + s["signature"].(string)[4:]
		out, err := json.Marshal(s)
		require.NoError(t, err)
		return out
	}
	// A dealing under no signature of its dealer's, and an accusation that
	// names it.
	forged := unsigned(dealing)
	ofForged, err := x.machines[1].maker().Accuse(x.r, 2, statement.Digest(forged), x.kids[0], fresh, x.clock.Now())
	require.NoError(t, err)
	for name, c := range map[string]struct {
		dealing, accusation []byte
		with                func(*Member)
		want                string
	}{
		"another dealing than the one the accusation is of": {other, accusation, nil, "of another dealing than the one shown with it"},
		"a key that is not the one of the accuser's offer":  {dealing, anotherKey, nil, "is not the key of the accuser's offer"},
		"a sharing this machine has no record of": {dealing, accusation, func(m *Member) {
			m.Sharing = sealedOf(func(string) (keyshare.Commitments, bool) { return nil, false })
		}, "does not hold the commitments"},
		"a record of another sharing of that key": {dealing, accusation, func(m *Member) {
			m.Sharing = sealedOf(func(string) (keyshare.Commitments, bool) { return x.old[1], true })
		}, "does not hold the commitments"},
		"no record of the sharings at all":       {dealing, accusation, func(m *Member) { m.Sharing = nil }, "does not hold the commitments"},
		"an accusation that is not its member's": {dealing, unsigned(accusation), nil, "signature"},
		"a dealing that is not its dealer's":     {forged, ofForged, nil, "signature"},
		"what reads as no accusation":            {dealing, []byte("{"), nil, "an accusation"},
		"more than an accusation is":             {dealing, []byte(strings.Repeat(" ", statement.MaxBytes+1)), nil, "at most"},
		"members this machine knows nothing of":  {dealing, accusation, func(m *Member) { m.Machines = nil }, "where no other member"},
	} {
		m := p[3].member()
		if c.with != nil {
			c.with(&m)
		}
		var err error
		require.NotPanics(t, func() { _, err = m.Accused(c.dealing, c.accusation) }, name)
		require.ErrorContains(t, err, c.want, name)
		require.Empty(t, p[3].said(kept.Accusation), name)
		require.Empty(t, p[3].said(kept.Refused), name)
		require.Empty(t, p[3].log, name)
	}
	// Its own accusation is the machine's to make, and not to take.
	_, err = p[1].member().Accused(dealing, accusation)
	require.ErrorContains(t, err, "where no other member")
	require.Len(t, p[1].faults(), 1, "its own finding, and no second record")
	// Custodian 3 goes on: nothing stops it.
	_, err = p[3].member().Join()
	require.NoError(t, err)
	_, err = p[3].member().Ask(1, "", x.number())
	require.NoError(t, err)
}

// A machine that found the dealer wrong itself names it again for the
// accusation of another member: each accusation has its verdict on the
// log.
func TestAccused_EachAccusationHasItsVerdict(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealing, accusation := x.spoiled(p, 1, 3)
	out, err := p[3].member().Dealt(dealing)
	require.NoError(t, err)
	require.NotNil(t, out.Accusation)
	require.Len(t, p[3].faults(), 1)
	v, err := p[3].member().Accused(dealing, accusation)
	require.NoError(t, err)
	require.True(t, v.Dealer)
	faults := p[3].faults()
	require.Len(t, faults, 2)
	require.Equal(t, [2]string{statement.Digest(out.Accusation), statement.Digest(accusation)}, [2]string{faults[0].Accusation, faults[1].Accusation})
	require.Equal(t, [2]uint32{2, 2}, [2]uint32{faults[0].Wrong, faults[1].Wrong})
	require.Len(t, p[3].said(kept.Refused), 1, "the dealing it did not take, kept once")
	// And the machine that came in takes custodian 3's.
	v, err = p[1].member().Accused(dealing, out.Accusation)
	require.NoError(t, err)
	require.Equal(t, uint32(2), v.Place)
	require.Len(t, p[1].faults(), 2)
	// Nothing is left to finish: its own accusation is not one to judge,
	// and the other has its verdict.
	for _, place := range []uint32{1, 3} {
		require.NoError(t, p[place].member().Judge())
		require.Len(t, p[place].faults(), 2)
	}
}

// The store takes nothing: nothing is kept of the accusation, nothing is on
// the log, and the machine goes on — until the accusation is given again
// and the store serves. And a machine whose log has the verdict, and whose
// store has lost the accusation, keeps it again and records nothing twice.
func TestAccused_TheStoreTakesNothingOrHasLostIt(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where the mode of a directory forbids it")
	}
	x := newRig(t)
	p := x.parties()
	dealing, accusation := x.spoiled(p, 1)
	var v statement.Verdict
	// Custodian 3, which has the dealing not, and custodian 2, which made
	// it: the store refuses the first thing each would keep.
	for _, place := range []uint32{3, 2} {
		_ = p[place].member()
		logged := len(p[place].log)
		dir := filepath.Join(p[place].dir, x.r.ID())
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		require.NoError(t, os.Chmod(dir, 0o500))
		_, err := p[place].member().Accused(dealing, accusation)
		require.Error(t, err)
		require.Empty(t, p[place].said(kept.Accusation))
		require.Empty(t, p[place].said(kept.Refused))
		require.Len(t, p[place].log, logged)
		_, err = p[place].member().Join()
		require.NoError(t, err, "nothing is on its record, and nothing stops it")
		require.NoError(t, os.Chmod(dir, 0o700))
		v, err = p[place].member().Accused(dealing, accusation)
		require.NoError(t, err)
		require.True(t, v.Dealer)
		require.Len(t, p[place].faults(), 1)
	}

	// The same log, and a store that holds nothing.
	lost := x.party(3)
	lost.log = append(lost.log, p[3].log...)
	again, err := lost.member().Accused(dealing, accusation)
	require.NoError(t, err)
	require.Equal(t, v.Place, again.Place)
	require.True(t, again.Dealer)
	require.Len(t, lost.said(kept.Accusation), 1)
	require.Len(t, lost.said(kept.Refused), 1)
	require.Len(t, lost.faults(), 1)
	lost.stopped()
}

// A restart falls between the keeping of an accusation and the verdict on
// the log: the machine accepts nothing of the re-dealing already, and
// Resume judges again and finishes the record, once.
func TestAccused_ARestartFallsBetween(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealing, accusation := x.spoiled(p, 1)
	p[3].refuses = audit_event.KindCustodyFault
	_, err := p[3].member().Accused(dealing, accusation)
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Len(t, p[3].said(kept.Accusation), 1)
	require.Len(t, p[3].said(kept.Refused), 1)
	require.Empty(t, p[3].log)
	p[3].stopped()
	// While the log takes no record, nothing is finished.
	require.ErrorContains(t, p[3].member().Judge(), "the audit log does not take the record")
	p[3].refuses = ""
	// Its own accusations are another matter: it has none, and what it
	// keeps of the others' is not Resume's to read.
	own, err := p[3].member().Resume()
	require.NoError(t, err)
	require.Empty(t, own)
	require.Empty(t, p[3].log)

	x.clock.Step(time.Minute)
	at := x.clock.Now()
	require.NoError(t, p[3].member().Judge())
	faults := p[3].faults()
	require.Len(t, faults, 1)
	require.Equal(t, [3]any{uint32(2), true, at}, [3]any{faults[0].Wrong, faults[0].AsDealer, faults[0].FoundAt})
	require.Equal(t, statement.Digest(accusation), faults[0].Accusation)
	// Again, and when the accusation comes again: nothing twice. What has
	// its verdict is not judged a second time, though this machine could
	// judge nothing now.
	deaf := p[3].member()
	deaf.Sharing = nil
	require.NoError(t, deaf.Judge())
	v, err := p[3].member().Accused(dealing, accusation)
	require.NoError(t, err)
	require.Equal(t, statement.Verdict{Place: 2, ID: "custodian-2", Dealer: true, Reason: faults[0].Reason}, v)
	require.Len(t, p[3].faults(), 1)
	require.Len(t, p[3].said(kept.Accusation), 1)
	require.Len(t, p[3].said(kept.Refused), 1)

	// What it keeps as the accusation of another member and cannot judge by
	// stops the finishing, and says why.
	q := x.party(3)
	_, err = q.member().Kept.Put(kept.Accusation, 1, accusation)
	require.NoError(t, err)
	require.ErrorContains(t, q.member().Judge(), "without the dealing it is of")
	r := x.party(3)
	_, err = r.member().Kept.Put(kept.Accusation, 1, []byte("x"))
	require.NoError(t, err)
	require.ErrorContains(t, r.member().Judge(), "keeps of the member in place 1")
	// The verdict of an accusation in another re-dealing is none of this
	// one's.
	y, _ := x.second(p)
	foreign := FaultPayload{Redealing: y.r.ID(), Accusation: statement.Digest(accusation), Wrong: 1, WrongMachine: "reserve-2", Reason: "of another re-dealing"}
	payload, err := json.Marshal(foreign)
	require.NoError(t, err)
	s := x.party(3)
	s.log = append(s.log, entry{Kind: audit_event.KindCustodyFault, Payload: payload})
	v, err = s.member().Accused(dealing, accusation)
	require.NoError(t, err)
	require.Equal(t, uint32(2), v.Place)
	require.Len(t, s.faults(), 2)
	// Nor when the accusation is kept and has no verdict of this
	// re-dealing yet.
	u := x.party(3)
	u.log = append(u.log, entry{Kind: audit_event.KindCustodyFault, Payload: payload})
	_, err = u.member().Kept.Put(kept.Refused, 2, dealing)
	require.NoError(t, err)
	_, err = u.member().Kept.Put(kept.Accusation, 1, accusation)
	require.NoError(t, err)
	v, err = u.member().Accused(dealing, accusation)
	require.NoError(t, err)
	require.Equal(t, statement.Verdict{Place: 2, ID: "custodian-2", Dealer: true, Reason: v.Reason}, v)
	require.Len(t, u.faults(), 2)
}

// What a restart cut off of this machine's own accusation is Resume's to
// finish, and not Judge's: Judge reads the accusations of the others.
func TestJudge_ReadsTheAccusationsOfTheOthers(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealing, _ := x.spoiled(p, 1, 3)
	p[3].refuses = audit_event.KindCustodyFault
	_, err := p[3].member().Dealt(dealing)
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Len(t, p[3].said(kept.Accusation), 1, "its own, kept before the log was asked")
	p[3].refuses = ""
	require.NoError(t, p[3].member().Judge())
	require.Empty(t, p[3].faults())
	own, err := p[3].member().Resume()
	require.NoError(t, err)
	require.Len(t, own, 1)
	require.Len(t, p[3].faults(), 1)
}

// An accusation over a share of a sharing that a re-dealing made is judged
// by that sharing: whoever judges has its commitments from the opening of
// a dealer that names it, and names whichever of the two is wrong; one
// that has no such opening judges nothing, and names nobody.
func TestAccused_OverASharingThatAReDealingMade(t *testing.T) {
	x := newRig(t)
	shares, cm := x.redealt(0)
	x.old[0], x.shares[0], x.made[x.kids[0]] = cm, shares, true
	holds := holding(x.kids[0], cm)
	p := x.parties()
	// Custodian 2 deals the machine that comes in a sub-share of the first
	// generation that does not open.
	p[2].spoil = func(gens []statement.GenerationDealing) {
		for i, s := range gens[0].SubShares {
			if s.Member == 1 {
				gens[0].SubShares[i].Ciphertext[0] ^= 1
			}
		}
	}
	dealing := p[2].deal(p, 0, 1)
	p[2].spoil = nil
	three := p[3].deal(p, 0, 1)
	// The openings of both dealers name the sharing, and the machine that
	// comes in has them: it accuses.
	p[1].takes(x.opens(dealing, holds), x.opens(three, holds))
	out, err := p[1].member().Dealt(dealing)
	require.NoError(t, err)
	require.NotNil(t, out.Accusation)
	// A machine that has the opening of no dealer has nothing of that
	// sharing — the sentinel's record of the generation is of another —, and
	// judges nothing.
	require.NotPanics(t, func() { _, err = p[3].member().Accused(dealing, out.Accusation) })
	require.ErrorContains(t, err, "does not hold the commitments")
	require.Empty(t, p[3].faults())
	// An opening that names another sharing of the generation gives it
	// nothing either.
	late := p[3].copy()
	late.takes(x.opens(dealing, holding(x.kids[0], another(t))))
	_, err = late.member().Accused(dealing, out.Accusation)
	require.ErrorContains(t, err, "does not hold the commitments")
	// With the opening of the dealer, custodian 3 has what the opening
	// carries, and names the dealer.
	p[3].takes(x.opens(dealing, holds))
	// A store that cannot be read is said as that: it is not "no opening
	// names the sharing".
	unread := p[3].copy()
	name := string(kept.Dealing) + "-002-" + strings.Repeat("0", 64) + ".json"
	require.NoError(t, os.WriteFile(filepath.Join(unread.dir, x.r.ID(), name), []byte("not what its name says"), 0o600))
	_, err = unread.member().Accused(dealing, out.Accusation)
	require.ErrorContains(t, err, name+" is not the statement its name says")
	require.Empty(t, unread.log)
	v, err := p[3].member().Accused(dealing, out.Accusation)
	require.NoError(t, err)
	require.Equal(t, statement.Verdict{Place: 2, ID: "custodian-2", Dealer: true, Reason: v.Reason}, v)
	require.Contains(t, v.Reason, "does not open")
	require.Len(t, p[3].faults(), 1)
}
