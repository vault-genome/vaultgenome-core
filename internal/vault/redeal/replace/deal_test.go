// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// number is a number of the rig's that no question had before.
func (x *rig) number() []byte {
	x.n++
	return bytes.Repeat([]byte{x.n}, statement.NumberSize)
}

// asked has the custodian in this place ask the member in another for a
// key for the generation of keyID — for none, for its opening —, and that
// member answer: the question as it went, and the offer as it came.
func (p *party) asked(others map[uint32]*party, place uint32, keyID string) (question, offer []byte) {
	x := p.x
	x.t.Helper()
	question, err := p.member().Ask(place, keyID, x.number())
	require.NoError(x.t, err)
	d, m := x.machines[p.place], x.machines[place]
	q, err := statement.ParseQuestion(question, statement.QuestionCheck{PolicySerial: serial, PolicySHA256: x.policy, To: m.id, From: d.id, Place: p.place, Key: d.key.Public()})
	require.NoError(x.t, err)
	offer, err = others[place].member().Offer(q)
	require.NoError(x.t, err)
	return question, offer
}

// bids are the offers of every other member as the custodian in this place
// took them — for its opening, and for each of the rig's generations: a key
// for each envelope —, each the answer to a question of its own.
func (p *party) bids(others map[uint32]*party) []Bid {
	p.x.t.Helper()
	return p.bidsFor(others, append([]string{""}, p.x.kids...)...)
}

// bidsFor are the offers of every other member for the generations of
// keyIDs — none: the opening — as the custodian in this place took them.
func (p *party) bidsFor(others map[uint32]*party, keyIDs ...string) []Bid {
	p.x.t.Helper()
	var out []Bid
	for _, keyID := range keyIDs {
		for place := uint32(1); place <= 3; place++ {
			if place == p.place {
				continue
			}
			question, offer := p.asked(others, place, keyID)
			b, err := p.member().Bid(question, offer)
			require.NoError(p.x.t, err)
			require.Equal(p.x.t, place, b.Place())
			require.Equal(p.x.t, keyID, b.KeyID())
			out = append(out, b)
		}
	}
	return out
}

// dealer are the records of the machine's log that it opened a re-dealing,
// or dealt in one.
func (p *party) dealer() []DealtPayload {
	p.x.t.Helper()
	out := []DealtPayload{}
	for _, e := range p.log {
		if e.Kind != audit_event.KindKeySharesRedealt {
			continue
		}
		var d DealtPayload
		require.NoError(p.x.t, json.Unmarshal(e.Payload, &d))
		if d.Act == ActOpened || d.Act == ActDealt {
			out = append(out, d)
		}
	}
	return out
}

// more gives the set that many generations more, each shared two of three
// as the others are.
func (x *rig) more(n int) {
	x.t.Helper()
	for i := 0; i < n; i++ {
		g := uint64(4 + len(x.kids))
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(x.t, err)
		payload := sha256.Sum256(dek)
		shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
		require.NoError(x.t, err)
		x.kids = append(x.kids, bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), g, dek))
		x.deks = append(x.deks, dek)
		x.old = append(x.old, cm)
		x.sealed[x.kids[len(x.kids)-1]] = cm
		// The sentinel deals to the set in force: the machines of the rig.
		x.given[x.kids[len(x.kids)-1]] = map[string]keyshare.Share{}
		for place, m := range x.machines {
			x.given[x.kids[len(x.kids)-1]][m.id] = shares[place-1]
		}
		x.shares = append(x.shares, map[uint32]keyshare.Share{1: shares[0], 2: shares[1], 3: shares[2]})
	}
}

// replaced has the two custodians open the re-dealing and deal every
// generation of the rig, every member take what the others dealt, join,
// accept, hear the others, have the re-dealing stand, and take the others'
// records that it stands for them: all by the acts of the machines, and
// none made by hand. It returns each member's acceptances.
func (x *rig) replaced(p map[uint32]*party) map[uint32][][]byte {
	x.t.Helper()
	dealt := map[uint32][][]byte{}
	for _, dealer := range []uint32{2, 3} {
		bids := p[dealer].bids(p)
		opening, err := p[dealer].member().Open(bids)
		require.NoError(x.t, err)
		rest, err := p[dealer].member().Deal(bids, x.kids)
		require.NoError(x.t, err)
		dealt[dealer] = append([][]byte{opening}, rest...)
	}
	for place := uint32(1); place <= 3; place++ {
		for _, dealer := range []uint32{2, 3} {
			if dealer != place {
				p[place].takes(dealt[dealer]...)
			}
		}
	}
	accepted := x.accepts(p)
	x.hears(p, accepted)
	stood := map[uint32][][]byte{}
	for place := uint32(1); place <= 3; place++ {
		records, err := p[place].member().Stand()
		require.NoError(x.t, err)
		require.Len(x.t, records, len(accepted[place]), "that the re-dealing stands, and a record for each set of dealings")
		stood[place] = records
	}
	for place := uint32(1); place <= 3; place++ {
		for from, records := range stood {
			if from == place {
				continue
			}
			for _, raw := range records {
				require.NoError(x.t, p[place].member().InForce(raw))
			}
		}
	}
	return accepted
}

// The two custodians that stay replace the one that is lost by their own
// acts: each asks the others for a key, opens the re-dealing by their
// offers, and deals its share of each generation — kept with what it dealt
// itself, and on the log, before it leaves. The members take what is dealt,
// the re-dealing comes to stand, and any two of the new shares give each
// key.
func TestDeal_TheCustodiansThatStayReplaceTheOneThatIsLost(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	bids := map[uint32][]Bid{2: p[2].bids(p), 3: p[3].bids(p)}
	openings, dealt := map[uint32][]byte{}, map[uint32][]byte{}
	for _, dealer := range []uint32{2, 3} {
		x.clock.Step(time.Minute)
		at := x.clock.Now()
		raw, err := p[dealer].member().Open(bids[dealer])
		require.NoError(t, err)
		d, err := statement.ReadDealing(raw)
		require.NoError(t, err)
		require.Equal(t, dealer, d.Place)
		require.Equal(t, x.r.ID(), d.Redealing.ID())
		require.Empty(t, d.Generations)
		require.Len(t, d.Offers, 2)
		require.Equal(t, at, d.At)
		// Kept as it leaves, and on the log.
		said := p[dealer].said(kept.Dealing)
		require.Len(t, said, 1)
		require.Equal(t, raw, said[0].Raw)
		require.Equal(t, dealer, said[0].Place)
		opened := DealtPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: dealer, Redealing: x.r.ID(), Act: ActOpened,
			Dealing: statement.Digest(raw), Generations: []DealtGeneration{}, DealtAt: at}
		require.Equal(t, []DealtPayload{opened}, p[dealer].dealer())
		// Opened again, later, after a restart and by other offers: the same
		// opening, once.
		x.clock.Step(time.Second)
		again, err := p[dealer].member().Open(p[dealer].bids(p))
		require.NoError(t, err)
		require.Equal(t, raw, again)
		require.Len(t, p[dealer].log, 1)
		require.Len(t, p[dealer].said(kept.Dealing), 1)
		openings[dealer] = raw

		// It deals both generations, named out of their order and one of
		// them twice: each once, oldest first.
		x.clock.Step(time.Minute)
		at = x.clock.Now()
		got, err := p[dealer].member().Deal(bids[dealer], []string{x.kids[1], x.kids[0], x.kids[1]})
		require.NoError(t, err)
		require.Len(t, got, 1)
		d, err = statement.ReadDealing(got[0])
		require.NoError(t, err)
		require.Equal(t, dealer, d.Place)
		require.Equal(t, at, d.At)
		require.Len(t, d.Generations, 2)
		want := DealtPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: dealer, Redealing: x.r.ID(), Act: ActDealt,
			Dealing: statement.Digest(got[0]), DealtAt: at}
		for g, gen := range d.Generations {
			require.Equal(t, x.kids[g], gen.KeyID)
			require.Equal(t, x.old[g].ID(), gen.Sharing)
			require.Len(t, gen.Fresh, 1, "a threshold of two")
			require.Len(t, gen.SubShares, 2)
			want.Generations = append(want.Generations, DealtGeneration{Generation: uint64(4 + g), KeyID: x.kids[g], Sharing: x.old[g].ID(),
				Fresh: keyshare.Dealing{Dealer: dealer, Fresh: gen.Fresh}.ID()})
		}
		// Kept with the sub-shares it dealt itself, and on the log.
		require.Len(t, p[dealer].said(kept.Dealing), 2)
		own, err := p[dealer].member().Kept.Own(statement.Digest(got[0]))
		require.NoError(t, err)
		require.Len(t, own, 2)
		for g, keyID := range x.kids {
			require.Equal(t, [2]uint32{dealer, dealer}, [2]uint32{own[keyID].Dealer, own[keyID].Index})
			require.NoError(t, keyshare.Dealing{Dealer: dealer, Fresh: d.Generations[g].Fresh}.Check(x.old[g], own[keyID]))
		}
		require.Equal(t, []DealtPayload{opened, want}, p[dealer].dealer())
		// Dealt again: nothing is dealt twice — and with nothing left to deal
		// no offer is asked for.
		x.clock.Step(time.Second)
		none, err := p[dealer].member().Deal(bids[dealer], x.kids)
		require.NoError(t, err)
		require.Empty(t, none)
		none, err = p[dealer].member().Deal(nil, x.kids)
		require.NoError(t, err)
		require.Empty(t, none)
		require.Len(t, p[dealer].log, 2)
		require.Len(t, p[dealer].said(kept.Dealing), 2)
		// What it has to send, again when it was sent before: its opening
		// first.
		all, err := p[dealer].member().Dealings()
		require.NoError(t, err)
		require.Equal(t, [][]byte{raw, got[0]}, all)
		require.Len(t, p[dealer].log, 2)
		dealt[dealer] = got[0]
	}
	// Every member takes what the others dealt: it is its dealer's, the
	// envelope for it opens with the key it offered, and every sub-share
	// checks.
	for place := uint32(1); place <= 3; place++ {
		for _, dealer := range []uint32{2, 3} {
			if dealer != place {
				p[place].takes(openings[dealer], dealt[dealer])
			}
		}
	}
	accepted := x.accepts(p)
	x.hears(p, accepted)
	for place := uint32(1); place <= 3; place++ {
		require.Len(t, accepted[place], 2)
		records, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Len(t, records, 2, "that the re-dealing stands, and its generations")
		require.Len(t, p[place].held(), 2)
	}
	generations := accepted1(t, accepted[1][1])
	require.Len(t, generations.Generations, 2)
	for g := range x.kids {
		require.Equal(t, x.old[g][0], generations.Generations[g].Commitments[0], "the new sharing is of the same key")
		x.gives(p, g, generations.Generations[g].Commitments)
	}
	// The machine that came in has nothing to send as a dealer.
	nothing, err := p[1].member().Dealings()
	require.NoError(t, err)
	require.Empty(t, nothing)
}

// A custodian deals as many generations as a re-dealing deals anew
// (statement.MaxGenerations), named in whatever order: the oldest first, in
// as few dealings as hold them — one here —; the members take it, and every
// generation comes in force. A member holds a key for each envelope of the
// dealer's — its opening and each of those generations, kept.MaxOffersOf —,
// and makes none for one more (finding A1-5): what a dealer asks for past
// what a re-dealing deals is not what the protocol has in that place. A
// dealing is split by its bytes beside its generations (TestPlan), and a
// dealer's generations come in more dealings than one as the offers of
// their keys come (TestTurn_TheMachinesGiveEachOtherParcelsUntilTheReDealingStands).
func TestDeal_TheMostGenerationsARedealingDealsAnew(t *testing.T) {
	x := newRig(t)
	x.more(statement.MaxGenerations - 2)
	require.Len(t, x.kids, statement.MaxGenerations)
	p := x.parties()
	for _, dealer := range []uint32{2, 3} {
		bids := p[dealer].bids(p)
		_, err := p[dealer].member().Open(bids)
		require.NoError(t, err)
		// Named newest first: dealt oldest first all the same.
		named := make([]string, len(x.kids))
		for i, keyID := range x.kids {
			named[len(x.kids)-1-i] = keyID
		}
		got, err := p[dealer].member().Deal(bids, named)
		require.NoError(t, err)
		require.Len(t, got, 1)
		d, err := statement.ReadDealing(got[0])
		require.NoError(t, err)
		require.Len(t, d.Generations, statement.MaxGenerations)
		require.Equal(t, x.kids[0], d.Generations[0].KeyID)
		require.Equal(t, x.kids[len(x.kids)-1], d.Generations[len(x.kids)-1].KeyID)
		require.Len(t, p[dealer].dealer(), 2, "the opening and the dealing")
		all, err := p[dealer].member().Dealings()
		require.NoError(t, err)
		require.Len(t, all, 2)
		require.Equal(t, got, all[1:])
		for place := uint32(1); place <= 3; place++ {
			if place == dealer {
				continue
			}
			p[place].takes(all...)
			live, err := p[place].member().Kept.LiveOffers()
			require.NoError(t, err)
			held := 0
			for _, l := range live {
				if l.Dealer == dealer {
					held++
				}
			}
			require.Equal(t, kept.MaxOffersOf, held, "member %d holds a key for each envelope of dealer %d", place, dealer)
			// One generation more is past what a re-dealing deals: no key is
			// made for it.
			past := bundle.NewKeyID("sha256:"+strings.Repeat("ab", 32), uint64(4+len(x.kids)), make([]byte, 32))
			_, err = p[place].member().Offer(x.asks(dealer, place, x.r, past))
			require.ErrorContains(t, err, "none is made for "+past, "member %d", place)
		}
	}
	accepted := x.accepts(p)
	x.hears(p, accepted)
	sharings := map[string]keyshare.Commitments{}
	for place := uint32(1); place <= 3; place++ {
		require.Len(t, accepted[place], 2, "of the openings, and of the dealings")
		records, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Len(t, records, 2)
		require.Len(t, p[place].held(), len(x.kids))
	}
	for _, raw := range accepted[1] {
		for _, g := range accepted1(t, raw).Generations {
			sharings[g.KeyID] = g.Commitments
		}
	}
	require.Len(t, sharings, len(x.kids))
	for _, g := range []int{0, statement.MaxGenerations / 2, len(x.kids) - 1} {
		x.gives(p, g, sharings[x.kids[g]])
	}
}

// A dealing has room for so many generations and so many bytes of them,
// beside what every dealing of its dealer carries (besides). Each
// generation counts as what it carries, its offers among it. The
// generations keep their order, and one that fits no dealing is said so.
func TestPlan_ADealingHasRoomForSoMuch(t *testing.T) {
	gen := func(bytes int) statement.GenerationDealing {
		return statement.GenerationDealing{KeyID: "k", Sharing: "s", Fresh: [][]byte{make([]byte, bytes)}}
	}
	size := func(g statement.GenerationDealing) int {
		body, err := json.Marshal(g)
		require.NoError(t, err)
		return len(body) + 1
	}
	of := func(n int, g statement.GenerationDealing) []statement.GenerationDealing {
		out := make([]statement.GenerationDealing, n)
		for i := range out {
			out[i] = g
		}
		return out
	}
	beside := 100 << 10
	room := statement.MaxDealingBytes - beside - roomLeft
	small, big := gen(64), gen(1<<20)
	// As many of the big ones as the room takes whole.
	fit := room / size(big)
	require.Greater(t, fit, 1)
	require.Less(t, fit, statement.MaxGenerations)

	got, err := plan(nil, beside)
	require.NoError(t, err)
	require.Empty(t, got, "nothing to deal, and no dealing")

	got, err = plan(of(statement.MaxGenerations, small), beside)
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, statement.MaxGenerations}}, got)

	got, err = plan(of(2*statement.MaxGenerations+1, small), beside)
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, statement.MaxGenerations}, {statement.MaxGenerations, 2 * statement.MaxGenerations}, {2 * statement.MaxGenerations, 2*statement.MaxGenerations + 1}}, got)

	got, err = plan(of(2*fit+1, big), beside)
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, fit}, {fit, 2 * fit}, {2 * fit, 2*fit + 1}}, got)

	// More beside the generations leaves less room.
	got, err = plan(of(fit, big), beside+size(big))
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, fit - 1}, {fit - 1, fit}}, got)

	// One that is as large as the room is a dealing by itself; one byte
	// more fits none.
	pad := room - size(gen(0))
	exact := gen(pad / 4 * 3)
	for size(exact) < room {
		exact.KeyID += "k"
	}
	require.Equal(t, room, size(exact))
	got, err = plan([]statement.GenerationDealing{small, exact, small}, beside)
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, 1}, {1, 2}, {2, 3}}, got)
	exact.KeyID += "k"
	_, err = plan([]statement.GenerationDealing{small, exact}, beside)
	require.ErrorContains(t, err, "has room for")
}

// Who deals, and when. The machine that comes in holds no share and deals
// nothing. A custodian asks the other members and no one else; it deals
// only in a re-dealing it has opened, each generation by an offer of every
// other member for that generation, a share that is its own, of a key it
// has the record of. Of what it cannot do nothing is kept, and nothing is
// on the log.
func TestDeal_WhoDealsAndWhen(t *testing.T) {
	x := newRig(t)
	p := x.parties()

	// The machine that comes in.
	in := p[1].member()
	_, err := in.Ask(2, "", x.number())
	require.ErrorContains(t, err, "does not deal in this re-dealing")
	_, err = in.Bid(nil, nil)
	require.ErrorContains(t, err, "does not deal in this re-dealing")
	_, err = in.Open(nil)
	require.ErrorContains(t, err, "does not deal in this re-dealing")
	_, err = in.Deal(nil, x.kids)
	require.ErrorContains(t, err, "does not deal in this re-dealing")

	// Whom it asks.
	for _, to := range []uint32{0, 2, 4} {
		var err error
		require.NotPanics(t, func() { _, err = p[2].member().Ask(to, "", x.number()) }, "place %d", to)
		require.ErrorContains(t, err, "no other member of this re-dealing's new set", "place %d", to)
	}
	_, err = p[2].member().Ask(1, "", []byte("short"))
	require.Error(t, err, "a number of the size a question's number has")

	// Before it has opened.
	bids := p[2].bids(p)
	_, err = p[2].member().Deal(bids, x.kids)
	require.ErrorIs(t, err, ErrUnopened)

	// An offer of every other member, each one that this machine took.
	_, err = p[2].member().Open(bids[:1])
	require.ErrorContains(t, err, "no offer of the member in place 3")
	_, err = p[2].member().Open(append([]Bid{{}}, bids...))
	require.ErrorContains(t, err, "a bid that this machine did not take")
	require.Empty(t, p[2].said(kept.Dealing))
	require.Empty(t, p[2].log)
	_, err = p[2].member().Open(bids)
	require.NoError(t, err)
	// Each generation is dealt by the offers of its own key, one of each
	// other member (finding A1-5): with none of the member in place 1 for
	// any generation nothing is dealt, and each generation says so.
	without := func(place uint32, keyIDs ...string) []Bid {
		var out []Bid
		for _, b := range bids {
			if b.Place() != place || !slices.Contains(keyIDs, b.KeyID()) {
				out = append(out, b)
			}
		}
		return out
	}
	unoffered := p[2].copy()
	_, err = unoffered.member().Deal(without(1, x.kids...), x.kids)
	for _, keyID := range x.kids {
		require.ErrorContains(t, err, "no offer of the member in place 1 for "+keyID)
	}
	require.Len(t, unoffered.said(kept.Dealing), 1, "the opening, and nothing more")
	// The offers of one generation that have not come hold back that
	// generation alone: the other is dealt, by the offers of its own key
	// and with them.
	halfway := p[2].copy()
	dealtNow, err := halfway.member().Deal(without(1, x.kids[1]), x.kids)
	require.ErrorContains(t, err, "no offer of the member in place 1 for "+x.kids[1])
	require.NotContains(t, err.Error(), x.kids[0])
	require.Len(t, dealtNow, 1)
	early, err := statement.ReadDealing(dealtNow[0])
	require.NoError(t, err)
	require.Len(t, early.Generations, 1)
	require.Equal(t, x.kids[0], early.Generations[0].KeyID)
	carried := early.Generations[0].Offers
	require.Len(t, carried, 2, "one of each other member")
	for _, b := range bids {
		has := slices.ContainsFunc(carried, func(raw []byte) bool { return bytes.Equal(raw, b.raw) })
		require.Equal(t, b.KeyID() == x.kids[0], has, "the offer of place %d for %q", b.Place(), b.KeyID())
		if b.KeyID() == x.kids[0] {
			o, _, ok := early.Offer(b.Place(), x.kids[0])
			require.True(t, ok, "the offer of place %d for %s", b.Place(), x.kids[0])
			require.Equal(t, x.kids[0], o.KeyID)
		}
	}
	require.Len(t, halfway.said(kept.Dealing), 2, "the opening, and the dealing of the generation of which every offer came")

	// What it deals.
	cannot := func(want string, change func(*party), keyIDs ...string) {
		t.Helper()
		q := p[2].copy()
		change(q)
		_, err := q.member().Deal(bids, keyIDs)
		require.ErrorContains(t, err, want)
		require.Len(t, q.said(kept.Dealing), 1, "the opening, and nothing more")
		require.Empty(t, q.log)
	}
	cannot("names no genome key", func(*party) {}, x.kids[0], "generation-5")
	cannot(ErrNotYet.Error(), func(q *party) {
		q.sharing = func(string) (keyshare.Commitments, bool) { return nil, false }
	}, x.kids...)
	cannot("the share is sealed to another host", func(q *party) {
		q.holds = func(string, string) (keyshare.Share, error) {
			return keyshare.Share{}, errors.New("the share is sealed to another host")
		}
	}, x.kids...)
	cannot("is of place 3, and this machine's place is 2", func(q *party) {
		q.holds = func(string, string) (keyshare.Share, error) { return x.shares[0][3], nil }
	}, x.kids[0])
	// What it is given as its share of the sharing dealt anew, and is none of
	// it: nothing of it is dealt.
	cannot("what this machine keeps as its share of "+x.kids[0]+" in the sharing "+x.old[0].ID()[:12]+": keyshare: the share with index 2 does not check", func(q *party) {
		q.holds = func(string, string) (keyshare.Share, error) { return x.shares[1][2], nil }
	}, x.kids[0])
	// It is asked for its share by the genome key and by the sharing dealt
	// anew: what the sentinel dealt, of a generation its opening does not
	// name.
	var asked [][2]string
	asks := p[2].copy()
	asks.holds = func(keyID, sharing string) (keyshare.Share, error) {
		asked = append(asked, [2]string{keyID, sharing})
		return keyshare.Share{}, errors.New("asked, and not given")
	}
	_, err = asks.member().Deal(bids, x.kids)
	require.ErrorContains(t, err, "asked, and not given")
	require.Equal(t, [][2]string{{x.kids[0], x.sealed[x.kids[0]].ID()}, {x.kids[1], x.sealed[x.kids[1]].ID()}}, asked)
	// What cannot be dealt now is said, generation by generation, and the
	// rest is dealt all the same: the record of the second generation has
	// not come, and the first is dealt.
	behind := p[2].copy()
	behind.sharing = func(keyID string) (keyshare.Commitments, bool) { return x.old[0], keyID == x.kids[0] }
	some, err := behind.member().Deal(bids, x.kids)
	require.ErrorIs(t, err, ErrNotYet)
	require.ErrorContains(t, err, x.kids[1])
	require.NotContains(t, err.Error(), x.kids[0])
	require.Len(t, some, 1)
	only, err := statement.ReadDealing(some[0])
	require.NoError(t, err)
	require.Len(t, only.Generations, 1)
	require.Equal(t, x.kids[0], only.Generations[0].KeyID)
	require.Len(t, behind.said(kept.Dealing), 2, "the opening, and the dealing of the generation it could deal")
	// A generation the sentinel dealt to the set this re-dealing leaves, as
	// that set — by this re-dealing under its policy, or as the own set of
	// the policy after it —, is none of its own: nothing of it is dealt,
	// nothing of it is left for later, and the other generation is dealt.
	for what, as := range map[string]Sealed{
		"by this re-dealing":           {To: x.r.To, InForce: x.r.ID(), PolicySerial: x.r.PolicySerial},
		"as the next policy's own set": {To: x.r.To, PolicySerial: x.r.PolicySerial + 1},
	} {
		left := p[2].copy()
		left.dealtTo = map[string]Sealed{x.kids[1]: as}
		ours, err := left.member().Deal(bids, x.kids)
		require.NoError(t, err, what)
		require.Len(t, ours, 1, what)
		first, err := statement.ReadDealing(ours[0])
		require.NoError(t, err, what)
		require.Len(t, first.Generations, 1, what)
		require.Equal(t, x.kids[0], first.Generations[0].KeyID, what)
		// Started again it holds no offer, and asks for none: nothing of its
		// own is left to deal.
		none, err := left.member().Deal(nil, x.kids)
		require.NoError(t, err, what)
		require.Empty(t, none, what)
		require.Len(t, left.said(kept.Dealing), 2, "the opening, and the dealing of the generation of its own: %s", what)
	}
	// A generation the sentinel dealt to another set, or to these machines
	// but not as the set this re-dealing leaves, is none of that, whatever it
	// has in common with it: what the rules have of it goes. So of the set
	// this re-dealing deals anew; of a set with the same machine in every
	// place but the last, by this re-dealing; and of these machines in these
	// places before this re-dealing, under its policy — a re-dealing may have
	// put another sharing in force for them since.
	unlike := slices.Clone(x.r.To)
	unlike[len(unlike)-1].ID = "another machine"
	for what, other := range map[string]Sealed{
		"the set this re-dealing deals anew":                       {To: x.r.From, PolicySerial: x.r.PolicySerial},
		"a set unlike it in its last place":                        {To: unlike, InForce: x.r.ID(), PolicySerial: x.r.PolicySerial},
		"these machines, before this re-dealing, under its policy": {To: x.r.To, PolicySerial: x.r.PolicySerial},
	} {
		elsewhere := p[2].copy()
		elsewhere.dealtTo = map[string]Sealed{x.kids[1]: other}
		both, err := elsewhere.member().Deal(bids, x.kids)
		require.NoError(t, err, what)
		var generations []string
		for _, raw := range both {
			d, err := statement.ReadDealing(raw)
			require.NoError(t, err)
			for _, g := range d.Generations {
				generations = append(generations, g.KeyID)
			}
		}
		require.Equal(t, x.kids, generations, what)
	}
	// And so with a share that is none of the sharing dealt anew: it is said
	// each time, the other generation is dealt, and nothing is held against
	// anybody.
	apart := p[2].copy()
	apart.holds = func(string, string) (keyshare.Share, error) { return x.shares[1][2], nil }
	rest, err := apart.member().Deal(bids, x.kids)
	require.ErrorContains(t, err, "what this machine keeps as its share of "+x.kids[0])
	require.Len(t, rest, 1, "the second generation, of which the share is what it holds")
	again, err := apart.member().Deal(bids, x.kids)
	require.ErrorContains(t, err, "what this machine keeps as its share of "+x.kids[0])
	require.Empty(t, again)
	require.Empty(t, apart.said(kept.Refused))
	// So with a share that is not read, and with one of another place: the
	// other generation is dealt.
	for name, c := range map[string]struct {
		first func() (keyshare.Share, error)
		says  string
	}{
		"a share that does not open": {func() (keyshare.Share, error) {
			return keyshare.Share{}, errors.New("the share is sealed to another host")
		}, "the share is sealed to another host"},
		"a share of another place": {func() (keyshare.Share, error) { return x.shares[0][3], nil }, "is of place 3, and this machine's place is 2"},
	} {
		q := p[2].copy()
		q.holds = func(keyID, _ string) (keyshare.Share, error) {
			if keyID == x.kids[0] {
				return c.first()
			}
			return x.shares[1][2], nil
		}
		got, err := q.member().Deal(bids, x.kids)
		require.ErrorContains(t, err, c.says, name)
		require.Len(t, got, 1, name)
	}
	// What its opening says it holds is read when it opens: unread, the
	// re-dealing is not opened.
	p[3].names = func() ([]statement.Holding, error) { return nil, errors.New("the keeper is not read") }
	_, err = p[3].member().Open(p[3].bids(p))
	require.ErrorContains(t, err, "the keeper is not read")
	require.Empty(t, p[3].said(kept.Dealing))
	require.Empty(t, p[3].log)
	// A machine that deals has what it deals with.
	for name, without := range map[string]func(*Member){
		"its shares":           func(m *Member) { m.Held = nil },
		"the record":           func(m *Member) { m.Sharing = nil },
		"a source of the draw": func(m *Member) { m.Rand = nil },
	} {
		m := p[2].member()
		without(&m)
		var err error
		require.NotPanics(t, func() { _, err = m.Deal(bids, x.kids) }, name)
		require.ErrorContains(t, err, "a machine that deals has", name)
	}
	// A source that gives nothing: nothing is dealt, and nothing kept.
	m := p[2].member()
	m.Rand = bytes.NewReader(nil)
	_, err = m.Deal(bids, x.kids)
	require.ErrorContains(t, err, "deal the share of")
	// The signing key refuses: nothing is kept, and the generation is dealt
	// when it signs again.
	p[2].mute = true
	_, err = p[2].member().Deal(bids, x.kids)
	require.ErrorContains(t, err, "the key does not sign")
	require.Len(t, p[2].said(kept.Dealing), 1)
	require.Len(t, p[2].log, 1)
	p[2].mute = false
	got, err := p[2].member().Deal(bids, x.kids)
	require.NoError(t, err)
	require.Len(t, got, 1)
}

// What a dealer still asks each other member for (Wants): the key of its
// opening while it has not opened, and a key for each generation it still
// deals, oldest first — one for each envelope (finding A1-5) —; none for
// what it dealt, nor for a generation the sentinel dealt to the set this
// re-dealing leaves, as that set. The machine that comes in asks for
// nothing, and a name that is no genome key's is said.
func TestWants_AKeyForEachEnvelopeStillToDeal(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	newestFirst := []string{x.kids[1], x.kids[0]}
	wants, err := p[2].member().Wants(newestFirst)
	require.NoError(t, err)
	require.Equal(t, []string{"", x.kids[0], x.kids[1]}, wants)
	bids := p[2].bids(p)
	_, err = p[2].member().Open(bids)
	require.NoError(t, err)
	wants, err = p[2].member().Wants(newestFirst)
	require.NoError(t, err)
	require.Equal(t, x.kids, wants, "opened: a key for each generation")
	left := p[2].copy()
	left.dealtTo = map[string]Sealed{x.kids[1]: {To: x.r.To, InForce: x.r.ID(), PolicySerial: x.r.PolicySerial}}
	wants, err = left.member().Wants(x.kids)
	require.NoError(t, err)
	require.Equal(t, x.kids[:1], wants, "of a generation the set holds already, no key")
	dealt, err := p[2].member().Deal(bids, x.kids[:1])
	require.NoError(t, err)
	require.Len(t, dealt, 1)
	wants, err = p[2].member().Wants(x.kids)
	require.NoError(t, err)
	require.Equal(t, x.kids[1:], wants, "the generation dealt asks no key more")
	_, err = p[2].member().Deal(bids, x.kids)
	require.NoError(t, err)
	wants, err = p[2].member().Wants(x.kids)
	require.NoError(t, err)
	require.Empty(t, wants)
	_, err = p[3].member().Wants([]string{x.kids[0], "no genome key"})
	require.ErrorContains(t, err, `"no genome key" names no genome key`)
	_, err = p[1].member().Wants(x.kids)
	require.ErrorContains(t, err, "does not deal in this re-dealing")
}

// An offer is the answer to a question this machine signed: of the member
// that question was to, to that number, in this re-dealing. The answer to
// another question — of this machine's own, earlier; of another custodian;
// in another re-dealing — is not taken, nor is the offer of another member
// than the one asked.
func TestBid_AnOfferAnswersAQuestionOfThisMachinesOwn(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	question, offer := p[2].asked(p, 1, "")
	b, err := p[2].member().Bid(question, offer)
	require.NoError(t, err)
	require.Equal(t, uint32(1), b.Place())

	// Asked again: the member answers with the key it holds for this dealer,
	// and each answer is to its own question only.
	later, again := p[2].asked(p, 1, "")
	require.False(t, bytes.Equal(question, later))
	_, err = p[2].member().Bid(later, again)
	require.NoError(t, err)
	_, err = p[2].member().Bid(later, offer)
	require.ErrorContains(t, err, "number")
	_, err = p[2].member().Bid(question, again)
	require.ErrorContains(t, err, "number")

	// The offer of another member than the one asked.
	_, other := p[2].asked(p, 3, "")
	_, err = p[2].member().Bid(question, other)
	require.Error(t, err)

	// A question of another custodian, with the answer to it.
	theirs, toThem := p[3].asked(p, 1, "")
	_, err = p[2].member().Bid(theirs, toThem)
	require.ErrorContains(t, err, "the question is of custodian-3 in place 3")

	// A question this machine did not sign as it is: one byte of it changed.
	changed := bytes.Replace(question, []byte(`"place":2`), []byte(`"place":3`), 1)
	require.False(t, bytes.Equal(question, changed))
	_, err = p[2].member().Bid(changed, offer)
	require.Error(t, err)
	_, err = p[2].member().Bid([]byte("{"), offer)
	require.Error(t, err)

	// An offer that is no statement of the member's: its signature broken.
	var o map[string]any
	require.NoError(t, json.Unmarshal(offer, &o))
	o["signature"] = "AAAA" + o["signature"].(string)[4:]
	forged, err := json.Marshal(o)
	require.NoError(t, err)
	_, err = p[2].member().Bid(question, forged)
	require.Error(t, err)

	// A question of this machine's about something else.
	d, m := x.machines[2], x.machines[1]
	here, err := statement.SignQuestion(statement.Question{PolicySerial: serial, PolicySHA256: x.policy, From: d.id, SigningKey: statement.KeyDigest(d.key.Public()), Place: 2,
		To: m.id, About: statement.AboutHere, Number: x.number(), At: start}, d.key.Public(), d.key.Sign)
	require.NoError(t, err)
	raw, err := statement.EncodeQuestion(here)
	require.NoError(t, err)
	_, err = p[2].member().Bid(raw, offer)
	require.ErrorContains(t, err, "asked for no offer in this re-dealing")

	// A question, and its answer, in another re-dealing of the set.
	y, q := x.second(p)
	elsewhere, there := q[2].asked(q, 1, "")
	_, err = q[2].member().Bid(elsewhere, there)
	require.NoError(t, err)
	_, err = p[2].member().Bid(elsewhere, there)
	require.ErrorContains(t, err, "asked for no offer in this re-dealing")
	require.NotEqual(t, x.r.ID(), y.r.ID())

	// A member this machine knows nothing of.
	blind := p[2].member()
	blind.Machines = nil
	_, err = blind.Bid(question, offer)
	require.ErrorContains(t, err, "knows no other member")

	// Of two offers of one member the later counts.
	q3, o3 := p[2].asked(p, 3, "")
	b3, err := p[2].member().Bid(q3, o3)
	require.NoError(t, err)
	b1, err := p[2].member().Bid(later, again)
	require.NoError(t, err)
	// An offer for a generation is a bid for that generation alone: it is
	// not one for the opening (finding A1-5).
	qg, og := p[2].asked(p, 1, x.kids[0])
	bg, err := p[2].member().Bid(qg, og)
	require.NoError(t, err)
	require.Equal(t, x.kids[0], bg.KeyID())
	opening, err := p[2].member().Open([]Bid{b, b3, b1, bg})
	require.NoError(t, err)
	dealing, err := statement.ReadDealing(opening)
	require.NoError(t, err)
	require.Equal(t, [][]byte{again, o3}, dealing.Offers)

	// The member's offer to the number of the question, for the key of
	// another generation than the one it asked for.
	asked, err := statement.ParseQuestion(qg, statement.QuestionCheck{PolicySerial: serial, PolicySHA256: x.policy, To: m.id, From: d.id, Place: 2, Key: d.key.Public()})
	require.NoError(t, err)
	asked.KeyID = x.kids[1]
	key, err := p[1].member().Kept.Offer(2, x.kids[1], p[1].member().Suite)
	require.NoError(t, err)
	misdirected, err := x.machines[1].maker().AnswerOffer(asked, key, start)
	require.NoError(t, err)
	_, err = p[2].member().Bid(qg, misdirected)
	require.ErrorContains(t, err, "is for the key of another generation")
}

// A dealer with a fault on its record of the re-dealing asks nothing, opens
// nothing and deals nothing; nor does one for which another re-dealing of
// the set stands.
func TestDeal_AFaultOrAnotherReDealingStopsTheDealer(t *testing.T) {
	t.Run("a fault", func(t *testing.T) {
		x := newRig(t)
		p := x.parties()
		bids := p[2].bids(p)
		_, err := p[2].member().Open(bids)
		require.NoError(t, err)
		// The other custodian deals it a sub-share that does not open.
		p[3].spoil = func(gens []statement.GenerationDealing) {
			gens[0].SubShares[1].Ciphertext[0] ^= 1
		}
		out, err := p[2].member().Dealt(p[3].deal(p, 0))
		require.NoError(t, err)
		require.NotNil(t, out.Accusation)
		logged := len(p[2].log)

		_, err = p[2].member().Ask(1, "", x.number())
		require.ErrorIs(t, err, ErrStopped)
		_, err = p[2].member().Open(bids)
		require.ErrorIs(t, err, ErrStopped)
		_, err = p[2].member().Deal(bids, x.kids)
		require.ErrorIs(t, err, ErrStopped)
		require.Len(t, p[2].said(kept.Dealing), 1, "its opening, and nothing more")
		require.Len(t, p[2].log, logged)
		// What it dealt before is its to send still.
		all, err := p[2].member().Dealings()
		require.NoError(t, err)
		require.Len(t, all, 1)
	})
	t.Run("another re-dealing stands", func(t *testing.T) {
		x := newRig(t)
		p := x.parties()
		y, q := x.second(p)
		// It opens the first, and has bids to deal in it by.
		bids := p[2].bids(p)
		_, err := p[2].member().Open(bids)
		require.NoError(t, err)
		// The second comes to stand for it.
		y.replaced(q)
		_, err = p[2].member().Ask(1, "", x.number())
		require.ErrorIs(t, err, ErrElsewhere)
		_, err = p[2].member().Deal(bids, x.kids)
		require.ErrorIs(t, err, ErrElsewhere)
		require.Len(t, p[2].said(kept.Dealing), 1)
		// The other custodian, which has not opened the first, opens it no
		// more.
		_, err = p[3].member().Open(nil)
		require.ErrorIs(t, err, ErrElsewhere)
		require.Empty(t, p[3].said(kept.Dealing))
	})
}

// A restart falls between the keeping of a dealing and its record on the
// log: the dealing is this machine's, kept with what it dealt itself, and
// is not made a second time. Dealings finishes the record, once.
func TestDeal_ARestartFallsBetween(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	bids := p[2].bids(p)

	p[2].refuses = audit_event.KindKeySharesRedealt
	_, err := p[2].member().Open(bids)
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Len(t, p[2].said(kept.Dealing), 1, "kept before the log is asked")
	require.Empty(t, p[2].log)
	opening := p[2].said(kept.Dealing)[0].Raw
	// It deals in what it has opened, though the opening is not on the log
	// yet; the log refuses that record too.
	_, err = p[2].member().Deal(bids, x.kids[:1])
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Len(t, p[2].said(kept.Dealing), 2)
	require.Empty(t, p[2].log)

	// Opened again, with a log that takes records: the opening it keeps,
	// and its record — which it is not handed without.
	p[2].refuses = ""
	reopened := p[2].copy()
	got, err := reopened.member().Open(nil)
	require.NoError(t, err)
	require.Equal(t, opening, got)
	require.Len(t, reopened.dealer(), 1)
	require.Equal(t, ActOpened, reopened.dealer()[0].Act)
	require.Equal(t, statement.Digest(opening), reopened.dealer()[0].Dealing)

	all, err := p[2].member().Dealings()
	require.NoError(t, err)
	require.Len(t, all, 2)
	require.Equal(t, opening, all[0])
	records := p[2].dealer()
	require.Len(t, records, 2)
	require.Equal(t, [2]string{ActOpened, ActDealt}, [2]string{records[0].Act, records[1].Act})
	require.Equal(t, [2]string{statement.Digest(all[0]), statement.Digest(all[1])}, [2]string{records[0].Dealing, records[1].Dealing})
	// Nothing twice: not the opening, not the generation that is dealt, not
	// a record.
	again, err := p[2].member().Open(bids)
	require.NoError(t, err)
	require.Equal(t, opening, again)
	rest, err := p[2].member().Deal(bids, x.kids)
	require.NoError(t, err)
	require.Len(t, rest, 1, "the generation that was not dealt before")
	d, err := statement.ReadDealing(rest[0])
	require.NoError(t, err)
	require.Len(t, d.Generations, 1)
	require.Equal(t, x.kids[1], d.Generations[0].KeyID)
	all, err = p[2].member().Dealings()
	require.NoError(t, err)
	require.Len(t, all, 3)
	require.Len(t, p[2].dealer(), 3)
	require.Len(t, p[2].log, 3)

	// While the log takes no record, what is kept is not handed out as on
	// the log.
	p[2].refuses = audit_event.KindKeySharesRedealt
	r := p[2].copy()
	r.refuses = audit_event.KindKeySharesRedealt
	_, err = r.member().Dealings()
	require.ErrorContains(t, err, "the audit log does not take the record")
	p[2].refuses = ""

	// A dealing it keeps as its own and that is none of its own stops it:
	// another machine's, and what reads as no dealing at all.
	theirs := p[3].deal(p)
	for want, planted := range map[string][]byte{
		"keeps as its own is another machine's":                      theirs,
		"a dealing this machine keeps as its own: statement: decode": []byte(strings.Repeat("x", 10)),
	} {
		q := p[2].copy()
		_, err = q.member().Kept.Put(kept.Dealing, 2, planted)
		require.NoError(t, err)
		_, err = q.member().Dealings()
		require.ErrorContains(t, err, want)
		_, err = q.member().Deal(bids, x.kids)
		require.ErrorContains(t, err, want)
		_, err = q.member().Open(bids)
		require.ErrorContains(t, err, want)
		require.Empty(t, q.log)
	}
}

// The signing key refuses, or the store takes nothing: no dealing is made,
// nothing is on the log, and the machine opens and deals when they serve
// again.
func TestDeal_TheKeyDoesNotSignOrTheStoreTakesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where the mode of a directory forbids it")
	}
	x := newRig(t)
	p := x.parties()
	bids := p[2].bids(p)
	dir := filepath.Join(p[2].dir, x.r.ID())
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	refused := func(act func() error, want string, kept_, logged int) {
		t.Helper()
		require.ErrorContains(t, act(), want)
		require.Len(t, p[2].said(kept.Dealing), kept_)
		require.Len(t, p[2].log, logged)
	}
	open := func() error { _, err := p[2].member().Open(bids); return err }
	deal := func() error { _, err := p[2].member().Deal(bids, x.kids); return err }

	p[2].mute = true
	_, err := p[2].member().Ask(1, "", x.number())
	require.ErrorContains(t, err, "the key does not sign")
	refused(open, "the key does not sign", 0, 0)
	p[2].mute = false
	require.NoError(t, os.Chmod(dir, 0o500))
	refused(open, "keep a dealing of this machine's own", 0, 0)
	require.NoError(t, os.Chmod(dir, 0o700))
	require.NoError(t, open())

	require.NoError(t, os.Chmod(dir, 0o500))
	refused(deal, "keep a dealing of this machine's own", 1, 1)
	require.NoError(t, os.Chmod(dir, 0o700))
	require.NoError(t, deal())
	require.Len(t, p[2].said(kept.Dealing), 2)
	require.Len(t, p[2].log, 2)
}

// The rules a dealer is held to are of the set: with a re-dealing of
// another set among those it keeps, it asks nothing, opens nothing and
// deals nothing. Another re-dealing of the set, to the same machine of the
// reserve into another place, holds it to nothing while it has accepted
// the openings of neither: of the two it accepts the openings of one side
// (internal/vault/redeal, the rule of one side).
func TestDeal_TheReDealingsOfOneSet(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	bids := map[uint32][]Bid{2: p[2].bids(p), 3: p[3].bids(p)}
	_, err := p[3].member().Open(bids[3])
	require.NoError(t, err)
	other := x.r
	other.From = []statement.Seat{{Place: 1, ID: "custodian-9"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(t, other.Validate())
	twin := x.r
	twin.To = []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "reserve-1"}}
	require.NoError(t, twin.Validate())
	// One that has not opened, and one that has.
	for _, place := range []uint32{2, 3} {
		q := p[place].copy()
		q.knows = []statement.Redealing{other}
		_, err := q.member().Ask(1, "", x.number())
		require.ErrorContains(t, err, "is of another set than this one")
		_, err = q.member().Open(bids[place])
		require.ErrorContains(t, err, "is of another set than this one")
		_, err = q.member().Deal(bids[place], x.kids)
		require.ErrorContains(t, err, "is of another set than this one")
		require.Empty(t, q.log)

		q = p[place].copy()
		q.knows = []statement.Redealing{twin}
		_, err = q.member().Ask(1, "", x.number())
		require.NoError(t, err, "a question beside another re-dealing of the set to the same machine")
		_, err = q.member().Open(bids[place])
		require.NoError(t, err, "an opening beside another re-dealing of the set to the same machine")
		_, err = q.member().Deal(bids[place], x.kids)
		require.NoError(t, err, "a dealing beside another re-dealing of the set to the same machine")
		require.NotEmpty(t, q.said(kept.Dealing))
	}
}

// apart has the machines of the rig carry the replacement out by their own
// acts as far as their acceptances, each generation dealt in a dealing of
// its own, so that each has a certificate of its own: the custodians that
// stay open and deal, every member takes what the others dealt — but for
// what skip keeps from it, by dealer, member and the generation's order —,
// joins and accepts, and the re-dealing comes to stand for all three. The
// acceptances of the generations are given to nobody yet: it returns them,
// by member and genome key.
func (x *rig) apart(p map[uint32]*party, skip func(dealer, member uint32, g int) bool) map[uint32]map[string][]byte {
	t := x.t
	t.Helper()
	var dealers []uint32
	for _, s := range x.r.Dealers() {
		dealers = append(dealers, s.Place)
	}
	bids, openings := map[uint32][]Bid{}, map[uint32][]byte{}
	for _, dealer := range dealers {
		bids[dealer] = p[dealer].bids(p)
		opening, err := p[dealer].member().Open(bids[dealer])
		require.NoError(t, err)
		openings[dealer] = opening
	}
	for place := uint32(1); place <= 3; place++ {
		for _, dealer := range dealers {
			if dealer != place {
				p[place].takes(openings[dealer])
			}
		}
	}
	for g, keyID := range x.kids {
		for _, dealer := range dealers {
			dealt, err := p[dealer].member().Deal(bids[dealer], []string{keyID})
			require.NoError(t, err)
			require.Len(t, dealt, 1)
			for place := uint32(1); place <= 3; place++ {
				if place != dealer && (skip == nil || !skip(dealer, place, g)) {
					p[place].takes(dealt[0])
				}
			}
		}
	}
	// The holders that deal join first; the machine that comes in accepts
	// the openings once it has taken their acceptances of them
	// (internal/vault/redeal: it accepts last).
	accepted, agreed := map[uint32]map[string][]byte{}, map[uint32][]byte{}
	order := slices.Clone(dealers)
	for place := uint32(1); place <= 3; place++ {
		if !slices.Contains(dealers, place) {
			order = append(order, place)
		}
	}
	for _, place := range order {
		if !slices.Contains(dealers, place) {
			for _, dealer := range dealers {
				require.NoError(t, p[place].member().Accepted(agreed[dealer]))
			}
		}
		got, err := p[place].member().Join()
		require.NoError(t, err)
		accepted[place] = map[string][]byte{}
		for _, raw := range got {
			a := accepted1(t, raw)
			if len(a.Generations) == 0 {
				agreed[place] = raw
				continue
			}
			require.Len(t, a.Generations, 1, "each generation in a dealing of its own")
			accepted[place][a.Generations[0].KeyID] = raw
		}
	}
	for place := uint32(1); place <= 3; place++ {
		for from, raw := range agreed {
			if from != place {
				require.NoError(t, p[place].member().Accepted(raw))
			}
		}
	}
	stood := map[uint32][]byte{}
	for place := uint32(1); place <= 3; place++ {
		records, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Len(t, records, 1, "that the re-dealing stands, and no generation yet")
		stood[place] = records[0]
	}
	for place := uint32(1); place <= 3; place++ {
		for from, raw := range stood {
			if from != place {
				require.NoError(t, p[place].member().InForce(raw))
			}
		}
	}
	return accepted
}

// certified gives the members named the acceptances of a generation by the
// others, and has each do with them what it may.
func (x *rig) certified(p map[uint32]*party, accepted map[uint32]map[string][]byte, keyID string, to ...uint32) {
	x.t.Helper()
	for _, place := range to {
		for from := uint32(1); from <= 3; from++ {
			if raw, said := accepted[from][keyID]; said && from != place {
				require.NoError(x.t, p[place].member().Accepted(raw))
			}
		}
		_, err := p[place].member().Stand()
		require.NoError(x.t, err)
	}
}

// unblamed holds that nobody is shown wrong on any machine's record of the
// re-dealing: nothing kept apart, no accusation, no fault on a log.
func (x *rig) unblamed(p map[uint32]*party) {
	x.t.Helper()
	for place := uint32(1); place <= 3; place++ {
		require.Empty(x.t, p[place].said(kept.Refused), "machine %d", place)
		require.Empty(x.t, p[place].said(kept.Accusation), "machine %d", place)
		for _, e := range p[place].log {
			require.NotEqual(x.t, audit_event.KindCustodyFault, e.Kind, "machine %d", place)
		}
	}
}

// dealtFrom is the sharing the machine's log has it deal a generation anew
// from in the rig's re-dealing: none, when it dealt nothing of it there.
func (p *party) dealtFrom(keyID string) string {
	p.x.t.Helper()
	for _, d := range p.dealer() {
		if d.Redealing != p.x.r.ID() {
			continue
		}
		for _, g := range d.Generations {
			if g.KeyID == keyID {
				return g.Sharing
			}
		}
	}
	return ""
}

// A custodian is lost when every member of the set has signed that it holds
// its share of the new sharing of a generation — and the word of all has
// reached one of the two that remain and not the other, or neither, or
// both. A share that a machine has joined and checked is its share of that
// sharing, in force for it or not: each of the two names in its opening
// every sharing it holds a share of, the generation is dealt anew from the
// newest that both hold, and when the second replacement has put it in
// force all three machines hold it. What the first replacement would have
// put in force for a custodian its word had not reached, it puts in force
// no more.
func TestDeal_ASharingIsDealtAnewByThoseWhoHoldAShareOfItInForceOrNot(t *testing.T) {
	for name, reached := range map[string][]uint32{
		"the word of all reached every member":                         {1, 2, 3},
		"it reached the machine that came in, and not the custodian":   {1, 2},
		"it reached the custodian, and not the machine that came in":   {2, 3},
		"it reached the custodian that is lost, and neither that stay": {2},
		"it reached nobody: the custodian was lost with its word":      nil,
	} {
		// Under the race detector, which finds nothing in one goroutine, two
		// of the five.
		if raceDetector && len(reached) != 2 {
			continue
		}
		x := newRig(t)
		p := x.parties()
		accepted := x.apart(p, nil)
		x.certified(p, accepted, x.kids[0], 1, 2, 3)
		x.certified(p, accepted, x.kids[1], reached...)
		for place := uint32(1); place <= 3; place++ {
			require.Equal(t, slices.Contains(reached, place), p[place].inForce(x.kids[1]), "%s: machine %d", name, place)
		}
		_, made, err := p[3].member().Kept.Share(x.kids[1])
		require.NoError(t, err, name)
		sealed := x.sealed[x.kids[1]]
		require.Equal(t, sealed[0], made[0], name)

		// Custodian 2 is lost, and the second machine of the reserve comes in.
		y, q := x.after(p, 2, 2)
		// The machine that came in first holds each generation by what the
		// first replacement made, and by nothing else. The custodian holds the
		// second by what the sentinel dealt as well, until the new sharing is
		// in force for it.
		one, err := q[1].member().Holds()
		require.NoError(t, err, name)
		require.Equal(t, []statement.Holding{holding(y.kids[0], y.old[0]), holding(y.kids[1], made)}, one, name)
		three, err := q[3].member().Holds()
		require.NoError(t, err, name)
		want := []statement.Holding{holding(y.kids[0], y.old[0]), holding(y.kids[1], made)}
		if !slices.Contains(reached, 3) {
			want = []statement.Holding{holding(y.kids[0], y.old[0]), holding(y.kids[1], sealed), holding(y.kids[1], made)}
		}
		require.Equal(t, want, three, name)

		w := y.wire(q, 31, 0, 0)
		for rounds := 0; !w.done(); rounds++ {
			require.Less(t, rounds, 30, "%s: the second replacement did not come to stand with every generation in force", name)
			y.clock.Step(time.Second)
			for place, out := range w.round() {
				require.False(t, out.Stopped || out.Elsewhere, "%s: machine %d", name, place)
			}
		}
		for g, keyID := range y.kids {
			// Both dealers dealt the generation anew from the sharing the first
			// replacement made.
			for _, dealer := range []uint32{1, 3} {
				require.Equal(t, y.old[g].ID(), q[dealer].dealtFrom(keyID), "%s: machine %d deals %s", name, dealer, keyID)
			}
			_, in, err := q[1].member().Kept.Share(keyID)
			require.NoError(t, err, name)
			require.Equal(t, x.sealed[keyID][0], in[0], "%s: the same key", name)
			require.NotEqual(t, y.old[g].ID(), in.ID(), name)
			y.gives(q, g, in)
		}
		require.Equal(t, made.ID(), y.old[1].ID(), name)
		y.unblamed(q)
		// What a custodian that stayed kept of the second generation in the
		// first replacement is destroyed, in force there or not.
		for _, place := range []uint32{1, 3} {
			_, _, err := q[place].member().Earlier[0].Share(y.kids[1])
			require.ErrorIs(t, err, kept.ErrShareDestroyed, "%s: machine %d", name, place)
		}
		// The word of all, of the first replacement, reaches at last whom it
		// had not reached: nothing comes in force by it any more.
		before := len(p[3].stood()) + len(p[1].stood())
		x.certified(p, accepted, x.kids[1], 1, 3)
		require.Equal(t, before, len(p[3].stood())+len(p[1].stood()), name)
		for _, place := range []uint32{1, 3} {
			for _, s := range p[place].stood() {
				if s.Redealing != x.r.ID() || slices.Contains(reached, place) {
					continue
				}
				for _, g := range s.Generations {
					require.NotEqual(t, x.kids[1], g.KeyID, "%s: machine %d", name, place)
				}
			}
		}
	}
}

// The moments of a replacement at which something else may reach a member,
// as phased has them: before the dealers open it; after every member has
// their openings; after the generations are dealt and taken; after every
// member has the acceptances of the others; and after the re-dealing stands
// with what it could put in force.
const (
	beforeItOpens = iota
	onceOpened
	onceDealt
	onceAccepted
	onceInForce
	phases
)

// phased has the machines of the rig carry the replacement out by their own
// acts, one kind of act after another, and calls between at each of the
// moments above: the dealers open, every member takes the openings, the
// dealers deal, every member takes the dealings, joins and accepts, takes
// the acceptances of the others, has the re-dealing stand and puts in force
// what it may, and takes the others' records of that. What a dealer cannot
// deal it says, and the rest goes on.
func (x *rig) phased(p map[uint32]*party, between func(phase int)) {
	t := x.t
	t.Helper()
	var dealers []uint32
	for _, s := range x.r.Dealers() {
		dealers = append(dealers, s.Place)
	}
	everyone := func(give func(from, to uint32)) {
		for to := uint32(1); to <= 3; to++ {
			for from := uint32(1); from <= 3; from++ {
				if from != to {
					give(from, to)
				}
			}
		}
	}
	between(beforeItOpens)
	bids, openings := map[uint32][]Bid{}, map[uint32][]byte{}
	for _, dealer := range dealers {
		bids[dealer] = p[dealer].bids(p)
		opening, err := p[dealer].member().Open(bids[dealer])
		require.NoError(t, err)
		openings[dealer] = opening
	}
	everyone(func(from, to uint32) {
		if raw, opened := openings[from]; opened {
			p[to].takes(raw)
		}
	})
	between(onceOpened)
	dealt := map[uint32][][]byte{}
	for _, dealer := range dealers {
		made, err := p[dealer].member().Deal(bids[dealer], x.kids)
		require.NoError(t, err)
		dealt[dealer] = made
	}
	everyone(func(from, to uint32) { p[to].takes(dealt[from]...) })
	between(onceDealt)
	// The dealers join first; the machine that comes in accepts the openings
	// once it has taken their acceptances of them (internal/vault/redeal: it
	// accepts last).
	accepted := map[uint32][][]byte{}
	order := slices.Clone(dealers)
	for place := uint32(1); place <= 3; place++ {
		if !slices.Contains(dealers, place) {
			order = append(order, place)
		}
	}
	for _, place := range order {
		if !slices.Contains(dealers, place) {
			for _, dealer := range dealers {
				for _, raw := range accepted[dealer] {
					if len(accepted1(t, raw).Generations) == 0 {
						require.NoError(t, p[place].member().Accepted(raw))
					}
				}
			}
		}
		got, err := p[place].member().Join()
		require.NoError(t, err)
		accepted[place] = got
	}
	everyone(func(from, to uint32) {
		for _, raw := range accepted[from] {
			require.NoError(t, p[to].member().Accepted(raw))
		}
	})
	between(onceAccepted)
	stood := map[uint32][][]byte{}
	for place := uint32(1); place <= 3; place++ {
		records, err := p[place].member().Stand()
		require.NoError(t, err)
		stood[place] = records
	}
	everyone(func(from, to uint32) {
		for _, raw := range stood[from] {
			require.NoError(t, p[to].member().InForce(raw))
		}
	})
	between(onceInForce)
}

// The certificate of a generation's new sharing, of the first replacement,
// reaches each of the two custodians that remain at a moment of its own:
// before the second replacement is opened, at any moment while it is
// carried out, after it, or never. Every one of those orders comes to the
// same: both have joined their share of the sharing the first replacement
// made, both name it, the generation is dealt anew from it and is in force
// for all three machines by the second replacement, any two of whose shares
// give the key; nobody is shown wrong; what was kept of the first
// replacement is destroyed; and the first replacement puts nothing in force
// once the second has.
func TestDeal_WheneverTheCertificateOfTheReplacementBeforeReachesTheTwoThatRemain(t *testing.T) {
	const never = phases
	when := []string{"before it opens", "once opened", "once dealt", "once accepted", "once in force", "never"}
	for one := beforeItOpens; one <= never; one++ {
		for three := beforeItOpens; three <= never; three++ {
			// Under the race detector, which finds nothing in one goroutine,
			// the orders in which it reaches both at one moment.
			if raceDetector && one != three {
				continue
			}
			name := fmt.Sprintf("it reaches the machine that came in %s, and the custodian %s", when[one], when[three])
			x := newRig(t)
			p := x.parties()
			accepted := x.apart(p, nil)
			x.certified(p, accepted, x.kids[0], 1, 2, 3)
			// Custodian 2 has the word of all, and is lost with it or without
			// having passed it on: either way the two that remain have each
			// the acceptances of the three, or have not.
			x.certified(p, accepted, x.kids[1], 2)
			_, made, err := p[3].member().Kept.Share(x.kids[1])
			require.NoError(t, err, name)
			y, q := x.after(p, 2, 2)
			y.phased(q, func(phase int) {
				for place, at := range map[uint32]int{1: one, 3: three} {
					if at != phase {
						continue
					}
					x.certified(p, accepted, x.kids[1], place)
					// Until the second replacement has it in force, the first
					// puts it in force for whom its certificate reaches.
					require.Equal(t, phase != onceInForce, func() bool {
						for _, s := range p[place].stood() {
							for _, g := range s.Generations {
								if s.Redealing == x.r.ID() && g.KeyID == x.kids[1] {
									return true
								}
							}
						}
						return false
					}(), "%s: machine %d, at the moment its certificate came", name, place)
				}
			})
			for g, keyID := range y.kids {
				for _, dealer := range []uint32{1, 3} {
					require.Equal(t, y.old[g].ID(), q[dealer].dealtFrom(keyID), "%s: machine %d deals %s", name, dealer, keyID)
				}
				_, in, err := q[1].member().Kept.Share(keyID)
				require.NoError(t, err, name)
				require.Equal(t, x.sealed[keyID][0], in[0], "%s: the same key", name)
				y.gives(q, g, in)
				for place := uint32(1); place <= 3; place++ {
					by := ""
					for _, s := range q[place].stood() {
						for _, sg := range s.Generations {
							if sg.KeyID == keyID {
								by = s.Redealing
							}
						}
					}
					require.Equal(t, y.r.ID(), by, "%s: machine %d holds %s in force by the second replacement", name, place, keyID)
				}
			}
			require.Equal(t, made.ID(), y.old[1].ID(), name)
			y.unblamed(q)
			for _, place := range []uint32{1, 3} {
				_, _, err := q[place].member().Earlier[0].Share(y.kids[1])
				require.ErrorIs(t, err, kept.ErrShareDestroyed, "%s: machine %d", name, place)
			}
		}
	}
}

// One of the two custodians that remain never joined its share of the new
// sharing of a generation: the dealing of the custodian that is lost did
// not reach it. That is two custodians lost before every member held its
// share, which no replacement mends. The two hold no sharing of that
// generation in common, it is not dealt anew, and each keeps what it holds
// of it; nobody is at fault, and the replacement stands with the generation
// they both hold.
func TestDeal_AGenerationOfWhichTheDealersHoldNoSharingInCommonStaysWhereItIs(t *testing.T) {
	for name, without := range map[string]uint32{
		"the machine that came in did not join": 1,
		"the custodian did not join":            3,
	} {
		// Under the race detector, which finds nothing in one goroutine, one
		// of the two.
		if raceDetector && without != 1 {
			continue
		}
		x := newRig(t)
		p := x.parties()
		// The dealing of custodian 2 of the second generation reaches the
		// other of the two, and not this one.
		accepted := x.apart(p, func(dealer, member uint32, g int) bool { return dealer == 2 && member == without && g == 1 })
		x.certified(p, accepted, x.kids[0], 1, 2, 3)
		_, _, err := p[without].member().Kept.Share(x.kids[1])
		require.ErrorIs(t, err, kept.ErrNoShare, name)
		with := 4 - without
		_, made, err := p[with].member().Kept.Share(x.kids[1])
		require.NoError(t, err, name)
		sealed := x.sealed[x.kids[1]]

		y, q := x.after(p, 2, 2)
		w := y.wire(q, 32, 0, 0)
		later := map[uint32]string{}
		for rounds := 0; rounds < 12; rounds++ {
			y.clock.Step(time.Second)
			for place, out := range w.round() {
				require.False(t, out.Stopped || out.Elsewhere, "%s: machine %d", name, place)
				later[place] = fmt.Sprint(out.Later)
			}
		}
		// The first generation is in force by the second replacement for all
		// three, and the second for none.
		for place := uint32(1); place <= 3; place++ {
			var inForce []string
			for _, s := range q[place].stood() {
				if s.Redealing != y.r.ID() {
					continue
				}
				for _, g := range s.Generations {
					inForce = append(inForce, g.KeyID)
				}
			}
			require.Equal(t, []string{y.kids[0]}, inForce, "%s: machine %d", name, place)
			_, _, err := q[place].member().Kept.Share(y.kids[1])
			require.ErrorIs(t, err, kept.ErrNoShare, "%s: machine %d", name, place)
		}
		_, in, err := q[2].member().Kept.Share(y.kids[0])
		require.NoError(t, err, name)
		y.gives(q, 0, in)
		y.unblamed(q)
		if without == 1 {
			// The machine that came in names nothing of the generation, and has
			// no share of what the sentinel dealt to deal. The custodian holds
			// what the sentinel dealt and what it joined; the one they could
			// hold in common is the sentinel's, and it deals that.
			require.Contains(t, later[1], "this machine's share of "+y.kids[1]+" in the sharing "+sealed.ID()[:12])
			require.Empty(t, q[1].dealtFrom(y.kids[1]), name)
			require.Equal(t, sealed.ID(), q[3].dealtFrom(y.kids[1]), name)
		} else {
			// The machine that came in holds the generation by what it joined,
			// and the custodian by what the sentinel dealt: no sharing in
			// common, and it says so each round.
			require.Contains(t, later[1], ErrNotHere.Error())
			require.Contains(t, later[1], "its dealers hold no share of one sharing of "+y.kids[1]+" in common")
			require.Empty(t, q[1].dealtFrom(y.kids[1]), name)
			require.Equal(t, sealed.ID(), q[3].dealtFrom(y.kids[1]), name)
		}
		// Each keeps what it held of it: nothing is destroyed for a generation
		// that is not dealt anew.
		_, still, err := q[with].member().Earlier[0].Share(y.kids[1])
		require.NoError(t, err, name)
		require.Equal(t, made.ID(), still.ID(), name)
	}
}
