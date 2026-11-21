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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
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
// key, and that member answer: the question as it went, and the offer as it
// came.
func (p *party) asked(others map[uint32]*party, place uint32) (question, offer []byte) {
	x := p.x
	x.t.Helper()
	question, err := p.member().Ask(place, x.number())
	require.NoError(x.t, err)
	d, m := x.machines[p.place], x.machines[place]
	q, err := statement.ParseQuestion(question, statement.QuestionCheck{PolicySerial: serial, PolicySHA256: x.policy, To: m.id, From: d.id, Place: p.place, Key: d.key.Public()})
	require.NoError(x.t, err)
	offer, err = others[place].member().Offer(q)
	require.NoError(x.t, err)
	return question, offer
}

// bids are the offers of every other member as the custodian in this place
// took them, each the answer to a question of its own.
func (p *party) bids(others map[uint32]*party) []Bid {
	p.x.t.Helper()
	var out []Bid
	for place := uint32(1); place <= 3; place++ {
		if place == p.place {
			continue
		}
		question, offer := p.asked(others, place)
		b, err := p.member().Bid(question, offer)
		require.NoError(p.x.t, err)
		require.Equal(p.x.t, place, b.Place())
		out = append(out, b)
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

// A custodian with more generations than a dealing names deals them in
// several, the oldest first; the members take each, and every generation
// comes in force.
func TestDeal_ManyGenerationsAreDealtInSeveralDealings(t *testing.T) {
	x := newRig(t)
	x.more(statement.MaxGenerations + 4)
	require.Len(t, x.kids, statement.MaxGenerations+6)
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
		require.Len(t, got, 2)
		first, err := statement.ReadDealing(got[0])
		require.NoError(t, err)
		second, err := statement.ReadDealing(got[1])
		require.NoError(t, err)
		require.Len(t, first.Generations, statement.MaxGenerations)
		require.Len(t, second.Generations, 6)
		require.Equal(t, x.kids[0], first.Generations[0].KeyID)
		require.Equal(t, x.kids[statement.MaxGenerations], second.Generations[0].KeyID)
		require.Len(t, p[dealer].dealer(), 3, "the opening and two dealings")
		all, err := p[dealer].member().Dealings()
		require.NoError(t, err)
		require.Len(t, all, 3)
		require.Equal(t, got, all[1:], "in the order of their generations")
		for place := uint32(1); place <= 3; place++ {
			if place != dealer {
				p[place].takes(all...)
			}
		}
	}
	accepted := x.accepts(p)
	x.hears(p, accepted)
	sharings := map[string]keyshare.Commitments{}
	for place := uint32(1); place <= 3; place++ {
		require.Len(t, accepted[place], 3, "of the openings, and of each of the two sets of dealings")
		records, err := p[place].member().Stand()
		require.NoError(t, err)
		require.Len(t, records, 3)
		require.Len(t, p[place].held(), len(x.kids))
	}
	for _, raw := range accepted[1] {
		for _, g := range accepted1(t, raw).Generations {
			sharings[g.KeyID] = g.Commitments
		}
	}
	require.Len(t, sharings, len(x.kids))
	for _, g := range []int{0, statement.MaxGenerations - 1, statement.MaxGenerations, len(x.kids) - 1} {
		x.gives(p, g, sharings[x.kids[g]])
	}
}

// A dealing has room for so many generations and so many bytes of them,
// beside what every dealing of its dealer carries — which the opening
// shows. The generations keep their order, and one that fits no dealing is
// said so.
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
	opening := make([]byte, 100<<10)
	room := statement.MaxDealingBytes - len(opening) - roomLeft
	small, big := gen(64), gen(1<<20)
	// As many of the big ones as the room takes whole.
	fit := room / size(big)
	require.Greater(t, fit, 1)
	require.Less(t, fit, statement.MaxGenerations)

	got, err := plan(nil, opening)
	require.NoError(t, err)
	require.Empty(t, got, "nothing to deal, and no dealing")

	got, err = plan(of(statement.MaxGenerations, small), opening)
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, statement.MaxGenerations}}, got)

	got, err = plan(of(2*statement.MaxGenerations+1, small), opening)
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, statement.MaxGenerations}, {statement.MaxGenerations, 2 * statement.MaxGenerations}, {2 * statement.MaxGenerations, 2*statement.MaxGenerations + 1}}, got)

	got, err = plan(of(2*fit+1, big), opening)
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, fit}, {fit, 2 * fit}, {2 * fit, 2*fit + 1}}, got)

	// A larger opening leaves less room.
	got, err = plan(of(fit, big), make([]byte, len(opening)+size(big)))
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
	got, err = plan([]statement.GenerationDealing{small, exact, small}, opening)
	require.NoError(t, err)
	require.Equal(t, [][2]int{{0, 1}, {1, 2}, {2, 3}}, got)
	exact.KeyID += "k"
	_, err = plan([]statement.GenerationDealing{small, exact}, opening)
	require.ErrorContains(t, err, "has room for")
}

// Who deals, and when. The machine that comes in holds no share and deals
// nothing. A custodian asks the other members and no one else; it deals
// only in a re-dealing it has opened, by an offer of every other member, a
// share that is its own, of a key it has the record of. Of what it cannot
// do nothing is kept, and nothing is on the log.
func TestDeal_WhoDealsAndWhen(t *testing.T) {
	x := newRig(t)
	p := x.parties()

	// The machine that comes in.
	in := p[1].member()
	_, err := in.Ask(2, x.number())
	require.ErrorContains(t, err, "does not deal in this re-dealing")
	_, err = in.Bid(nil, nil)
	require.ErrorContains(t, err, "does not deal in this re-dealing")
	_, err = in.Open(nil)
	require.ErrorContains(t, err, "does not deal in this re-dealing")
	_, err = in.Deal(nil, x.kids)
	require.ErrorContains(t, err, "does not deal in this re-dealing")

	// Whom it asks.
	for _, to := range []uint32{0, 2, 4} {
		_, err := p[2].member().Ask(to, x.number())
		require.ErrorContains(t, err, "no other member of this re-dealing's new set", "place %d", to)
	}
	_, err = p[2].member().Ask(1, []byte("short"))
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
	_, err = p[2].member().Deal(bids[1:], x.kids)
	require.ErrorContains(t, err, "no offer of the member in place 1")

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
		q.holds = func(string) (keyshare.Share, error) {
			return keyshare.Share{}, errors.New("the share is sealed to another host")
		}
	}, x.kids...)
	cannot("is of place 3, and this machine's place is 2", func(q *party) {
		q.holds = func(string) (keyshare.Share, error) { return x.shares[0][3], nil }
	}, x.kids[0])
	// A share that is none of the sharing dealt anew: the generation is not
	// this machine's to deal here.
	cannot("this machine holds "+x.kids[0]+" by another sharing than "+x.old[0].ID()[:12], func(q *party) {
		q.holds = func(string) (keyshare.Share, error) { return x.shares[1][2], nil }
	}, x.kids[0])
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
	// And one that is not dealt anew here is not dealt later either: it is
	// said each time, and nothing is held against anybody.
	apart := p[2].copy()
	apart.holds = func(string) (keyshare.Share, error) { return x.shares[1][2], nil }
	rest, err := apart.member().Deal(bids, x.kids)
	require.ErrorIs(t, err, ErrNotHere)
	require.Len(t, rest, 1, "the second generation, of which the share is what it holds")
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
		q.holds = func(keyID string) (keyshare.Share, error) {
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
		_, err := m.Deal(bids, x.kids)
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

// An offer is the answer to a question this machine signed: of the member
// that question was to, to that number, in this re-dealing. The answer to
// another question — of this machine's own, earlier; of another custodian;
// in another re-dealing — is not taken, nor is the offer of another member
// than the one asked.
func TestBid_AnOfferAnswersAQuestionOfThisMachinesOwn(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	question, offer := p[2].asked(p, 1)
	b, err := p[2].member().Bid(question, offer)
	require.NoError(t, err)
	require.Equal(t, uint32(1), b.Place())

	// Asked again: the member answers with the key it holds for this dealer,
	// and each answer is to its own question only.
	later, again := p[2].asked(p, 1)
	require.False(t, bytes.Equal(question, later))
	_, err = p[2].member().Bid(later, again)
	require.NoError(t, err)
	_, err = p[2].member().Bid(later, offer)
	require.ErrorContains(t, err, "number")
	_, err = p[2].member().Bid(question, again)
	require.ErrorContains(t, err, "number")

	// The offer of another member than the one asked.
	_, other := p[2].asked(p, 3)
	_, err = p[2].member().Bid(question, other)
	require.Error(t, err)

	// A question of another custodian, with the answer to it.
	theirs, toThem := p[3].asked(p, 1)
	_, err = p[2].member().Bid(theirs, toThem)
	require.ErrorContains(t, err, "the question is of custodian-3 in place 3")

	// A question this machine did not sign as it is: one byte of it changed.
	changed := bytes.Replace(question, []byte(`"place": 2`), []byte(`"place": 3`), 1)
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
	elsewhere, there := q[2].asked(q, 1)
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
	q3, o3 := p[2].asked(p, 3)
	b3, err := p[2].member().Bid(q3, o3)
	require.NoError(t, err)
	b1, err := p[2].member().Bid(later, again)
	require.NoError(t, err)
	opening, err := p[2].member().Open([]Bid{b, b3, b1})
	require.NoError(t, err)
	dealing, err := statement.ReadDealing(opening)
	require.NoError(t, err)
	require.Equal(t, [][]byte{again, o3}, dealing.Offers)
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
		p[3].spoil = func(gens []statement.GenerationDealing, _ map[uint32]escrow.PublicKey) {
			gens[0].SubShares[1].Ciphertext[0] ^= 1
		}
		out, err := p[2].member().Dealt(p[3].deal(p, 0))
		require.NoError(t, err)
		require.NotNil(t, out.Accusation)
		logged := len(p[2].log)

		_, err = p[2].member().Ask(1, x.number())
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
		_, err = p[2].member().Ask(1, x.number())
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
	_, err := p[2].member().Ask(1, x.number())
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
// another set among those it keeps, or two of one rank, it asks nothing,
// opens nothing and deals nothing.
func TestDeal_TheReDealingsOfOneSet(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	bids := p[2].bids(p)
	_, err := p[3].member().Open(p[3].bids(p))
	require.NoError(t, err)
	other := x.r
	other.From = []statement.Seat{{Place: 1, ID: "custodian-9"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(t, other.Validate())
	twin := x.r
	twin.To = []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "reserve-1"}}
	require.NoError(t, twin.Validate())
	for want, known := range map[string]statement.Redealing{
		"is of another set than this one":          other,
		"two re-dealings of rank 1 under policy 7": twin,
	} {
		// One that has not opened, and one that has.
		for _, place := range []uint32{2, 3} {
			q := p[place].copy()
			q.knows = []statement.Redealing{known}
			_, err := q.member().Ask(1, x.number())
			require.ErrorContains(t, err, want)
			_, err = q.member().Open(bids)
			require.ErrorContains(t, err, want)
			_, err = q.member().Deal(bids, x.kids)
			require.ErrorContains(t, err, want)
			require.Empty(t, q.log)
		}
	}
}

// A second replacement, of the set the first left. A sharing that the
// first made comes in force for one custodian before another: here
// custodian 3 holds the second generation by the sentinel's sharing still,
// and the machine in place 1 by the sharing the first replacement made.
// Each says in its opening what it holds. The first generation, which both
// hold by one sharing, is dealt anew from it and comes in force. The second
// they do not hold alike: it is not dealt anew here, each keeps the share it
// holds, and nobody is at fault — whatever either of them dealt of it.
func TestDeal_AGenerationTheDealersDoNotHoldAlikeStaysWhereItIs(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.replaced(p)
	y, q := x.after(p, 2, 2)
	q[3].names = func() ([]statement.Holding, error) {
		return []statement.Holding{{KeyID: y.kids[0], Sharing: y.old[0].ID()}}, nil
	}
	q[3].holds = func(keyID string) (keyshare.Share, error) {
		if keyID == y.kids[1] {
			return x.shares[1][3], nil
		}
		return y.shares[0][3], nil
	}
	bids, openings := map[uint32][]Bid{}, map[uint32][]byte{}
	for _, dealer := range []uint32{1, 3} {
		var err error
		bids[dealer] = q[dealer].bids(q)
		openings[dealer], err = q[dealer].member().Open(bids[dealer])
		require.NoError(t, err)
	}
	for place := uint32(1); place <= 3; place++ {
		for _, dealer := range []uint32{1, 3} {
			if dealer != place {
				q[place].takes(openings[dealer])
			}
		}
	}

	// The machine in place 1 deals the first generation, and says of the
	// second that it is not dealt anew here.
	one, err := q[1].member().Deal(bids[1], y.kids)
	require.ErrorIs(t, err, ErrNotHere)
	require.ErrorContains(t, err, "the dealer in place 1 holds "+y.kids[1]+" by the sharing "+y.old[1].ID()[:12]+", and the dealer in place 3 does not")
	require.Len(t, one, 1)
	d, err := statement.ReadDealing(one[0])
	require.NoError(t, err)
	require.Len(t, d.Generations, 1)
	require.Equal(t, y.kids[0], d.Generations[0].KeyID)
	require.Equal(t, y.old[0].ID(), d.Generations[0].Sharing)
	// Again, and nothing is dealt twice: it says the same.
	again, err := q[1].member().Deal(bids[1], y.kids)
	require.ErrorIs(t, err, ErrNotHere)
	require.Empty(t, again)
	// Custodian 3 deals the first by the sharing the first replacement made,
	// and the second by the sentinel's: what it holds.
	three, err := q[3].member().Deal(bids[3], y.kids)
	require.NoError(t, err)
	require.Len(t, three, 1)
	d, err = statement.ReadDealing(three[0])
	require.NoError(t, err)
	require.Len(t, d.Generations, 2)
	require.Equal(t, y.old[0].ID(), d.Generations[0].Sharing)
	require.Equal(t, x.sealed[y.kids[1]].ID(), d.Generations[1].Sharing)

	// Every member takes what was dealt, accepts what every dealer dealt,
	// and has the re-dealing stand.
	q[1].takes(three...)
	q[3].takes(one...)
	q[2].takes(one...)
	q[2].takes(three...)
	y.hears(q, y.accepts(q))
	stood := map[uint32][][]byte{}
	for place := uint32(1); place <= 3; place++ {
		records, err := q[place].member().Stand()
		require.NoError(t, err)
		stood[place] = records
	}
	for place := uint32(1); place <= 3; place++ {
		for from, records := range stood {
			if from != place {
				for _, raw := range records {
					require.NoError(t, q[place].member().InForce(raw))
				}
			}
		}
	}
	for place := uint32(1); place <= 3; place++ {
		m := q[place].member()
		// The first generation is in force by this re-dealing, and the second
		// is not: of it this machine made no share here.
		var inForce []string
		for _, s := range q[place].stood() {
			if s.Redealing != y.r.ID() {
				continue
			}
			for _, g := range s.Generations {
				inForce = append(inForce, g.KeyID)
			}
		}
		require.Equal(t, []string{y.kids[0]}, inForce, "machine %d", place)
		_, _, err := m.Kept.Share(y.kids[1])
		require.ErrorIs(t, err, kept.ErrNoShare, "machine %d", place)
		// Nobody is shown wrong, and nothing is stopped.
		require.Empty(t, q[place].said(kept.Refused), "machine %d", place)
		require.Empty(t, q[place].said(kept.Accusation), "machine %d", place)
		for _, e := range q[place].log {
			require.NotEqual(t, audit_event.KindCustodyFault, e.Kind, "machine %d", place)
		}
		if place == 2 {
			continue
		}
		// A custodian that stayed has destroyed its share of the sharing the
		// first generation was dealt anew from, and keeps what it holds of
		// the second by the first replacement.
		_, _, err = m.Earlier[0].Share(y.kids[0])
		require.ErrorIs(t, err, kept.ErrShareDestroyed, "machine %d", place)
		_, cm, err := m.Earlier[0].Share(y.kids[1])
		require.NoError(t, err, "machine %d", place)
		require.Equal(t, y.old[1].ID(), cm.ID())
	}
}
