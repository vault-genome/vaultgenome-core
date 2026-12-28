// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
)

// A re-dealing whose shares are all gone for a machine is over for it
// (ADR 0042, decision 8, *Who comes in*: a member keeps the key it offered
// a dealer until the re-dealing is over for it): the later re-dealing of
// the set puts the one generation of the earlier in force for custodian 2,
// its share in the earlier goes, and so do the keys it offered the
// earlier's dealers — each on its log first, once. With them go the
// sub-shares sealed to them in the dealings it keeps, from which the
// share destroyed was to be made again. As first built the keys stayed for
// good (finding A4-2).
func TestStand_AReDealingWhoseSharesAllWentSpendsTheKeysOffered(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	x.opened(p, 0)
	y.opened(q, 0)
	first, second := x.accepts(p), y.accepts(q)
	x.hears(p, first)
	y.hears(q, second)
	// The keys custodian 2 offered dealer 3 in the earlier re-dealing: for
	// its opening, and for its dealing of generation 0.
	pub, err := p[2].member().Kept.Offer(3, "", kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	tag := escrow.KeyTag(pub)
	_, err = p[2].member().Kept.Offered(3, "", tag)
	require.NoError(t, err)
	gen, err := p[2].member().Kept.Offer(3, x.kids[0], kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	genTag := escrow.KeyTag(gen)
	require.NotEqual(t, tag, genTag, "a key for each envelope")
	for _, place := range []uint32{1, 2, 3} {
		r, err := p[place].member().Stand()
		require.NoError(t, err)
		for _, raw := range r {
			for _, other := range []uint32{1, 2, 3} {
				if other != place {
					_ = p[other].member().InForce(raw)
				}
			}
		}
	}
	x.clock.Step(time.Minute)
	_, err = q[2].member().Stand()
	require.NoError(t, err)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	_, err = p[2].member().Kept.Offered(3, "", tag)
	require.ErrorIs(t, err, kept.ErrSpent, "the key offered in a re-dealing that is over still opens")
	_, err = p[2].member().Kept.Offered(3, x.kids[0], genTag)
	require.ErrorIs(t, err, kept.ErrSpent, "the key of a generation offered in a re-dealing that is over still opens")
	var spent []SpentPayload
	for _, e := range q[2].log {
		var s SpentPayload
		if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &s) == nil && s.Act == ActSpent {
			spent = append(spent, s)
		}
	}
	require.NotEmpty(t, spent)
	ofDealer3 := map[string]string{}
	for _, s := range spent {
		require.Equal(t, x.r.ID(), s.Redealing)
		if s.Dealer == 3 {
			require.Equal(t, kept.WhyJoined, s.Why, "the key offered dealer 3, whose dealings custodian 2 took and joined")
			ofDealer3[s.KeyID] = s.Key
		}
	}
	require.Equal(t, map[string]string{"": tag, x.kids[0]: genTag}, ofDealer3, "each key on the log once, with the envelope it was for")
	// Settled again, nothing more goes on the log.
	before := len(q[2].log)
	_, err = q[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, q[2].log, before)
}

// The keys of a generation go with its share (finding A1-5; ADR 0042, "What
// it assumes"): the later re-dealing of the set puts generation 0 in force
// for custodian 2, and its share of it in the earlier goes — and so do the
// keys it offered dealer 3 there for generation 0, each on its log first,
// as joined. The earlier, whose share of generation 1 custodian 2 keeps,
// is not over for it: the keys of generation 1 and of the opening stay. As
// first built, with one key a dealer, the key stayed until the whole
// re-dealing was over, and with it the dealings kept could make the share
// destroyed again.
func TestStand_TheKeysOfAGenerationGoWithItsShare(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	x.opened(p, 0, 1)
	y.opened(q, 0)
	first, second := x.accepts(p), y.accepts(q)
	x.hears(p, first)
	y.hears(q, second)
	for _, place := range []uint32{1, 2, 3} {
		r, err := p[place].member().Stand()
		require.NoError(t, err)
		for _, raw := range r {
			for _, other := range []uint32{1, 2, 3} {
				if other != place {
					_ = p[other].member().InForce(raw)
				}
			}
		}
	}
	tags := map[string]string{}
	live, err := p[2].member().Kept.LiveOffers()
	require.NoError(t, err)
	for _, l := range live {
		if l.Dealer == 3 {
			tags[l.KeyID] = l.Tag
		}
	}
	require.Len(t, tags, 3, "the keys custodian 2 offered dealer 3: of its opening, and of the two generations")
	x.clock.Step(time.Minute)
	_, err = q[2].member().Stand()
	require.NoError(t, err)
	_, _, err = p[2].member().Kept.Share(x.kids[0])
	require.ErrorIs(t, err, kept.ErrShareDestroyed)
	_, _, err = p[2].member().Kept.Share(x.kids[1])
	require.NoError(t, err, "the share of generation 1 in the earlier stays")
	live, err = p[2].member().Kept.LiveOffers()
	require.NoError(t, err)
	still := map[string]string{}
	for _, l := range live {
		if l.Dealer == 3 {
			still[l.KeyID] = l.Tag
		}
	}
	require.Equal(t, map[string]string{"": tags[""], x.kids[1]: tags[x.kids[1]]}, still, "the keys of the opening and of generation 1")
	_, err = p[2].member().Kept.Offered(3, x.kids[0], tags[x.kids[0]])
	require.ErrorIs(t, err, kept.ErrSpent)
	spent, err := p[2].member().Kept.Spent(3)
	require.NoError(t, err)
	require.Len(t, spent, 1)
	require.Equal(t, [3]string{x.kids[0], tags[x.kids[0]], kept.WhyJoined}, [3]string{spent[0].KeyID, spent[0].Key, spent[0].Why})
	logged := 0
	for _, e := range p[2].log {
		var s SpentPayload
		if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &s) == nil && s.Act == ActSpent && s.Redealing == x.r.ID() {
			require.Equal(t, [3]any{uint32(3), x.kids[0], kept.WhyJoined}, [3]any{s.Dealer, s.KeyID, s.Why})
			logged++
		}
	}
	require.Equal(t, 1, logged, "on the log once")
	// Settled again, nothing more goes, and nothing more is on the log.
	before := len(p[2].log)
	_, err = q[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, p[2].log, before)
	again, err := p[2].member().Kept.LiveOffers()
	require.NoError(t, err)
	require.Equal(t, live, again)
}

// A key whose destruction is on the log already — a restart fell between
// the record and the destruction — is destroyed as of the record, and
// recorded once.
func TestSpendOffered_ARecordOnTheLogIsNotMadeTwice(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.opened(p, 0)
	first := x.accepts(p)
	x.hears(p, first)
	m := p[2].member()
	pub, err := m.Kept.Offer(3, "", kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	tag := escrow.KeyTag(pub)
	// The key of dealer 3's dealing of generation 0, of which nothing is on
	// the log yet.
	gen, err := m.Kept.Offer(3, x.kids[0], kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	genTag := escrow.KeyTag(gen)
	// And a key offered a place that dealt it nothing: over.
	none, err := m.Kept.Offer(1, "", kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	then := start.Add(-time.Hour)
	payload, err := json.Marshal(SpentPayload{PolicySerial: serial, PolicySHA256: x.policy, Act: ActSpent, Index: 2, Redealing: x.r.ID(), Dealer: 3, Key: tag, Why: kept.WhyJoined, SpentAt: then})
	require.NoError(t, err)
	p[2].log = append(p[2].log, entry{Kind: audit_event.KindKeySharesRedealt, Payload: payload})
	require.NoError(t, SpendOffered(m.Kept, m.Journal, 2, start))
	_, err = m.Kept.Offered(3, "", tag)
	require.ErrorIs(t, err, kept.ErrSpent)
	_, err = m.Kept.Offered(3, x.kids[0], genTag)
	require.ErrorIs(t, err, kept.ErrSpent)
	records := map[string][]SpentPayload{}
	for _, e := range p[2].log {
		var s SpentPayload
		if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &s) == nil && s.Act == ActSpent {
			records[s.Key] = append(records[s.Key], s)
		}
	}
	require.Len(t, records[tag], 1, "the destruction recorded twice")
	require.Len(t, records[genTag], 1, "the key of the generation, recorded once")
	g := records[genTag][0]
	require.Equal(t, [3]any{uint32(3), x.kids[0], kept.WhyJoined}, [3]any{g.Dealer, g.KeyID, g.Why}, "the record names the envelope the key was for")
	require.True(t, g.SpentAt.Equal(start), "recorded at %s", g.SpentAt)
	spent, err := m.Kept.Spent(3)
	require.NoError(t, err)
	require.Len(t, spent, 2, "the key of the opening, and the key of the generation")
	byKeyID := map[string]kept.Spent{}
	for _, s := range spent {
		byKeyID[s.KeyID] = s
	}
	require.Equal(t, tag, byKeyID[""].Key)
	require.True(t, byKeyID[""].At.Equal(then), "destroyed as of %s, not as of the record %s", byKeyID[""].At, then)
	require.Equal(t, genTag, byKeyID[x.kids[0]].Key)
	require.True(t, byKeyID[x.kids[0]].At.Equal(start), "destroyed as it is recorded, at %s", byKeyID[x.kids[0]].At)
	over, err := m.Kept.Spent(1)
	require.NoError(t, err)
	require.Len(t, over, 1)
	require.Equal(t, escrow.KeyTag(none), over[0].Key)
	require.Equal(t, kept.WhyOver, over[0].Why, "a key nothing was dealt to")
}

// While no re-dealing of the set stands for a machine, none is over for
// it: the count may have taken every share it made in one, and that one
// may stand for it yet and deal it a generation it is to keep. The keys
// it offered there stay.
func TestStand_NothingIsOverWhileNoReDealingOfTheSetStandsForIt(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	x.opened(p, 0)
	y.opened(q, 0)
	x.accepts(p)
	y.accepts(q)
	// The count takes custodian 2's one share in the later re-dealing.
	require.NoError(t, q[2].member().Kept.DestroyShare(x.kids[0], start))
	live, err := q[2].member().Kept.LiveOffers()
	require.NoError(t, err)
	require.NotEmpty(t, live)
	for _, m := range []Member{p[2].member(), q[2].member()} {
		got, err := m.Stand()
		require.NoError(t, err)
		require.Empty(t, got, "no certificate is whole")
	}
	still, err := q[2].member().Kept.LiveOffers()
	require.NoError(t, err)
	require.Equal(t, live, still, "the keys offered in a re-dealing that may stand for it yet")
}

// Once a re-dealing of the set stands for a machine the others stand for
// it no more (ErrElsewhere), and one it made no share in is over for it
// at once: custodian 2 took the dealing of custodian 3 in the earlier
// re-dealing, and joined nothing there before the later one stood for it.
// The key it offered dealer 3 goes, as over — what was dealt to it is in
// no share of its own, though the others' acceptances it heard join that
// dealing —, and with the key the sub-shares of the dealing it keeps, from
// which its share of that sharing could be made.
func TestStand_AReDealingOfTheSetItMadeNoShareInIsOverOnceAnotherStands(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	x.opened(p, 0)
	y.opened(q, 0)
	for _, place := range []uint32{1, 3} {
		got, err := p[place].member().Join()
		require.NoError(t, err)
		for _, raw := range got {
			require.NoError(t, p[2].member().Accepted(raw))
		}
	}
	y.hears(q, y.accepts(q))
	live, err := p[2].member().Kept.LiveOffers()
	require.NoError(t, err)
	require.Len(t, live, 2, "the keys offered dealer 3: for its opening, and for its dealing of generation 0")
	envelopes := map[string]bool{}
	for _, l := range live {
		require.EqualValues(t, 3, l.Dealer)
		envelopes[l.KeyID] = true
	}
	require.Equal(t, map[string]bool{"": true, x.kids[0]: true}, envelopes)
	got, err := q[2].member().Stand()
	require.NoError(t, err)
	require.NotEmpty(t, got)
	for _, l := range live {
		_, err = p[2].member().Kept.Offered(3, l.KeyID, l.Tag)
		require.ErrorIs(t, err, kept.ErrSpent, "the key offered in a re-dealing that stands for it no more: %q", l.KeyID)
	}
	spent, err := p[2].member().Kept.Spent(3)
	require.NoError(t, err)
	require.Len(t, spent, 2)
	for _, s := range spent {
		require.Equal(t, kept.WhyOver, s.Why, "it joined nothing there, the openings neither: %q", s.KeyID)
	}
}

// Each key goes for the reason of its own envelope (finding A1-5):
// custodian 2 accepted the openings of the earlier re-dealing and joined
// no generation there before the later one stood for it — custodian 3's
// dealing of generation 0 never came to it. The key it offered dealer 3
// for its opening goes as joined, the openings being joined; the key it
// offered dealer 3 for generation 0 goes as over: nothing dealt to it is
// joined into a share of its own. As first built the reason was the
// dealer's, and both went as joined.
func TestStand_EachKeyGoesForTheReasonOfItsOwnEnvelope(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	y, q := x.second(p)
	openings := map[uint32][]byte{2: p[2].deal(p), 3: p[3].deal(p)}
	for place := uint32(1); place <= 3; place++ {
		for dealer, raw := range openings {
			if dealer != place {
				p[place].takes(raw)
			}
		}
	}
	dealt := map[uint32][]byte{2: p[2].deal(p, 0), 3: p[3].deal(p, 0)}
	p[1].takes(dealt[2], dealt[3])
	p[3].takes(dealt[2])
	accepted, err := p[2].member().Join()
	require.NoError(t, err)
	require.Len(t, accepted, 1, "the acceptance of the openings, and of no generation")
	require.Empty(t, accepted1(t, accepted[0]).Generations)
	live, err := p[2].member().Kept.LiveOffers()
	require.NoError(t, err)
	tags := map[string]string{}
	for _, l := range live {
		if l.Dealer == 3 {
			tags[l.KeyID] = l.Tag
		}
	}
	require.Len(t, tags, 2, "the keys offered dealer 3: for its opening, and for generation 0")
	y.opened(q, 0)
	y.hears(q, y.accepts(q))
	got, err := q[2].member().Stand()
	require.NoError(t, err)
	require.NotEmpty(t, got)
	spent, err := p[2].member().Kept.Spent(3)
	require.NoError(t, err)
	why := map[string]string{}
	for _, s := range spent {
		require.Equal(t, tags[s.KeyID], s.Key)
		why[s.KeyID] = s.Why
	}
	want := map[string]string{"": kept.WhyJoined, x.kids[0]: kept.WhyOver}
	require.Equal(t, want, why)
	logged := map[string]string{}
	for _, e := range p[2].log {
		var s SpentPayload
		if e.Kind != audit_event.KindKeySharesRedealt || json.Unmarshal(e.Payload, &s) != nil || s.Act != ActSpent || s.Redealing != x.r.ID() || s.Dealer != 3 {
			continue
		}
		_, twice := logged[s.KeyID]
		require.False(t, twice, "the key for %q on the log twice", s.KeyID)
		require.Equal(t, tags[s.KeyID], s.Key)
		logged[s.KeyID] = s.Why
	}
	require.Equal(t, want, logged, "on the log, each key with its envelope and its reason")
}

// A statement it keeps as an acceptance of its own and that is none: no
// key is destroyed on a reason the machine cannot read.
func TestSpendOffered_AnAcceptanceOfItsOwnThatIsNoneStopsIt(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.opened(p, 0)
	m := p[2].member()
	_, err := m.Kept.Put(kept.Acceptance, 2, []byte("no acceptance"))
	require.NoError(t, err)
	require.Error(t, SpendOffered(m.Kept, m.Journal, 2, start))
	live, err := m.Kept.LiveOffers()
	require.NoError(t, err)
	require.NotEmpty(t, live)
}
