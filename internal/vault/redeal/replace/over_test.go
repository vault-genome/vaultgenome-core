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
	// The key custodian 2 offered dealer 3 in the earlier re-dealing.
	pub, err := p[2].member().Kept.Offer(3, kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	tag := escrow.KeyTag(pub)
	_, err = p[2].member().Kept.Offered(3, tag)
	require.NoError(t, err)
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
	_, err = p[2].member().Kept.Offered(3, tag)
	require.ErrorIs(t, err, kept.ErrSpent, "the key offered in a re-dealing that is over still opens")
	var spent []SpentPayload
	for _, e := range q[2].log {
		var s SpentPayload
		if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &s) == nil && s.Act == ActSpent {
			spent = append(spent, s)
		}
	}
	require.NotEmpty(t, spent)
	for _, s := range spent {
		require.Equal(t, x.r.ID(), s.Redealing)
		if s.Dealer == 3 {
			require.Equal(t, kept.WhyJoined, s.Why, "the key offered dealer 3, whose dealing custodian 2 took")
		}
	}
	// Settled again, nothing more goes on the log.
	before := len(q[2].log)
	_, err = q[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, q[2].log, before)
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
	pub, err := m.Kept.Offer(3, kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	tag := escrow.KeyTag(pub)
	// And a key offered a place that dealt it nothing: over.
	none, err := m.Kept.Offer(1, kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	then := start.Add(-time.Hour)
	payload, err := json.Marshal(SpentPayload{PolicySerial: serial, PolicySHA256: x.policy, Act: ActSpent, Index: 2, Redealing: x.r.ID(), Dealer: 3, Key: tag, Why: kept.WhyJoined, SpentAt: then})
	require.NoError(t, err)
	p[2].log = append(p[2].log, entry{Kind: audit_event.KindKeySharesRedealt, Payload: payload})
	require.NoError(t, SpendOffered(m.Kept, m.Journal, 2, start))
	_, err = m.Kept.Offered(3, tag)
	require.ErrorIs(t, err, kept.ErrSpent)
	records := 0
	for _, e := range p[2].log {
		var s SpentPayload
		if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &s) == nil && s.Act == ActSpent && s.Key == tag {
			records++
		}
	}
	require.Equal(t, 1, records, "the destruction recorded twice")
	spent, err := m.Kept.Spent(3)
	require.NoError(t, err)
	require.Len(t, spent, 1)
	require.True(t, spent[0].At.Equal(then), "destroyed as of %s, not as of the record %s", spent[0].At, then)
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
	require.Len(t, live, 1)
	require.EqualValues(t, 3, live[0].Dealer)
	got, err := q[2].member().Stand()
	require.NoError(t, err)
	require.NotEmpty(t, got)
	_, err = p[2].member().Kept.Offered(3, live[0].Tag)
	require.ErrorIs(t, err, kept.ErrSpent, "the key offered in a re-dealing that stands for it no more")
	spent, err := p[2].member().Kept.Spent(3)
	require.NoError(t, err)
	require.Len(t, spent, 1)
	require.Equal(t, kept.WhyOver, spent[0].Why, "what was dealt to the key is in no share of its own")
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
