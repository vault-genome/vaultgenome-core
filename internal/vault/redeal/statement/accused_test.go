// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package statement

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// court is whoever judges a dispute of the rig's re-dealing — a custodian,
// the sentinel, an auditor: it holds the policy and the commitments of the
// sharings the seal records name.
func (x *replacement) court() Dispute {
	return Dispute{Redealing: x.r, Threshold: 2,
		Machine: func(place uint32) (Check, kms.Suite, bool) {
			if _, ok := x.members[place]; !ok {
				return Check{}, "", false
			}
			return x.check(place), x.suite, true
		},
		Sharing: func(keyID, sharing string) (keyshare.Commitments, bool) {
			for g, kid := range x.kids {
				if kid == keyID && x.old[g].ID() == sharing {
					return x.old[g], true
				}
			}
			return nil, false
		}}
}

// dealsTwo is custodian 2's dealing, after spoil has had its way with what
// it deals.
func (x *replacement) dealsTwo(spoil func(gens []GenerationDealing)) []byte {
	x.t.Helper()
	gens, _ := x.dealt(2)
	if spoil != nil {
		spoil(gens)
	}
	raw, err := x.members[2].maker().Deal(x.r, x.offers(2), gens, at)
	require.NoError(x.t, err)
	return raw
}

// accuses is a member's accusation of custodian 2, of that dealing, with
// the key it gives up.
func (x *replacement) accuses(member uint32, dealing []byte, key *escrow.PrivateKey) []byte {
	x.t.Helper()
	raw, err := x.members[member].maker().Accuse(x.r, 2, Digest(dealing), key, at)
	require.NoError(x.t, err)
	return raw
}

// before is a suite of an earlier release in the family of a suite this
// build writes.
func before(t *testing.T, suite kms.Suite) kms.Suite {
	t.Helper()
	for _, s := range kms.AllSuites() {
		if s.ReadOnly() && s.SameFamily(suite) {
			return s
		}
	}
	t.Fatalf("no earlier suite in the family of %s", suite)
	return ""
}

// Whoever holds a dealing and an accusation of it says who is wrong, and
// needs no word of either party for it: it opens what the accuser was
// dealt, as the accuser did.
func TestJudge_WhoIsWrong(t *testing.T) {
	x := newReplacement(t)
	mine := x.offered[[2]uint32{1, 2}]
	for name, c := range map[string]struct {
		spoil  func(gens []GenerationDealing)
		dealer bool
		reason string
	}{
		"a dealing that is right, and a member that says it is not": {nil, false, "every sub-share it was dealt in that dealing opens and checks"},
		"a sub-share of another dealing of the dealer's share": {func(gens []GenerationDealing) {
			// Dealt by other polynomials than the commitments are of, and
			// sealed to the right key at the right place: it opens.
			subs, _, err := keyshare.Deal(x.shares[1][2], x.old[1], 2, []uint32{1, 2, 3}, rand.Reader)
			require.NoError(t, err)
			env, err := escrow.SealSubShare(subs[0], mine.PublicKey(), x.where(1, 2, 1, keyshare.Dealing{Dealer: 2, Fresh: gens[1].Fresh}))
			require.NoError(t, err)
			gens[1].SubShares[0] = env
		}, true, "the sub-share of " + x.kids[1] + " that it dealt the member in place 1 does not check"},
		"commitments that are no commitments": {func(gens []GenerationDealing) {
			// The sub-share is the one dealt, sealed at the place the
			// spoiled commitments name: it opens, and is held to nothing.
			subs, dealing, err := keyshare.Deal(x.shares[0][2], x.old[0], 2, []uint32{1, 2, 3}, rand.Reader)
			require.NoError(t, err)
			dealing.Fresh = [][]byte{[]byte("no commitment")}
			env, err := escrow.SealSubShare(subs[0], mine.PublicKey(), x.where(0, 2, 1, dealing))
			require.NoError(t, err)
			gens[0].Fresh, gens[0].SubShares[0] = dealing.Fresh, env
		}, true, "the sub-share of " + x.kids[0] + " that it dealt the member in place 1 does not check"},
		"the envelope of another member in the place of the accuser's": {func(gens []GenerationDealing) {
			gens[0].SubShares[0].Ciphertext = bytes.Clone(gens[0].SubShares[1].Ciphertext)
		}, true, "the sub-share of " + x.kids[0] + " that it dealt the member in place 1 does not open"},
		"an envelope to another key, said to be to the offer's": {func(gens []GenerationDealing) {
			other, err := escrow.GenerateKey(x.suite)
			require.NoError(t, err)
			subs, dealing, err := keyshare.Deal(x.shares[1][2], x.old[1], 2, []uint32{1, 2, 3}, rand.Reader)
			require.NoError(t, err)
			env, err := escrow.SealSubShare(subs[0], other.PublicKey(), x.where(1, 2, 1, dealing))
			require.NoError(t, err)
			env.Key = gens[1].SubShares[0].Key
			gens[1].Fresh, gens[1].SubShares[0] = dealing.Fresh, env
		}, true, "the sub-share of " + x.kids[1] + " that it dealt the member in place 1 does not open"},
		"an envelope said to be under the suite of an earlier release": {func(gens []GenerationDealing) {
			gens[1].SubShares[0].Suite = string(before(t, x.suite))
		}, true, "does not open: escrow: the sub-share is under KEM suite"},
	} {
		t.Run(name, func(t *testing.T) {
			dealing := x.dealsTwo(c.spoil)
			v, err := x.court().Judge(dealing, x.accuses(1, dealing, mine))
			require.NoError(t, err)
			require.Contains(t, v.Reason, c.reason)
			if c.dealer {
				require.Equal(t, Verdict{Place: 2, ID: "custodian-2", Dealer: true, Reason: v.Reason}, v)
			} else {
				require.Equal(t, Verdict{Place: 1, ID: "reserve-1", Reason: v.Reason}, v)
			}
		})
	}
	// The other member, of the same dealer; and a dealing of no generation,
	// in which nothing is dealt that could be wrong.
	dealing := x.dealsTwo(nil)
	v, err := x.court().Judge(dealing, x.accuses(3, dealing, x.offered[[2]uint32{3, 2}]))
	require.NoError(t, err)
	require.Equal(t, Verdict{Place: 3, ID: "custodian-3", Reason: v.Reason}, v)
	empty, err := x.members[2].maker().Deal(x.r, x.offers(2), nil, at)
	require.NoError(t, err)
	v, err = x.court().Judge(empty, x.accuses(1, empty, mine))
	require.NoError(t, err)
	require.Equal(t, Verdict{Place: 1, ID: "reserve-1", Reason: v.Reason}, v)
}

// A dealing that shows its dealer wrong by itself does so in a dispute
// too: the envelopes are to another key than that of the offer it carries.
func TestJudge_ADealingThatShowsItsDealerWrong(t *testing.T) {
	x := newReplacement(t)
	two := x.members[2]
	gens, _ := x.dealt(2)
	other, err := escrow.GenerateKey(x.suite)
	require.NoError(t, err)
	head := Head{Schema: DealingSchema, PolicySerial: serial, PolicySHA256: x.policy, From: two.id, SigningKey: KeyDigest(two.key.Public()), Place: 2, At: at}
	dealing := unruly(t, &Dealing{Head: head, Redealing: x.r, Offers: [][]byte{x.offerOf(1, 2, x.r, other.PublicKey()), x.offer(3, 2)}, Generations: gens}, two)
	v, err := x.court().Judge(dealing, x.accuses(1, dealing, other))
	require.NoError(t, err)
	require.Equal(t, Verdict{Place: 2, ID: "custodian-2", Dealer: true, Reason: v.Reason}, v)
	require.Contains(t, v.Reason, "no dealer that keeps to the rules makes it")
	require.Contains(t, v.Reason, "is not for the member in place 1, to the key of its offer")
}

// What shows nobody wrong: a statement that is not its maker's, or cannot
// be checked; an accusation of another dealing, or with another key than
// that of the accuser's offer; a sharing whoever judges does not hold.
func TestJudge_WhatShowsNobodyWrong(t *testing.T) {
	x := newReplacement(t)
	mine := x.offered[[2]uint32{1, 2}]
	good := x.dealsTwo(nil)
	accusation := x.accuses(1, good, mine)
	v, err := x.court().Judge(good, accusation)
	require.NoError(t, err)
	require.False(t, v.Dealer)

	next := x.r
	next.Rank, next.To = 2, []Seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	empty, err := x.members[2].maker().Deal(x.r, x.offers(2), nil, at)
	require.NoError(t, err)
	spoiled := x.dealsTwo(func(gens []GenerationDealing) {
		gens[0].SubShares[0].Ciphertext = bytes.Clone(gens[0].SubShares[1].Ciphertext)
	})
	misnamed := x.dealsTwo(func(gens []GenerationDealing) { gens[1].Sharing = x.old[0].ID() })
	stolen := again(t, good, x.members[3].key, func(map[string]any) {})
	acceptance, err := x.members[1].maker().Accept(x.r, []DealingRef{{2, Digest(good)}, {3, strings.Repeat("d3", 32)}}, nil, at)
	require.NoError(t, err)
	for name, c := range map[string]struct {
		court      func(j *Dispute)
		dealing    []byte
		accusation []byte
		says       string
	}{
		"another key than that of the accuser's offer in the dealing: its key for the other dealer": {nil, good, x.accuses(1, good, x.offered[[2]uint32{1, 3}]),
			"the key the accusation gives up is not the key of the accuser's offer in the dealing"},
		"the same, of a dealing that does not open: the dealer is not named on another key": {nil, spoiled, x.accuses(1, spoiled, x.offered[[2]uint32{1, 3}]),
			"the key the accusation gives up is not the key of the accuser's offer in the dealing"},
		"an accusation of another dealing of the dealer": {nil, good, x.accuses(1, empty, mine), "the accusation is of another dealing than the one shown with it"},
		"an accusation that another signed":              {nil, good, again(t, accusation, x.members[3].key, func(map[string]any) {}), "does not verify"},
		"an accusation changed after its chip reported":  {nil, good, again(t, accusation, x.members[1].key, func(m map[string]any) { m["dealer"] = 3 }), "does not verify"},
		"a dispute of another re-dealing":                {func(j *Dispute) { j.Redealing = next }, good, accusation, "the statement of reserve-1 is of another re-dealing than this one"},
		"an accusation of its own maker, signed again":   {nil, good, again(t, accusation, x.members[1].key, func(m map[string]any) { m["dealer"] = 1 }), "an accusation of the dealer in place 1 by the member in place 1"},
		"what is no statement":                           {nil, good, []byte("{"), "decode"},
		"an acceptance, shown as an accusation":          {nil, good, acceptance, "decode"},
		"a dealing that another signed":                  {nil, stolen, x.accuses(1, stolen, mine), "does not verify"},
		"a dealing that is none":                         {nil, []byte("{}"), x.accuses(1, []byte("{}"), mine), "statement:"},
		"a judge that holds no sharing":                  {func(j *Dispute) { j.Sharing = nil }, good, accusation, "whoever judges does not hold the commitments of the sharing of " + x.kids[0]},
		"a judge that holds other commitments under the name": {func(j *Dispute) {
			j.Sharing = func(string, string) (keyshare.Commitments, bool) { return x.old[1], true }
		}, good, accusation, "whoever judges does not hold the commitments of the sharing of " + x.kids[0]},
		"a dealing that names a sharing the judge does not hold": {nil, misnamed, x.accuses(1, misnamed, mine), "whoever judges does not hold the commitments of the sharing of " + x.kids[1]},
		"a judge that knows no machine":                          {func(j *Dispute) { j.Machine = nil }, good, accusation, "whoever judges does not know what the policy holds the machine in place 1 to"},
		"a judge that does not know the dealer": {func(j *Dispute) {
			known := j.Machine
			j.Machine = func(place uint32) (Check, kms.Suite, bool) { c, s, ok := known(place); return c, s, ok && place != 2 }
		}, good, accusation, "whoever judges does not know what the policy holds the machine in place 2 to"},
		"a judge that does not know the other member": {func(j *Dispute) {
			known := j.Machine
			j.Machine = func(place uint32) (Check, kms.Suite, bool) { c, s, ok := known(place); return c, s, ok && place != 3 }
		}, good, accusation, "the reader does not know what the policy holds the member in place 3 to"},
	} {
		j := x.court()
		if c.court != nil {
			c.court(&j)
		}
		v, err := j.Judge(c.dealing, c.accusation)
		require.ErrorContains(t, err, c.says, name)
		require.Equal(t, Verdict{}, v, name)
	}
	// The maker of the dealer's chip does not answer whoever judges: the
	// dealing could not be checked, which shows nothing of anybody.
	j := x.court()
	known := j.Machine
	j.Machine = func(place uint32) (Check, kms.Suite, bool) {
		c, s, ok := known(place)
		if place == 2 {
			c.Verifier = deaf{}
		}
		return c, s, ok
	}
	v, err = j.Judge(spoiled, x.accuses(1, spoiled, mine))
	require.ErrorIs(t, err, tee.ErrUnreachable)
	require.Equal(t, Verdict{}, v)
}

// The key decides nothing by being given. Under ML-KEM a private key is a
// seed of two halves, and only the first is in the public half: a member
// can give up a key that names its offer's public half and is another key.
// It opens what the offered key opens — the half that differs is read only
// when what was encapsulated is not well formed, and then nothing opens
// under either.
func TestJudge_AKeyThatNamesTheSamePublicHalf(t *testing.T) {
	x := newReplacementUnder(t, kms.SuiteHPKEMLKEM768)
	mine := x.offered[[2]uint32{1, 2}]
	raw := mine.Bytes()
	raw[len(raw)-1] ^= 1
	twin, err := escrow.NewPrivateKey(x.suite, raw)
	require.NoError(t, err)
	require.True(t, twin.PublicKey().Equal(mine.PublicKey()))
	require.False(t, twin.Equal(mine))

	good := x.dealsTwo(nil)
	spoiled := x.dealsTwo(func(gens []GenerationDealing) {
		gens[0].SubShares[0].Ciphertext = bytes.Clone(gens[0].SubShares[1].Ciphertext)
	})
	for _, key := range []*escrow.PrivateKey{mine, twin} {
		v, err := x.court().Judge(good, x.accuses(1, good, key))
		require.NoError(t, err)
		require.Equal(t, Verdict{Place: 1, ID: "reserve-1", Reason: v.Reason}, v)
		v, err = x.court().Judge(spoiled, x.accuses(1, spoiled, key))
		require.NoError(t, err)
		require.Equal(t, Verdict{Place: 2, ID: "custodian-2", Dealer: true, Reason: v.Reason}, v)
	}
}

func TestAccusation_WhatIsNoAccusation(t *testing.T) {
	x := newReplacement(t)
	one := x.members[1].maker()
	key := x.offered[[2]uint32{1, 2}]
	digest := strings.Repeat("d2", 32)
	raw, err := one.Accuse(x.r, 2, digest, key, at)
	require.NoError(t, err)
	check := RedealingCheck{Check: x.check(1), Redealing: x.r}
	a, err := ParseAccusation(raw, check)
	require.NoError(t, err)
	for name, other := range otherForms(t, raw) {
		_, err := ParseAccusation(other, check)
		require.ErrorIs(t, err, ErrForm, name)
	}
	require.Equal(t, AccusationSchema, a.Schema)
	require.Equal(t, x.r.ID(), a.Redealing)
	require.EqualValues(t, 2, a.Dealer)
	require.Equal(t, escrow.PrivatePEM(key), a.Key)

	for name, c := range map[string]struct {
		make func() ([]byte, error)
		says string
	}{
		"with no key":                     {func() ([]byte, error) { return one.Accuse(x.r, 2, digest, nil, at) }, "an accusation shows the key that was offered"},
		"of a dealing named by no digest": {func() ([]byte, error) { return one.Accuse(x.r, 2, "the dealing", key, at) }, "names its re-dealing and the dealing by digests"},
		"of itself":                       {func() ([]byte, error) { return one.Accuse(x.r, 1, digest, key, at) }, "an accusation of the dealer in place 1 by the member in place 1"},
		"of no place":                     {func() ([]byte, error) { return one.Accuse(x.r, 0, digest, key, at) }, "an accusation of the dealer in place 0"},
		"of a place above the bound":      {func() ([]byte, error) { return one.Accuse(x.r, 256, digest, key, at) }, "an accusation of the dealer in place 256"},
		"by a machine of no seat": {func() ([]byte, error) {
			m := one
			m.Place = 9
			return m.Accuse(x.r, 2, digest, key, at)
		}, "no seat 9 in this re-dealing"},
		"of a re-dealing that is none": {func() ([]byte, error) {
			r := x.r
			r.Rank = 0
			return one.Accuse(r, 2, digest, key, at)
		}, "a renewal deals to the set that holds the shares"},
	} {
		var (
			raw []byte
			err error
		)
		require.NotPanics(t, func() { raw, err = c.make() }, name)
		require.ErrorContains(t, err, c.says, name)
		require.Nil(t, raw, name)
	}
	// What a Maker does not make: an accusation that gives up no key, one of
	// a re-dealing named by no digest, and one under another schema.
	head := Head{Schema: AccusationSchema, PolicySerial: serial, PolicySHA256: x.policy, From: "reserve-1", SigningKey: KeyDigest(x.members[1].key.Public()), Place: 1, At: at}
	for name, c := range map[string]struct {
		s    *Accusation
		says string
	}{
		"what is given up is no key":      {&Accusation{Head: head, Redealing: x.r.ID(), Dealer: 2, Dealing: digest, Key: []byte("no key")}, "the key an accusation gives up"},
		"a re-dealing named by no digest": {&Accusation{Head: head, Redealing: "the first", Dealer: 2, Dealing: digest, Key: escrow.PrivatePEM(key)}, "names its re-dealing and the dealing by digests"},
		"under the schema of an acceptance": {&Accusation{Head: Head{Schema: AcceptanceSchema, PolicySerial: serial, PolicySHA256: x.policy, From: "reserve-1", SigningKey: head.SigningKey, Place: 1, At: at},
			Redealing: x.r.ID(), Dealer: 2, Dealing: digest, Key: escrow.PrivatePEM(key)}, `want "vault-genome/custody-accusation/v1"`},
	} {
		raw, err := handmade(t, c.s, x.members[1])
		require.ErrorContains(t, err, c.says, name)
		require.Nil(t, raw, name)
	}

	next := x.r
	next.Rank, next.To = 2, []Seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	three := x.members[3].maker()
	same, err := three.Accuse(x.r, 2, digest, x.offered[[2]uint32{3, 2}], at)
	require.NoError(t, err)
	nobody, err := three.Accuse(x.r, 1, digest, x.offered[[2]uint32{3, 2}], at)
	require.NoError(t, err)
	beyond, err := three.Accuse(x.r, 200, digest, x.offered[[2]uint32{3, 2}], at)
	require.NoError(t, err)
	stale, err := x.lost.maker().Accuse(x.r, 2, digest, key, at)
	require.NoError(t, err)
	for name, c := range map[string]struct {
		raw   []byte
		check RedealingCheck
		says  string
	}{
		"of another re-dealing, by a member of both":                             {same, RedealingCheck{Check: x.check(3), Redealing: next}, "is of another re-dealing than this one"},
		"held to another member":                                                 {raw, RedealingCheck{Check: x.check(3), Redealing: x.r}, "the statement is of reserve-1 in place 1"},
		"of the machine that comes in, which deals nothing":                      {nobody, RedealingCheck{Check: x.check(3), Redealing: x.r}, "is of place 1, where no custodian of this re-dealing deals"},
		"of a place past the set":                                                {beyond, RedealingCheck{Check: x.check(3), Redealing: x.r}, "is of place 200, where no custodian of this re-dealing deals"},
		"by the custodian that is lost, in the name of the machine in its place": {stale, check, "names the signing key"},
		"with no report of its chip":                                             {again(t, raw, x.members[1].key, func(m map[string]any) { delete(m, "attestation") }), check, "carries no report"},
		"what is no statement":                                                   {[]byte("{"), check, "decode"},
		"larger than a statement is":                                             {bytes.Repeat([]byte(" "), MaxBytes+1), check, "a statement is at most 65536"},
	} {
		_, err := ParseAccusation(c.raw, c.check)
		require.ErrorContains(t, err, c.says, name)
	}
}
