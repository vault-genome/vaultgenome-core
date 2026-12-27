// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package statement

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// replacement is a re-dealing as the tests have it: custodians 1, 2 and 3
// hold two generations two of three; custodian 1 is lost, and the first
// machine of the reserve takes its place. Custodians 2 and 3 deal.
type replacement struct {
	t      *testing.T
	policy string
	r      Redealing
	// members are the machines of the new set by place; lost is the
	// custodian that held place 1.
	members map[uint32]*machine
	lost    *machine
	// For each generation, oldest first: the key's ID, the key, the
	// commitments of the sharing replaced, and the old shares by place.
	kids   []string
	deks   [][]byte
	old    []keyshare.Commitments
	shares []map[uint32]keyshare.Share
	// offered are the keys each member made for each dealer, by member,
	// dealer and the generation's key ID — none for the dealer's opening —,
	// made when first asked for; and raws the offers of them as the dealers
	// took them.
	offered map[offeredAt]*escrow.PrivateKey
	raws    map[offeredAt][]byte
	suite   kms.Suite
	n       byte
}

func newReplacement(t *testing.T) *replacement {
	t.Helper()
	profile, err := kms.ParseProfile("")
	require.NoError(t, err)
	return newReplacementUnder(t, profile.Writes())
}

// newReplacementUnder is the re-dealing with every escrow key, and every
// key offered, under one KEM suite.
func newReplacementUnder(t *testing.T, suite kms.Suite) *replacement {
	t.Helper()
	x := &replacement{suite: suite, t: t, policy: strings.Repeat("ab", 32), members: map[uint32]*machine{}, offered: map[offeredAt]*escrow.PrivateKey{}, raws: map[offeredAt][]byte{}}
	x.lost = newMachine(t, "custodian-1", 1, "custodian-v1")
	x.members[1] = newMachine(t, "reserve-1", 1, "custodian-v1")
	x.members[2] = newMachine(t, "custodian-2", 2, "custodian-v1")
	x.members[3] = newMachine(t, "custodian-3", 3, "custodian-v1")
	x.r = Redealing{PolicySerial: serial, PolicySHA256: x.policy, Rank: 1,
		From: []Seat{{1, "custodian-1"}, {2, "custodian-2"}, {3, "custodian-3"}},
		To:   []Seat{{1, "reserve-1"}, {2, "custodian-2"}, {3, "custodian-3"}}}
	require.NoError(t, x.r.Validate())
	for g := uint64(4); g <= 5; g++ {
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)
		payload := sha256.Sum256(dek)
		kid := bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), g, dek)
		shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
		require.NoError(t, err)
		x.kids, x.deks, x.old = append(x.kids, kid), append(x.deks, dek), append(x.old, cm)
		x.shares = append(x.shares, map[uint32]keyshare.Share{1: shares[0], 2: shares[1], 3: shares[2]})
	}
	return x
}

// offeredAt names a key a member offers a dealer: for the generation of
// keyID, or, for none, for the dealer's opening.
type offeredAt struct {
	member, dealer uint32
	keyID          string
}

// key is the key the member offers the dealer for the generation of keyID
// (none: its opening), made when first asked for.
func (x *replacement) key(member, dealer uint32, keyID string) *escrow.PrivateKey {
	x.t.Helper()
	at := offeredAt{member, dealer, keyID}
	if k, ok := x.offered[at]; ok {
		return k
	}
	k, err := escrow.GenerateKey(x.suite)
	require.NoError(x.t, err)
	x.offered[at] = k
	return k
}

// asks is the question of the dealer in a place to a member for an offer
// in a re-dealing, for the generation of keyID (none: its opening), with a
// number of its own.
func (x *replacement) asks(dealer, member uint32, in Redealing, keyID string) Question {
	x.t.Helper()
	d, m := x.members[dealer], x.members[member]
	x.n++
	q, err := SignQuestion(Question{PolicySerial: serial, PolicySHA256: x.policy, From: d.id, SigningKey: KeyDigest(d.key.Public()), Place: dealer,
		To: m.id, About: AboutOffer, Redealing: &in, KeyID: keyID, Number: bytes.Repeat([]byte{x.n}, NumberSize), At: at}, d.key.Public(), d.key.Sign)
	require.NoError(x.t, err)
	return q
}

// offerOf is a member's offer of a key to the dealer in a re-dealing, for
// the generation of keyID (none: its opening), as the dealer takes it: an
// answer to a question of its own.
func (x *replacement) offerOf(member, dealer uint32, in Redealing, keyID string, key escrow.PublicKey) []byte {
	x.t.Helper()
	q := x.asks(dealer, member, in, keyID)
	raw, err := x.members[member].maker().AnswerOffer(q, key, at)
	require.NoError(x.t, err)
	_, got, err := ParseOffer(raw, AnswerCheck{Check: x.check(member), Question: q}, x.suite)
	require.NoError(x.t, err)
	require.True(x.t, got.Equal(key))
	return raw
}

// offer is the member's offer to the dealer of the key the rig has it make
// for that dealer's opening in the rig's re-dealing: made once.
func (x *replacement) offer(member, dealer uint32) []byte {
	x.t.Helper()
	return x.offerFor(member, dealer, "")
}

// offerFor is the member's offer to the dealer of the key the rig has it
// make for the generation of keyID (none: the opening) in the rig's
// re-dealing: made once.
func (x *replacement) offerFor(member, dealer uint32, keyID string) []byte {
	x.t.Helper()
	at := offeredAt{member, dealer, keyID}
	if _, ok := x.raws[at]; !ok {
		x.raws[at] = x.offerOf(member, dealer, x.r, keyID, x.key(member, dealer, keyID).PublicKey())
	}
	return x.raws[at]
}

// offers are the offers the dealer opens by: of each other member, in the
// order of their places.
func (x *replacement) offers(dealer uint32) [][]byte {
	x.t.Helper()
	return x.offersOf(dealer, "")
}

// offersOf are the offers of the generation of keyID (none: the opening)
// that the dealer deals by: of each other member, in the order of their
// places.
func (x *replacement) offersOf(dealer uint32, keyID string) [][]byte {
	x.t.Helper()
	var out [][]byte
	for _, member := range []uint32{1, 2, 3} {
		if member != dealer {
			out = append(out, x.offerFor(member, dealer, keyID))
		}
	}
	return out
}

// seated is the member in a place as the policy names it.
func (x *replacement) seated(place uint32) (Seated, bool) {
	m, ok := x.members[place]
	if !ok {
		return Seated{}, false
	}
	return Seated{Key: m.key.Public(), Suite: x.suite}, true
}

// dealing is what a reader holds the dealing of the dealer in a place to.
func (x *replacement) dealing(dealer uint32) DealingCheck {
	return DealingCheck{Check: x.check(dealer), Redealing: x.r, Threshold: 2, Members: x.seated}
}

// where is the place of a sub-share of generation g.
func (x *replacement) where(g int, dealer, member uint32, dealing keyshare.Dealing) escrow.SubShareContext {
	return escrow.SubShareContext{Redealing: x.r.ID(), KeyID: x.kids[g], Sharing: x.old[g].ID(), Dealer: dealer, Member: member, Dealing: dealing.ID()}
}

// dealt is what the dealer deals: for each generation its commitments and
// the sub-shares in their envelopes; and the sub-share it keeps for itself.
func (x *replacement) dealt(dealer uint32) ([]GenerationDealing, []keyshare.SubShare) {
	x.t.Helper()
	var out []GenerationDealing
	var own []keyshare.SubShare
	for g := range x.kids {
		subs, dealing, err := keyshare.Deal(x.shares[g][dealer], x.old[g], 2, []uint32{1, 2, 3}, rand.Reader)
		require.NoError(x.t, err)
		gd := GenerationDealing{KeyID: x.kids[g], Sharing: x.old[g].ID(), Fresh: dealing.Fresh, Offers: x.offersOf(dealer, x.kids[g])}
		for _, ss := range subs {
			if ss.Index == dealer {
				own = append(own, ss)
				continue
			}
			env, err := escrow.SealSubShare(ss, x.key(ss.Index, dealer, x.kids[g]).PublicKey(), x.where(g, dealer, ss.Index, dealing))
			require.NoError(x.t, err)
			gd.SubShares = append(gd.SubShares, env)
		}
		out = append(out, gd)
	}
	return out, own
}

// retarget has a generation of the dealer's dealing named under another key
// ID dealt by the offers of that key ID: its offers those of the members
// for it, and its envelopes said to be to their keys. What is sealed in
// them stays as it was: a reader of the dealing's form holds the envelopes
// to the offers' keys by their tags, and opens none.
func (x *replacement) retarget(g *GenerationDealing, dealer uint32) {
	x.t.Helper()
	g.Offers = x.offersOf(dealer, g.KeyID)
	g.SubShares = append([]escrow.SealedSubShare(nil), g.SubShares...)
	for i := range g.SubShares {
		g.SubShares[i].Key = escrow.KeyTag(x.key(g.SubShares[i].Member, dealer, g.KeyID).PublicKey())
	}
}

// check is what a reader holds a statement of the member in that place to.
func (x *replacement) check(place uint32) Check {
	m := x.members[place]
	return Check{PolicySerial: serial, PolicySHA256: x.policy, From: m.id, Place: place, Key: m.key.Public(),
		Verifier: tee.NewSimulatedVerifier(m.chip.PublicKey(), m.chip.Measurement()), Measurements: []string{hex.EncodeToString(m.chip.Measurement())}}
}

// A re-dealing said from its dealings to the record that it is in force.
// Custodians 2 and 3 each deal their share of both generations; every
// member opens the sub-shares dealt to it out of the dealings as they are
// read, holds each to its dealer's commitments, and joins them; the three
// accept, saying the same; the certificate stands; and a member records
// that it put the new shares in force. Any two of the new set then give
// each generation's key, and a share of the sharing replaced gives nothing
// with a new one.
// twinOf is another genome key of the generation number of keyID — as the
// generation of another chain is, after a failover —, whose ID comes after
// keyID's in the order of IDs.
func twinOf(t *testing.T, keyID string) string {
	t.Helper()
	n, ok := bundle.GenerationOf(keyID)
	require.True(t, ok)
	for {
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)
		payload := sha256.Sum256(dek)
		if twin := bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), n, dek); twin > keyID {
			return twin
		}
	}
}

// The order in which the statements of a re-dealing name generations: by
// the number, the older first, and two of one number by the key's ID. A
// key is before none and after none but itself.
func TestOrder_IsByTheNumberAndThenByTheKey(t *testing.T) {
	x := newReplacement(t)
	four, five := x.kids[0], x.kids[1]
	too := twinOf(t, five)
	// A key of a later generation whose ID sorts first as text.
	ten := bundle.NewKeyID("sha256:"+strings.Repeat("00", 32), 10, make([]byte, 32))
	require.Less(t, ten, bundle.NewKeyID("sha256:"+strings.Repeat("00", 32), 9, make([]byte, 32)), "as text, generation 10 is before generation 9")
	inOrder := []string{four, five, too, bundle.NewKeyID("sha256:"+strings.Repeat("00", 32), 9, make([]byte, 32)), ten}
	for i, a := range inOrder {
		for j, b := range inOrder {
			got := Order(a, b)
			require.Equal(t, i < j, got < 0, "%s before %s", a, b)
			require.Equal(t, i == j, got == 0, "%s and %s", a, b)
			require.Equal(t, i > j, got > 0, "%s after %s", a, b)
		}
	}
}

func TestRedealing_FromTheDealingsToInForce(t *testing.T) {
	x := newReplacement(t)
	raws, own := map[uint32][]byte{}, map[uint32][]keyshare.SubShare{}
	read := map[uint32]Dealing{}
	for _, dealer := range []uint32{2, 3} {
		gens, kept := x.dealt(dealer)
		raw, err := x.members[dealer].maker().Deal(x.r, gens, at)
		require.NoError(t, err)
		d, err := ParseDealing(raw, x.dealing(dealer))
		require.NoError(t, err)
		require.Equal(t, DealingSchema, d.Schema)
		require.Equal(t, x.members[dealer].id, d.From)
		require.Equal(t, x.r.ID(), d.Redealing.ID())
		require.Len(t, d.Generations, 2)
		// A member finds in the dealing the offer each of its sub-shares was
		// dealt by — one for each generation, its own, as it gave it — and
		// none of an opening. The dealer has none of its own there.
		for _, member := range []uint32{1, 2, 3} {
			for g, kid := range x.kids {
				o, key, ok := d.Offer(member, kid)
				require.Equal(t, member != dealer, ok)
				if ok {
					require.Equal(t, x.members[member].id, o.From)
					require.Equal(t, kid, o.KeyID)
					require.True(t, key.Equal(x.key(member, dealer, kid).PublicKey()))
					require.Equal(t, x.offerFor(member, dealer, kid), d.Generations[g].Offers[map[bool]int{true: 0, false: 1}[member == x.r.others(dealer)[0].Place]])
				}
			}
			_, _, ok := d.Offer(member, "")
			require.False(t, ok, "a dealing of generations carries no offer of an opening")
		}
		raws[dealer], own[dealer], read[dealer] = raw, kept, d
	}
	refs := []DealingRef{{Place: 2, SHA256: Digest(raws[2])}, {Place: 3, SHA256: Digest(raws[3])}}

	shares := map[uint32][]keyshare.Share{}
	var accepted []AcceptedGeneration
	for _, member := range []uint32{1, 2, 3} {
		accepted = nil
		for g := range x.kids {
			var subs []keyshare.SubShare
			var dealings []keyshare.Dealing
			for _, dealer := range []uint32{2, 3} {
				gd := read[dealer].Generations[g]
				dealing := keyshare.Dealing{Dealer: dealer, Fresh: gd.Fresh}
				dealings = append(dealings, dealing)
				if dealer == member {
					subs = append(subs, own[dealer][g])
					continue
				}
				for _, env := range gd.SubShares {
					if env.Member != member {
						continue
					}
					ss, err := env.Open(x.key(member, dealer, x.kids[g]), x.where(g, dealer, member, dealing))
					require.NoError(t, err)
					require.NoError(t, dealing.Check(x.old[g], ss))
					subs = append(subs, ss)
				}
			}
			share, cm, err := keyshare.Join(x.old[g], dealings, subs)
			require.NoError(t, err)
			shares[member] = append(shares[member], share)
			accepted = append(accepted, AcceptedGeneration{KeyID: x.kids[g], Sharing: x.old[g].ID(), Commitments: cm})
		}
	}

	var acceptances []Acceptance
	var certificate []AcceptanceRef
	for _, member := range []uint32{1, 2, 3} {
		raw, err := x.members[member].maker().Accept(x.r, refs, accepted, at)
		require.NoError(t, err)
		a, err := ParseAcceptance(raw, RedealingCheck{Check: x.check(member), Redealing: x.r})
		require.NoError(t, err)
		require.Equal(t, AcceptanceSchema, a.Schema)
		acceptances = append(acceptances, a)
		certificate = append(certificate, AcceptanceRef{Place: member, SHA256: Digest(raw)})
	}
	says, err := Certificate(x.r, acceptances)
	require.NoError(t, err)
	require.Equal(t, acceptances[0].Says(), says)
	require.Len(t, says, 64)

	raw, err := x.members[3].maker().PutInForce(x.r, says, certificate, at)
	require.NoError(t, err)
	f, err := ParseInForce(raw, RedealingCheck{Check: x.check(3), Redealing: x.r})
	require.NoError(t, err)
	for name, other := range otherForms(t, raw) {
		_, err := ParseInForce(other, RedealingCheck{Check: x.check(3), Redealing: x.r})
		require.ErrorIs(t, err, ErrForm, name)
	}
	require.Equal(t, InForceSchema, f.Schema)
	require.Equal(t, says, f.Says)
	require.Equal(t, certificate, f.Acceptances)

	for g := range x.kids {
		cm := accepted[g].Commitments
		for _, pair := range [][2]uint32{{1, 2}, {1, 3}, {2, 3}} {
			key, err := keyshare.Combine([]keyshare.Share{shares[pair[0]][g], shares[pair[1]][g]}, cm)
			require.NoError(t, err)
			require.Equal(t, x.deks[g], key)
		}
		_, err := keyshare.Combine([]keyshare.Share{x.shares[g][1], shares[2][g]}, cm)
		require.Error(t, err, "the lost custodian's share with a new one")
	}
}

func TestRedealing_ItsForm(t *testing.T) {
	x := newReplacement(t)
	renewal := x.r
	renewal.Rank, renewal.To = 0, renewal.From
	require.NoError(t, renewal.Validate())
	require.Equal(t, []Seat{{2, "custodian-2"}, {3, "custodian-3"}}, x.r.Dealers())
	require.Equal(t, renewal.From, renewal.Dealers())
	comes, ok := x.r.Comes()
	require.True(t, ok)
	require.Equal(t, Seat{1, "reserve-1"}, comes)
	_, ok = renewal.Comes()
	require.False(t, ok)

	seats := func(ids ...string) []Seat {
		var out []Seat
		for i, id := range ids {
			out = append(out, Seat{Place: uint32(i + 1), ID: id})
		}
		return out
	}
	id := x.r.ID()
	require.Len(t, id, 64)
	for name, c := range map[string]struct {
		change func(r *Redealing)
		says   string
	}{
		"no policy":                      {func(r *Redealing) { r.PolicySerial = 0 }, "names the policy it is under"},
		"a policy digest that is none":   {func(r *Redealing) { r.PolicySHA256 = "ab" }, "names the policy it is under"},
		"from one custodian":             {func(r *Redealing) { r.From = seats("custodian-1") }, "the set whose shares are dealt anew of 1 custodians"},
		"to no set":                      {func(r *Redealing) { r.To = nil }, "the set they are dealt to of 0 custodians"},
		"places out of their order":      {func(r *Redealing) { r.From = []Seat{{2, "custodian-2"}, {1, "custodian-1"}, {3, "custodian-3"}} }, "is not in the order of its places from 1"},
		"a custodian with no name":       {func(r *Redealing) { r.To[1].ID = "" }, "is named by a signing key ID"},
		"a machine in two places":        {func(r *Redealing) { r.To = seats("reserve-1", "custodian-2", "custodian-2") }, "names custodian-2 in two places"},
		"to a set of another size":       {func(r *Redealing) { r.To = seats("reserve-1", "custodian-2", "custodian-3", "reserve-2") }, "keeps the number of places"},
		"a custodian that changes place": {func(r *Redealing) { r.To = seats("custodian-2", "reserve-1", "custodian-3") }, "a custodian keeps its place"},
		"a renewal with a seat changed":  {func(r *Redealing) { r.Rank = 0 }, "a renewal deals to the set that holds the shares"},
		"a replacement of nobody":        {func(r *Redealing) { r.To = r.From }, "a replacement changes one seat, and this one changes 0"},
		"a replacement of two":           {func(r *Redealing) { r.To = seats("reserve-1", "reserve-2", "custodian-3") }, "a replacement changes one seat, and this one changes 2"},
		"one custodian left to deal": {func(r *Redealing) {
			r.From, r.To = seats("custodian-1", "custodian-2"), seats("reserve-1", "custodian-2")
		}, "a re-dealing by 1 custodians; at least 2 deal"},
	} {
		r := x.r
		r.From, r.To = append([]Seat(nil), x.r.From...), append([]Seat(nil), x.r.To...)
		c.change(&r)
		var err error
		require.NotPanics(t, func() { err = r.Validate() }, name)
		require.ErrorContains(t, err, c.says, name)
		require.NotEqual(t, id, r.ID(), name)
	}
	// What a re-dealing names is all in its ID.
	for name, change := range map[string]func(r *Redealing){
		"another policy":           func(r *Redealing) { r.PolicySerial++ },
		"another digest":           func(r *Redealing) { r.PolicySHA256 = strings.Repeat("cd", 32) },
		"another rank":             func(r *Redealing) { r.Rank = 2 },
		"another machine comes in": func(r *Redealing) { r.To[0].ID = "reserve-2" },
		"another custodian is lost": func(r *Redealing) {
			r.To = seats("custodian-1", "reserve-1", "custodian-3")
		},
	} {
		r := x.r
		r.From, r.To = append([]Seat(nil), x.r.From...), append([]Seat(nil), x.r.To...)
		change(&r)
		require.NoError(t, r.Validate(), name)
		require.NotEqual(t, id, r.ID(), name)
	}
}

func TestDealing_WhatIsNotADealing(t *testing.T) {
	x := newReplacement(t)
	gens, _ := x.dealt(2)
	two := x.members[2].maker()
	good, err := two.Deal(x.r, gens, at)
	require.NoError(t, err)
	// A dealer with no share to deal yet deals no generation, and comes in
	// all the same.
	empty, err := two.Open(x.r, x.offers(2), nil, at)
	require.NoError(t, err)
	d, err := ParseDealing(empty, x.dealing(2))
	require.NoError(t, err)
	require.Empty(t, d.Generations)

	clone := func() []GenerationDealing {
		out := make([]GenerationDealing, len(gens))
		for i, g := range gens {
			out[i] = g
			out[i].SubShares = append([]escrow.SealedSubShare(nil), g.SubShares...)
			out[i].Fresh = append([][]byte(nil), g.Fresh...)
		}
		return out
	}
	// A dealing may name the chain each generation is of, by the ID of its
	// sentinel; of a generation it names none for it says nothing, and
	// carries no such member.
	chained := clone()
	chained[0].Sentinel = "sentinel-00000000000000aa"
	withChain, err := two.Deal(x.r, chained, at)
	require.NoError(t, err)
	d, err = ParseDealing(withChain, x.dealing(2))
	require.NoError(t, err)
	require.Equal(t, []string{"sentinel-00000000000000aa", ""}, []string{d.Generations[0].Sentinel, d.Generations[1].Sentinel})
	require.Equal(t, 1, bytes.Count(withChain, []byte(`"sentinel"`)))
	require.Zero(t, bytes.Count(good, []byte(`"sentinel"`)))
	// Under a fleet the chain is a sentinel's in a turn of the ring (ADR 0044,
	// decision 2): the dealing names the turn beside the sentinel. A dealing
	// that names no turn carries no such member, as before.
	turned := clone()
	three := uint64(3)
	turned[0].Sentinel, turned[0].Turn = "sentinel-00000000000000aa", &three
	withTurn, err := two.Deal(x.r, turned, at)
	require.NoError(t, err)
	d, err = ParseDealing(withTurn, x.dealing(2))
	require.NoError(t, err)
	require.NotNil(t, d.Generations[0].Turn)
	require.Equal(t, uint64(3), *d.Generations[0].Turn)
	require.Nil(t, d.Generations[1].Turn)
	require.Equal(t, 1, bytes.Count(withTurn, []byte(`"turn"`)))
	require.Zero(t, bytes.Count(withChain, []byte(`"turn"`)))

	// Two generations of one number — of two chains, after a failover — are
	// dealt in one dealing, the one whose key's ID comes first before the
	// other.
	twins := clone()
	twins = append(twins, twins[1])
	twins[2].KeyID = twinOf(t, x.kids[1])
	x.retarget(&twins[2], 2)
	ofTwins, err := two.Deal(x.r, twins, at)
	require.NoError(t, err)
	d, err = ParseDealing(ofTwins, x.dealing(2))
	require.NoError(t, err)
	require.Equal(t, []string{x.kids[0], x.kids[1], twins[2].KeyID}, []string{d.Generations[0].KeyID, d.Generations[1].KeyID, d.Generations[2].KeyID})

	many := make([]GenerationDealing, MaxGenerations+1)
	next := x.r
	next.Rank, next.To = 2, []Seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	// What the machine that comes in could give the dealer in place of its
	// offer for the first generation that the rig has it make: an offer of
	// another key of its own, one it made under another policy, and one
	// its chip did not report on.
	kid := x.kids[0]
	second, err := escrow.GenerateKey(x.suite)
	require.NoError(t, err)
	another := x.offerOf(1, 2, x.r, kid, second.PublicKey())
	one := x.members[1]
	pemBytes, err := escrow.PublicPEM(x.key(1, 2, kid).PublicKey())
	require.NoError(t, err)
	mine := func(serial uint64) *Offer {
		return &Offer{Head: Head{Schema: OfferSchema, PolicySerial: serial, PolicySHA256: x.policy, From: one.id, SigningKey: KeyDigest(one.key.Public()), Place: 1, At: at},
			Asked: Asked{To: "custodian-2", Number: bytes.Repeat([]byte{0x77}, NumberSize)}, Redealing: x.r.ID(), KeyID: kid, KeyPEM: string(pemBytes)}
	}
	elsewhere, err := handmade(t, mine(serial+1), one)
	require.NoError(t, err)
	unreported := mine(serial)
	require.NoError(t, sign(unreported, one.key.Public(), one.key.Sign))
	bare, err := encode(unreported)
	require.NoError(t, err)
	// offered is the dealing with the offers of its first generation
	// changed, and with the dealing with the first of them changed.
	offered := func(offers [][]byte) []GenerationDealing {
		g := clone()
		g[0].Offers = offers
		return g
	}
	with := func(first []byte) []GenerationDealing { return offered([][]byte{first, x.offerFor(3, 2, kid)}) }
	of0 := "the dealing of " + kid
	twoMachine := x.members[2]
	for name, c := range map[string]struct {
		make func() ([]byte, error)
		says string
	}{
		"by the machine that comes in": {func() ([]byte, error) { return x.members[1].maker().Deal(x.r, gens, at) }, "custodian-1 in place 1 does not deal in this re-dealing"},
		"by a machine of no seat": {func() ([]byte, error) {
			m := two
			m.Place = 4
			return m.Deal(x.r, gens, at)
		}, "no seat 4 in this re-dealing"},
		"of a re-dealing that is none": {func() ([]byte, error) {
			r := x.r
			r.Rank = 0
			return two.Deal(r, gens, at)
		}, "a renewal deals to the set that holds the shares"},
		"with an offer too few": {func() ([]byte, error) { return two.Deal(x.r, offered(x.offersOf(2, kid)[:1]), at) }, of0 + " carries 1 offers; one of each of the 2 other members"},
		"with an offer too many": {func() ([]byte, error) {
			return two.Deal(x.r, offered(append(x.offersOf(2, kid), x.offerFor(1, 3, kid))), at)
		}, of0 + " carries 3 offers"},
		"with the offers out of order": {func() ([]byte, error) {
			o := x.offersOf(2, kid)
			return two.Deal(x.r, offered([][]byte{o[1], o[0]}), at)
		}, "the offers of " + of0 + " are not one of each other member of the new set in the order of their places (at 1)"},
		"with what is no offer":            {func() ([]byte, error) { return two.Deal(x.r, with([]byte("{}")), at) }, "offer 1 of " + of0 + ": statement: not in the form a statement is written in"},
		"with what is no statement":        {func() ([]byte, error) { return two.Deal(x.r, with([]byte("an offer")), at) }, "offer 1 of " + of0 + ": statement: decode"},
		"with an offer larger than one is": {func() ([]byte, error) { return two.Deal(x.r, with(bytes.Repeat([]byte(" "), MaxBytes+1)), at) }, "offer 1 of " + of0 + ": statement: 65537 bytes"},
		"with an offer made in the next re-dealing": {func() ([]byte, error) {
			return two.Deal(x.r, offered([][]byte{x.offerFor(1, 2, kid), x.offerOf(3, 2, next, kid, x.key(3, 2, kid).PublicKey())}), at)
		}, "offer 2 of " + of0 + " is made in another re-dealing than the dealing's"},
		"with an offer made under another policy":  {func() ([]byte, error) { return two.Deal(x.r, with(elsewhere), at) }, "offer 1 of " + of0 + " is made in another re-dealing than the dealing's"},
		"with an offer made to the other dealer":   {func() ([]byte, error) { return two.Deal(x.r, with(x.offerFor(1, 3, kid)), at) }, "offer 1 of " + of0 + " is to custodian-3, and not to its dealer"},
		"with an offer its chip did not report on": {func() ([]byte, error) { return two.Deal(x.r, with(bare), at) }, "offer 1 of " + of0 + ": statement: the statement carries no report"},
		"by another offer of a member than the one its envelopes are to": {func() ([]byte, error) { return two.Deal(x.r, with(another), at) },
			"sub-share 1 of " + kid + " is not for the member in place 1, to the key of its offer of " + kid},
		// A key is offered for one generation's envelope (finding A1-5).
		"with the offers of another generation": {func() ([]byte, error) { return two.Deal(x.r, offered(x.offersOf(2, x.kids[1])), at) },
			"offer 1 of " + of0 + " is for the key of another generation (\"" + x.kids[1] + "\")"},
		"with an offer of the opening": {func() ([]byte, error) { return two.Deal(x.r, with(x.offer(1, 2)), at) },
			"offer 1 of " + of0 + " is for the key of another generation (\"\")"},
		"with one key of a member for two generations": {func() ([]byte, error) {
			g := clone()
			g[1].Offers = [][]byte{x.offerOf(1, 2, x.r, x.kids[1], x.key(1, 2, kid).PublicKey()), g[1].Offers[1]}
			g[1].SubShares[0].Key = escrow.KeyTag(x.key(1, 2, kid).PublicKey())
			return two.Deal(x.r, g, at)
		}, "the member in place 1 offered one key for two generations of the dealing (" + x.kids[1] + " is the second): a key seals one envelope"},
		"with the opening's offers besides": {func() ([]byte, error) {
			h := Head{Schema: DealingSchema, PolicySerial: serial, PolicySHA256: x.policy, From: twoMachine.id, SigningKey: KeyDigest(twoMachine.key.Public()), Place: 2, At: at}
			return handmade(t, &Dealing{Head: h, Redealing: x.r, Offers: x.offers(2), Generations: clone()}, twoMachine)
		}, "a dealing of generations carries the offers of each generation with it, and none besides"},
		"an opening by the offers of a generation": {func() ([]byte, error) { return two.Open(x.r, x.offersOf(2, kid), nil, at) },
			"offer 1 of the opening is for the key of another generation (\"" + kid + "\")"},
		"of more generations than a dealing holds": {func() ([]byte, error) { return two.Deal(x.r, many, at) }, "a dealing of 65 generations; at most 64"},
		"of what is no genome key": {func() ([]byte, error) {
			g := clone()
			g[0].KeyID = "a key"
			return two.Deal(x.r, g, at)
		}, `a dealing of "a key" names no genome key`},
		"of a sharing named by no digest": {func() ([]byte, error) {
			g := clone()
			g[1].Sharing = "the old one"
			return two.Deal(x.r, g, at)
		}, "names no genome key, or no sharing of it"},
		"of a chain named by what is no sentinel's ID": {func() ([]byte, error) {
			g := clone()
			g[1].Sentinel = "the primary's"
			return two.Deal(x.r, g, at)
		}, "the dealing of " + x.kids[1] + " names its chain by what is no sentinel's ID"},
		"of a turn of the ring and no sentinel": {func() ([]byte, error) {
			g := clone()
			zero := uint64(0)
			g[1].Turn = &zero
			return two.Deal(x.r, g, at)
		}, "the dealing of " + x.kids[1] + " names a turn of the ring and no sentinel whose chain of that turn it is"},
		"of a generation twice": {func() ([]byte, error) {
			g := clone()
			return two.Deal(x.r, []GenerationDealing{g[0], g[0]}, at)
		}, "in order — oldest first, and two of one number by their keys —, each once"},
		"of the generations newest first": {func() ([]byte, error) {
			g := clone()
			return two.Deal(x.r, []GenerationDealing{g[1], g[0]}, at)
		}, "in order — oldest first, and two of one number by their keys —, each once"},
		"of two generations of one number, the later key first": {func() ([]byte, error) {
			return two.Deal(x.r, []GenerationDealing{twins[0], twins[2], twins[1]}, at)
		}, "in order — oldest first, and two of one number by their keys —, each once"},
		"with no commitments": {func() ([]byte, error) {
			g := clone()
			g[0].Fresh = nil
			return two.Deal(x.r, g, at)
		}, "carries no commitments"},
		"with a sub-share too few": {func() ([]byte, error) {
			g := clone()
			g[0].SubShares = g[0].SubShares[:1]
			return two.Deal(x.r, g, at)
		}, "carries 1 sub-shares; one for each of the 2 other members"},
		"with the sub-shares out of order": {func() ([]byte, error) {
			g := clone()
			g[0].SubShares[0], g[0].SubShares[1] = g[0].SubShares[1], g[0].SubShares[0]
			return two.Deal(x.r, g, at)
		}, "sub-share 1 of " + x.kids[0] + " is not for the member in place 1"},
		"with a sub-share to another key than the offer's": {func() ([]byte, error) {
			g := clone()
			g[1].SubShares[1].Key = strings.Repeat("0", 16)
			return two.Deal(x.r, g, at)
		}, "sub-share 2 of " + x.kids[1] + " is not for the member in place 3, to the key of its offer"},
	} {
		var (
			raw []byte
			err error
		)
		require.NotPanics(t, func() { raw, err = c.make() }, name)
		require.ErrorContains(t, err, c.says, name)
		require.Nil(t, raw, name)
	}

	// What a reader holds a dealing to. A dealing that is not this dealer's,
	// or not of the re-dealing the reader takes part in, or that the reader
	// cannot hold to its policy, is refused, and nothing is held against the
	// dealer for it.
	for name, c := range map[string]struct {
		change func(c *DealingCheck)
		says   string
	}{
		"another re-dealing: the next machine of the reserve": {func(c *DealingCheck) { c.Redealing = next }, "is of another re-dealing than this one"},
		"another policy":                 {func(c *DealingCheck) { c.PolicySerial++ }, "is under policy serial 7"},
		"another dealer":                 {func(c *DealingCheck) { c.Check = x.check(3) }, "the statement is of custodian-2 in place 2"},
		"another key of the dealer":      {func(c *DealingCheck) { c.Key = x.members[3].key.Public() }, "names the signing key"},
		"a chip the policy does not pin": {func(c *DealingCheck) { c.Measurements = []string{strings.Repeat("00", 48)} }, "which the policy does not pin"},
		"a reader that knows no member":  {func(c *DealingCheck) { c.Members = nil }, "the reader does not know what the policy holds the member in place 1 to"},
		"a reader that knows one member only": {func(c *DealingCheck) {
			c.Members = func(place uint32) (Seated, bool) { s, ok := x.seated(place); return s, ok && place == 1 }
		}, "the reader does not know what the policy holds the member in place 3 to"},
		// What this process cannot check as another would is held against
		// nobody: a policy that names, for a member, a suite this build does
		// not have.
		"a member under a KEM suite this process does not read": {func(c *DealingCheck) {
			c.Members = func(place uint32) (Seated, bool) {
				s, ok := x.seated(place)
				if place == 3 {
					s.Suite = "hpke-of-a-later-build"
				}
				return s, ok
			}
		}, `this process cannot hold an offer of the member in place 3 to what the policy names for it: statement: this process reads no key under KEM suite "hpke-of-a-later-build"`},
		"a member under a signature suite this process does not verify": {func(c *DealingCheck) {
			c.Members = func(place uint32) (Seated, bool) {
				s, ok := x.seated(place)
				if place == 1 {
					s.Key.Suite = "a-later-signature"
				}
				return s, ok
			}
		}, `unknown signature suite "a-later-signature"`},
	} {
		c2 := x.dealing(2)
		c.change(&c2)
		_, err := ParseDealing(good, c2)
		require.ErrorContains(t, err, c.says, name)
		require.NotErrorIs(t, err, ErrDealerFault, name)
	}
	check := x.dealing(2)
	for name, c := range map[string]struct {
		raw  []byte
		says string
	}{
		"changed after its chip reported on it, and signed again": {again(t, good, x.members[2].key, func(m map[string]any) { m["at"] = "2026-11-21T00:00:00Z" }), "does not verify"},
		"with no report of its chip":                              {again(t, good, x.members[2].key, func(m map[string]any) { delete(m, "attestation") }), "carries no report"},
		"signed again by another":                                 {again(t, good, x.members[3].key, func(map[string]any) {}), "does not verify"},
		"larger than a dealing is":                                {bytes.Repeat([]byte(" "), MaxDealingBytes+1), "a statement is at most 4194304"},
		"twice over":                                              {append(bytes.Clone(good), good...), "not in the form a statement is written in"},
	} {
		_, err := ParseDealing(c.raw, check)
		require.ErrorContains(t, err, c.says, name)
		require.NotErrorIs(t, err, ErrDealerFault, name)
	}
	_, err = ParseDealing(again(t, good, x.members[2].key, func(m map[string]any) { delete(m, "attestation") }), check)
	require.ErrorIs(t, err, ErrUnattested)
	// Written otherwise than a statement is written, it is no dealing, and
	// shows nothing against its dealer: whoever carried it can have made it
	// so.
	for name, other := range otherForms(t, good) {
		_, err := ParseDealing(other, check)
		require.ErrorIs(t, err, ErrForm, name)
		require.NotErrorIs(t, err, ErrDealerFault, name)
		_, err = ReadDealing(other)
		require.ErrorIs(t, err, ErrForm, "%s, read as kept", name)
	}
}

// unruly is a statement as a machine that keeps to no rule could make it:
// under its key and its chip's report, whatever its form.
func unruly(t *testing.T, s said, m *machine) []byte {
	t.Helper()
	*s.seal() = Seal{}
	bare, err := canonical(s, true)
	require.NoError(t, err)
	ev, err := m.chip.Quote(tee.Nonce(bare))
	require.NoError(t, err)
	s.seal().Attestation = &Report{Kind: string(tee.ProviderSimulated), Evidence: ev}
	msg, err := canonical(s, false)
	require.NoError(t, err)
	s.seal().Signature, err = m.key.Sign(msg)
	require.NoError(t, err)
	raw, err := encode(s)
	require.NoError(t, err)
	return raw
}

// A dealing that is its dealer's and that no dealer which keeps to the
// rules makes shows the dealer wrong by itself: whoever reads it under the
// same policy comes to the same. That is so for its form, for the
// threshold, and for an offer in it that its member did not sign.
func TestDealing_ThatShowsItsDealerWrong(t *testing.T) {
	x := newReplacement(t)
	gens, _ := x.dealt(2)
	two := x.members[2]
	good, err := two.maker().Deal(x.r, gens, at)
	require.NoError(t, err)
	_, err = ParseDealing(good, x.dealing(2))
	require.NoError(t, err)

	// The dealer takes for the machine that comes in an offer that machine
	// did not sign: its own key in it, under its own signature; and one that
	// machine signed under a key the policy does not name for it.
	thief, err := escrow.GenerateKey(x.suite)
	require.NoError(t, err)
	pemBytes, err := escrow.PublicPEM(thief.PublicKey())
	require.NoError(t, err)
	forged := again(t, x.offer(1, 2), two.key, func(m map[string]any) { m["key_pem"] = string(pemBytes) })
	stray := newMachine(t, "reserve-1", 1, "custodian-v1")
	misnamed := again(t, x.offer(1, 2), stray.key, func(m map[string]any) { m["signing_key"] = KeyDigest(stray.key.Public()) })
	deal := func(first []byte) []byte {
		raw, err := two.maker().Open(x.r, [][]byte{first, x.offer(3, 2)}, nil, at)
		require.NoError(t, err, "a Maker holds a dealing to its form, and takes the caller's word that it took each offer")
		return raw
	}
	// to is the rig's generations with the first offer of the first changed.
	to := func(first []byte) []GenerationDealing {
		out := append([]GenerationDealing(nil), gens...)
		out[0].Offers = [][]byte{first, gens[0].Offers[1]}
		return out
	}
	none := append([]GenerationDealing(nil), gens...)
	none[0].Offers = nil
	head := Head{Schema: DealingSchema, PolicySerial: serial, PolicySHA256: x.policy, From: two.id, SigningKey: KeyDigest(two.key.Public()), Place: 2, At: at}
	next := x.r
	next.Rank, next.To = 2, []Seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	// A suite of another family than the rig's, that this process has.
	var weaker kms.Suite
	for _, s := range kms.CurrentSuites() {
		if s.Available() && !s.SameFamily(x.suite) {
			weaker = s
		}
	}
	require.NotEmpty(t, weaker)
	for name, c := range map[string]struct {
		raw    []byte
		change func(c *DealingCheck)
		says   string
	}{
		"an offer the member did not sign":                     {deal(forged), nil, "the offer of reserve-1 that the dealing carries: statement: the signature does not verify under the key of reserve-1"},
		"an offer under a key the policy does not name for it": {deal(misnamed), nil, "the offer of reserve-1 that the dealing carries: statement: the statement names the signing key"},
		"an offer of a key of another family than the policy names": {good, func(c *DealingCheck) {
			c.Members = func(place uint32) (Seated, bool) {
				s, ok := x.seated(place)
				if place == 3 {
					s.Suite = weaker
				}
				return s, ok
			}
		}, "the offer of custodian-3 that the dealing carries is of a key under KEM suite"},
		"commitments of another threshold than the policy's": {good, func(c *DealingCheck) { c.Threshold = 3 }, "carries 1 commitments; a sharing of threshold 3 takes 2"},
		"what is no offer, where one of a member belongs": {unruly(t, &Dealing{Head: head, Redealing: x.r, Offers: [][]byte{[]byte("{}"), x.offer(3, 2)}, Generations: []GenerationDealing{}}, two), nil,
			"offer 1 of the opening: statement: not in the form a statement is written in"},
		"an offer made in another re-dealing": {unruly(t, &Dealing{Head: head, Redealing: x.r, Offers: [][]byte{x.offer(1, 2), x.offerOf(3, 2, next, "", x.key(3, 2, "").PublicKey())}, Generations: []GenerationDealing{}}, two), nil,
			"offer 2 of the opening is made in another re-dealing than the dealing's"},
		"envelopes to another key than the offer it carries": {unruly(t, &Dealing{Head: head, Redealing: x.r, Generations: to(x.offerOf(1, 2, x.r, x.kids[0], thief.PublicKey()))}, two), nil,
			"sub-share 1 of " + x.kids[0] + " is not for the member in place 1, to the key of its offer of " + x.kids[0]},
		"no offers at all":            {unruly(t, &Dealing{Head: head, Redealing: x.r, Generations: []GenerationDealing{}}, two), nil, "the opening carries 0 offers"},
		"a generation with no offers": {unruly(t, &Dealing{Head: head, Redealing: x.r, Generations: none}, two), nil, "the dealing of " + x.kids[0] + " carries 0 offers"},
	} {
		check := x.dealing(2)
		if c.change != nil {
			c.change(&check)
		}
		_, err := ParseDealing(c.raw, check)
		require.ErrorContains(t, err, c.says, name)
		require.ErrorIs(t, err, ErrDealerFault, name)
	}
	// A dealing that was not read as one gives no offer.
	_, _, ok := (Dealing{Head: head, Redealing: x.r}).Offer(1, "")
	require.False(t, ok)
	_, _, ok = (Dealing{Head: head, Redealing: x.r, Offers: [][]byte{[]byte("{}"), x.offer(3, 2)}}).Offer(1, "")
	require.False(t, ok)
	_, _, ok = (Dealing{Head: head, Redealing: x.r, Generations: gens}).Offer(1, x.kids[0]+"-not")
	require.False(t, ok, "no offer of a generation the dealing does not deal")
	// What is not the dealer's shows nothing of it, whatever its form: the
	// same dealing under the hand of another machine.
	_, err = ParseDealing(unruly(t, &Dealing{Head: head, Redealing: x.r, Generations: []GenerationDealing{}}, x.members[3]), x.dealing(2))
	require.ErrorContains(t, err, "does not verify")
	require.NotErrorIs(t, err, ErrDealerFault)
}

// A custodian deals its share of a generation once in a re-dealing. Two
// dealings of one dealer that both deal a generation show it wrong
// together, whichever of them a member took; so do two that both say it
// deals none. Two that deal different generations are the way a dealer
// with many generations deals them.
func TestDealing_TwiceIsTheDealersFault(t *testing.T) {
	x := newReplacement(t)
	gens, _ := x.dealt(2)
	anew, _ := x.dealt(2)
	two := x.members[2].maker()
	deal := func(gens []GenerationDealing, at time.Time) []byte {
		raw, err := two.Deal(x.r, gens, at)
		require.NoError(t, err)
		return raw
	}
	// A dealing that deals no generation is an opening that names nothing
	// held.
	open := func(at time.Time) []byte {
		raw, err := two.Open(x.r, x.offers(2), nil, at)
		require.NoError(t, err)
		return raw
	}
	both, older, newer, none := deal(gens, at), deal(gens[:1], at), deal(anew[1:], at), open(at)
	check := x.dealing(2)
	for name, c := range map[string]struct {
		a, b []byte
		says string
	}{
		"a generation dealt in one dealing, and dealt anew in another": {both, newer, "custodian-2 deals its share of " + x.kids[1] + " in two dealings of one re-dealing"},
		"the same, the other way round":                                {newer, both, "custodian-2 deals its share of " + x.kids[1] + " in two dealings of one re-dealing"},
		"a generation dealt alone, and with another":                   {older, both, "custodian-2 deals its share of " + x.kids[0] + " in two dealings of one re-dealing"},
		"the same generations in a dealing made at another moment":     {both, deal(gens, at.Add(time.Second)), "custodian-2 deals its share of " + x.kids[0]},
		"no generation, said twice":                                    {none, open(at.Add(time.Second)), "custodian-2 says in two dealings of one re-dealing that it deals no generation"},
	} {
		err := check.Twice(c.a, c.b)
		require.ErrorContains(t, err, c.says, name)
		require.ErrorIs(t, err, ErrDealerFault, name)
	}
	for name, pair := range map[string][2][]byte{
		"one dealing, as it came twice":            {both, both},
		"the dealing of no generation, twice":      {none, none},
		"two dealings of different generations":    {older, newer},
		"a dealing of none, and one of some later": {none, newer},
	} {
		require.NoError(t, check.Twice(pair[0], pair[1]), name)
	}
	// What is not that dealer's shows nothing of it, with whatever it is
	// paired; and the dealings of two dealers are no pair.
	gens3, _ := x.dealt(3)
	other, err := x.members[3].maker().Deal(x.r, gens3, at)
	require.NoError(t, err)
	forged := again(t, newer, x.members[3].key, func(map[string]any) {})
	for name, pair := range map[string][2][]byte{"the dealing of another dealer": {both, other}, "the same, the other way round": {other, newer}, "what is no dealing": {both, []byte("{")},
		"a dealing of the same generation that another signed in the dealer's name": {both, forged}, "the same, the other way round, again": {forged, both}} {
		err := check.Twice(pair[0], pair[1])
		require.Error(t, err, name)
		require.NotErrorIs(t, err, ErrDealerFault, name)
	}
	a, err := ParseDealing(both, check)
	require.NoError(t, err)
	b, err := ParseDealing(other, x.dealing(3))
	require.NoError(t, err)
	require.ErrorContains(t, Twice(a, b), "the two dealings are not of one dealer in one re-dealing")
	next := x.r
	next.Rank, next.To = 2, []Seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	elsewhere := a
	elsewhere.Redealing = next
	require.ErrorContains(t, Twice(a, elsewhere), "the two dealings are not of one dealer in one re-dealing")
	// One that shows the dealer wrong by itself does so in a pair.
	wrong := check
	wrong.Threshold = 3
	require.ErrorIs(t, wrong.Twice(older, newer), ErrDealerFault)

	// A dealing its reader took and kept is read again as it is, and not
	// verified again: with a verifier whose chip maker no longer answers for
	// it, it is the dealing that was taken.
	read, err := ReadDealing(both)
	require.NoError(t, err)
	require.Equal(t, a, read)
	_, err = ReadDealing([]byte("{"))
	require.ErrorContains(t, err, "decode")
	_, err = ReadDealing(bytes.Repeat([]byte(" "), MaxDealingBytes+1))
	require.ErrorContains(t, err, "a statement is at most 4194304")
	unformed := unruly(t, &Dealing{Head: Head{Schema: DealingSchema, PolicySerial: serial, PolicySHA256: x.policy, From: "custodian-2", SigningKey: KeyDigest(x.members[2].key.Public()), Place: 2, At: at},
		Redealing: x.r, Generations: []GenerationDealing{}}, x.members[2])
	_, err = ReadDealing(unformed)
	require.ErrorContains(t, err, "the opening carries 0 offers")
}

// x25519PEM is a public key of the X25519 family as a file holds it (RFC
// 7748, section 6.1): bytes, which a process under fips140=only can write
// down and cannot use.
const x25519PEM = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VuAyEAhSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n-----END PUBLIC KEY-----\n"

// What a process cannot check as another would, it holds against nobody.
// The policy names a key of the X25519 family for the machine that comes
// in, and its offer is of one. A process that has that family takes the
// dealing. A process under fips140=only does not read such a key: to it
// the offer is no offer, and it refuses the dealing — and says nothing of
// the dealer, whom every other reader finds right.
func TestDealing_WhatAProcessCannotCheckShowsNothing(t *testing.T) {
	x := newReplacement(t)
	one, two := x.members[1], x.members[2]
	offer := &Offer{Head: Head{Schema: OfferSchema, PolicySerial: serial, PolicySHA256: x.policy, From: one.id, SigningKey: KeyDigest(one.key.Public()), Place: 1, At: at},
		Asked: Asked{To: two.id, Number: bytes.Repeat([]byte{0x55}, NumberSize)}, Redealing: x.r.ID(), KeyPEM: x25519PEM}
	head := Head{Schema: DealingSchema, PolicySerial: serial, PolicySHA256: x.policy, From: two.id, SigningKey: KeyDigest(two.key.Public()), Place: 2, At: at}
	raw := unruly(t, &Dealing{Head: head, Redealing: x.r, Offers: [][]byte{unruly(t, offer, one), x.offer(3, 2)}, Generations: []GenerationDealing{}}, two)
	check := x.dealing(2)
	check.Members = func(place uint32) (Seated, bool) {
		s, ok := x.seated(place)
		if place == 1 {
			s.Suite = kms.SuiteHPKEX25519
		}
		return s, ok
	}
	_, err := ParseDealing(raw, check)
	if crypto.FIPSOnly() {
		require.ErrorContains(t, err, "this process cannot hold an offer of the member in place 1 to what the policy names for it")
		require.NotErrorIs(t, err, ErrDealerFault)
		return
	}
	require.NoError(t, err)
}

func TestAcceptance_WhatIsNotAnAcceptance(t *testing.T) {
	x := newReplacement(t)
	refs := []DealingRef{{2, strings.Repeat("d2", 32)}, {3, strings.Repeat("d3", 32)}}
	_, cm, err := keyshare.Split(x.deks[0], 2, 3, rand.Reader)
	require.NoError(t, err)
	gens := []AcceptedGeneration{{KeyID: x.kids[0], Sharing: x.old[0].ID(), Commitments: cm}, {KeyID: x.kids[1], Sharing: x.old[1].ID(), Commitments: cm}}
	one := x.members[1].maker()
	good, err := one.Accept(x.r, refs, gens, at)
	require.NoError(t, err)
	check := RedealingCheck{Check: x.check(1), Redealing: x.r}
	a, err := ParseAcceptance(good, check)
	require.NoError(t, err)
	for name, other := range otherForms(t, good) {
		_, err := ParseAcceptance(other, check)
		require.ErrorIs(t, err, ErrForm, name)
	}

	// Two generations of one number — of two chains, after a failover — are
	// accepted in one acceptance, the one whose key's ID comes first before
	// the other.
	twin := AcceptedGeneration{KeyID: twinOf(t, x.kids[1]), Sharing: x.old[1].ID(), Commitments: cm}
	ofTwins, err := one.Accept(x.r, refs, []AcceptedGeneration{gens[0], gens[1], twin}, at)
	require.NoError(t, err)
	both, err := ParseAcceptance(ofTwins, check)
	require.NoError(t, err)
	require.Equal(t, []string{x.kids[0], x.kids[1], twin.KeyID}, []string{both.Generations[0].KeyID, both.Generations[1].KeyID, both.Generations[2].KeyID})
	require.NotEqual(t, a.Says(), both.Says())

	// Two members that accept the same say the same; a member that joined
	// from another dealing, or came to other commitments, says another
	// thing.
	same, err := x.members[3].maker().Accept(x.r, refs, gens, at.Add(1))
	require.NoError(t, err)
	b, err := ParseAcceptance(same, RedealingCheck{Check: x.check(3), Redealing: x.r})
	require.NoError(t, err)
	require.Equal(t, a.Says(), b.Says())
	for name, change := range map[string]func(a *Acceptance){
		"another re-dealing":          func(a *Acceptance) { a.Redealing = strings.Repeat("00", 32) },
		"another dealing of a dealer": func(a *Acceptance) { a.Dealings = []DealingRef{refs[0], {3, strings.Repeat("ee", 32)}} },
		"another generation":          func(a *Acceptance) { a.Generations = a.Generations[:1] },
		"other commitments": func(a *Acceptance) {
			a.Generations = []AcceptedGeneration{gens[0], {KeyID: x.kids[1], Sharing: x.old[1].ID(), Commitments: x.old[1]}}
		},
		"another sharing replaced": func(a *Acceptance) {
			a.Generations = []AcceptedGeneration{{KeyID: x.kids[0], Sharing: x.old[1].ID(), Commitments: cm}, gens[1]}
		},
	} {
		other := b
		change(&other)
		require.NotEqual(t, a.Says(), other.Says(), name)
	}
	none, err := one.Accept(x.r, refs, nil, at)
	require.NoError(t, err)
	n, err := ParseAcceptance(none, check)
	require.NoError(t, err)
	require.Empty(t, n.Generations)
	require.NotEqual(t, a.Says(), n.Says())
	require.Equal(t, n.Says(), Acceptance{Redealing: n.Redealing, Dealings: n.Dealings}.Says(), "no generations, however that is written")

	for name, c := range map[string]struct {
		make func() ([]byte, error)
		says string
	}{
		"by a machine of no seat": {func() ([]byte, error) {
			m := one
			m.Place = 4
			return m.Accept(x.r, refs, gens, at)
		}, "no seat 4 in this re-dealing"},
		"of one dealing":                  {func() ([]byte, error) { return one.Accept(x.r, refs[:1], gens, at) }, "an acceptance names 1 dealings; at least 2 custodians deal"},
		"of the dealings out of order":    {func() ([]byte, error) { return one.Accept(x.r, []DealingRef{refs[1], refs[0]}, gens, at) }, "in the order of the dealers' places"},
		"of a dealing twice":              {func() ([]byte, error) { return one.Accept(x.r, []DealingRef{refs[0], refs[0]}, gens, at) }, "in the order of the dealers' places"},
		"of a dealing named by no digest": {func() ([]byte, error) { return one.Accept(x.r, []DealingRef{refs[0], {3, "the other"}}, gens, at) }, "named by dealer and digest"},
		"of what is no genome key": {func() ([]byte, error) {
			return one.Accept(x.r, refs, []AcceptedGeneration{{KeyID: "a key", Sharing: x.old[0].ID(), Commitments: cm}}, at)
		}, `an acceptance of "a key" names no genome key`},
		"of the generations newest first": {func() ([]byte, error) { return one.Accept(x.r, refs, []AcceptedGeneration{gens[1], gens[0]}, at) }, "in order — oldest first, and two of one number by their keys —, each once"},
		"of two generations of one number, the later key first": {func() ([]byte, error) {
			return one.Accept(x.r, refs, []AcceptedGeneration{gens[0], twin, gens[1]}, at)
		}, "in order — oldest first, and two of one number by their keys —, each once"},
		"of a generation twice": {func() ([]byte, error) {
			return one.Accept(x.r, refs, []AcceptedGeneration{gens[0], gens[1], gens[1]}, at)
		}, "in order — oldest first, and two of one number by their keys —, each once"},
		"of commitments that are none": {func() ([]byte, error) {
			return one.Accept(x.r, refs, []AcceptedGeneration{{KeyID: x.kids[0], Sharing: x.old[0].ID(), Commitments: keyshare.Commitments{[]byte("no point")}}}, at)
		}, "the new commitments of " + x.kids[0]},
		"of more generations than an acceptance holds": {func() ([]byte, error) { return one.Accept(x.r, refs, make([]AcceptedGeneration, MaxGenerations+1), at) }, "an acceptance of 65 generations"},
	} {
		var (
			raw []byte
			err error
		)
		require.NotPanics(t, func() { raw, err = c.make() }, name)
		require.ErrorContains(t, err, c.says, name)
		require.Nil(t, raw, name)
	}

	next := x.r
	next.Rank, next.To = 2, []Seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	// The custodian that is lost, speaking for itself: a statement a Maker
	// does not make, under its own key and its own chip. It is no member of
	// the set this re-dealing deals to.
	own := &Acceptance{Head: Head{Schema: AcceptanceSchema, PolicySerial: serial, PolicySHA256: x.policy, From: x.lost.id,
		SigningKey: KeyDigest(x.lost.key.Public()), Place: 1, At: at}, Redealing: x.r.ID(), Dealings: refs, Generations: gens}
	require.NoError(t, attest(own, x.lost.chip, tee.ProviderSimulated))
	require.NoError(t, sign(own, x.lost.key.Public(), x.lost.key.Sign))
	ownRaw, err := encode(own)
	require.NoError(t, err)
	lostCheck := x.check(1)
	lostCheck.From, lostCheck.Key = x.lost.id, x.lost.key.Public()
	lostCheck.Verifier, lostCheck.Measurements = tee.NewSimulatedVerifier(x.lost.chip.PublicKey(), x.lost.chip.Measurement()), []string{hex.EncodeToString(x.lost.chip.Measurement())}
	_, err = ParseAcceptance(ownRaw, RedealingCheck{Check: lostCheck, Redealing: x.r})
	require.ErrorContains(t, err, "custodian-1 in place 1 is no member of the set this re-dealing deals to")

	for name, c := range map[string]struct {
		raw   func() []byte
		check RedealingCheck
		says  string
	}{
		"of another re-dealing":                       {func() []byte { return good }, RedealingCheck{Check: x.check(1), Redealing: next}, "is of another re-dealing than this one"},
		"of the next re-dealing, by a member of both": {func() []byte { return same }, RedealingCheck{Check: x.check(3), Redealing: next}, "is of another re-dealing than this one"},
		"held to another member":                      {func() []byte { return good }, RedealingCheck{Check: x.check(3), Redealing: x.r}, "the statement is of reserve-1 in place 1"},
		"of a dealing where nobody deals": {func() []byte {
			raw, err := one.Accept(x.r, []DealingRef{{1, strings.Repeat("d1", 32)}, refs[0]}, gens, at)
			require.NoError(t, err)
			return raw
		}, check, "names a dealing of place 1, where no custodian of this re-dealing deals"},
		"of a dealing more than there are dealers": {func() []byte {
			raw, err := one.Accept(x.r, []DealingRef{{1, strings.Repeat("d1", 32)}, refs[0], refs[1]}, gens, at)
			require.NoError(t, err)
			return raw
		}, check, "names 3 dealings; this re-dealing has 2 dealers"},
		"by the custodian that is lost, in the name of the machine in its place": {func() []byte {
			raw, err := x.lost.maker().Accept(x.r, refs, gens, at)
			require.NoError(t, err)
			return raw
		}, check, "names the signing key"},
	} {
		_, err := ParseAcceptance(c.raw(), c.check)
		require.ErrorContains(t, err, c.says, name)
	}
}

func TestCertificate_IsTheAcceptancesOfAllSayingTheSame(t *testing.T) {
	x := newReplacement(t)
	refs := []DealingRef{{2, strings.Repeat("d2", 32)}, {3, strings.Repeat("d3", 32)}}
	gens := []AcceptedGeneration{{KeyID: x.kids[0], Sharing: x.old[0].ID(), Commitments: x.old[1]}}
	accept := func(member uint32, r Redealing, refs []DealingRef) Acceptance {
		raw, err := x.members[member].maker().Accept(r, refs, gens, at)
		require.NoError(t, err)
		a, err := ParseAcceptance(raw, RedealingCheck{Check: x.check(member), Redealing: r})
		require.NoError(t, err)
		return a
	}
	all := []Acceptance{accept(1, x.r, refs), accept(2, x.r, refs), accept(3, x.r, refs)}
	says, err := Certificate(x.r, all)
	require.NoError(t, err)
	require.Equal(t, all[2].Says(), says)

	renewal := x.r
	renewal.Rank, renewal.To = 0, renewal.From
	for name, c := range map[string]struct {
		of   []Acceptance
		says string
	}{
		"two of three":       {all[:2], "2 acceptances; the certificate is the acceptances of all 3 members"},
		"one member twice":   {[]Acceptance{all[0], all[1], all[1]}, "acceptance 3 is not that of the member in place 3"},
		"out of their order": {[]Acceptance{all[1], all[0], all[2]}, "acceptance 1 is not that of the member in place 1"},
		"one of another re-dealing": {[]Acceptance{all[0], all[1], func() Acceptance {
			a := accept(3, renewal, []DealingRef{{1, strings.Repeat("d1", 32)}, refs[0], refs[1]})
			return a
		}()}, "the acceptance of custodian-3 is of another re-dealing"},
		"one that says another thing": {[]Acceptance{all[0], all[1], accept(3, x.r, []DealingRef{refs[0], {3, strings.Repeat("ee", 32)}})}, "the acceptance of custodian-3 says another thing than that of reserve-1"},
	} {
		_, err := Certificate(x.r, c.of)
		require.ErrorContains(t, err, c.says, name)
	}
}

func TestInForce_WhatIsNoRecordOfIt(t *testing.T) {
	x := newReplacement(t)
	says := strings.Repeat("5a", 32)
	cert := []AcceptanceRef{{1, strings.Repeat("a1", 32)}, {2, strings.Repeat("a2", 32)}, {3, strings.Repeat("a3", 32)}}
	two := x.members[2].maker()
	good, err := two.PutInForce(x.r, says, cert, at)
	require.NoError(t, err)
	check := RedealingCheck{Check: x.check(2), Redealing: x.r}
	f, err := ParseInForce(good, check)
	require.NoError(t, err)
	require.Equal(t, x.r.ID(), f.Redealing)

	for name, c := range map[string]struct {
		make func() ([]byte, error)
		says string
	}{
		"of a certificate that says nothing": {func() ([]byte, error) { return two.PutInForce(x.r, "", cert, at) }, "by digests"},
		"of one acceptance":                  {func() ([]byte, error) { return two.PutInForce(x.r, says, cert[:1], at) }, "a certificate of 1 acceptances"},
		"of the acceptances out of order": {func() ([]byte, error) {
			return two.PutInForce(x.r, says, []AcceptanceRef{cert[1], cert[0], cert[2]}, at)
		}, "in the order of their places"},
		"of an acceptance named by no digest": {func() ([]byte, error) {
			return two.PutInForce(x.r, says, []AcceptanceRef{cert[0], cert[1], {3, "the third"}}, at)
		}, "by its digest"},
		"by a machine of no seat": {func() ([]byte, error) {
			m := two
			m.Place = 0
			return m.PutInForce(x.r, says, cert, at)
		}, "no seat 0 in this re-dealing"},
	} {
		var (
			raw []byte
			err error
		)
		require.NotPanics(t, func() { raw, err = c.make() }, name)
		require.ErrorContains(t, err, c.says, name)
		require.Nil(t, raw, name)
	}

	next := x.r
	next.Rank, next.To = 2, []Seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	_, err = ParseInForce(good, RedealingCheck{Check: x.check(2), Redealing: next})
	require.ErrorContains(t, err, "is of another re-dealing than this one")
	_, err = ParseInForce(good, RedealingCheck{Check: x.check(3), Redealing: x.r})
	require.ErrorContains(t, err, "the statement is of custodian-2 in place 2")
	short, err := two.PutInForce(x.r, says, cert[:2], at)
	require.NoError(t, err)
	_, err = ParseInForce(short, check)
	require.ErrorContains(t, err, "names 2 acceptances; the new set has 3 members")
	// The custodian that is lost is no member of the new set: its record,
	// made in the name of the machine in its place, is not that machine's.
	stale, err := x.lost.maker().PutInForce(x.r, says, cert, at)
	require.NoError(t, err)
	_, err = ParseInForce(stale, RedealingCheck{Check: x.check(1), Redealing: x.r})
	require.ErrorContains(t, err, "names the signing key")
	_, err = ParseInForce(bytes.Repeat([]byte(" "), MaxBytes+1), check)
	require.ErrorContains(t, err, "a statement is at most 65536")
}

// handmade is a statement as a machine could sign it without this
// package's Maker: under its key and its chip's report, whatever it says.
func handmade(t *testing.T, s said, m *machine) ([]byte, error) {
	t.Helper()
	if err := attest(s, m.chip, tee.ProviderSimulated); err != nil {
		return nil, err
	}
	if err := sign(s, m.key.Public(), m.key.Sign); err != nil {
		return nil, err
	}
	return encode(s)
}

// What a Maker never makes is refused when it is read, and when it is
// made: a statement is held to its form before its chip reports on it.
func TestRedealing_StatementsAMakerDoesNotMake(t *testing.T) {
	x := newReplacement(t)
	two := x.members[2]
	head := func(schema string) Head {
		return Head{Schema: schema, PolicySerial: serial, PolicySHA256: x.policy, From: two.id, SigningKey: KeyDigest(two.key.Public()), Place: 2, At: at}
	}
	refs := []DealingRef{{2, strings.Repeat("d2", 32)}, {3, strings.Repeat("d3", 32)}}
	cert := []AcceptanceRef{{1, strings.Repeat("a1", 32)}, {2, strings.Repeat("a2", 32)}, {3, strings.Repeat("a3", 32)}}
	other := x.r
	other.PolicySerial++
	for name, c := range map[string]struct {
		s    said
		says string
	}{
		"a dealing under another policy than its re-dealing's": {&Dealing{Head: head(DealingSchema), Redealing: other, Offers: x.offers(2), Generations: []GenerationDealing{}}, "a dealing is under the policy of its re-dealing"},
		"a dealing under the schema of an acceptance":          {&Dealing{Head: head(AcceptanceSchema), Redealing: x.r, Offers: x.offers(2), Generations: []GenerationDealing{}}, `schema "vault-genome/custody-acceptance/v1", want "vault-genome/custody-dealing/v1"`},
		"a dealing of a re-dealing that is none":               {&Dealing{Head: head(DealingSchema), Redealing: Redealing{PolicySerial: serial, PolicySHA256: x.policy, From: x.r.From, To: x.r.To}, Offers: x.offers(2), Generations: []GenerationDealing{}}, "a renewal deals to the set that holds the shares"},
		"an acceptance of a re-dealing named by no digest":     {&Acceptance{Head: head(AcceptanceSchema), Redealing: "the first", Dealings: refs}, "an acceptance names its re-dealing by a digest"},
		"an acceptance under the schema of a dealing":          {&Acceptance{Head: head(DealingSchema), Redealing: x.r.ID(), Dealings: refs}, `schema "vault-genome/custody-dealing/v1", want "vault-genome/custody-acceptance/v1"`},
		"an acceptance of a dealer of no place":                {&Acceptance{Head: head(AcceptanceSchema), Redealing: x.r.ID(), Dealings: []DealingRef{{0, refs[0].SHA256}, refs[1]}}, "named by dealer and digest"},
		"a record in force of a re-dealing named by no digest": {&InForce{Head: head(InForceSchema), Redealing: "the first", Says: strings.Repeat("5a", 32), Acceptances: cert}, "by digests"},
		"a record in force under the schema of an acceptance":  {&InForce{Head: head(AcceptanceSchema), Redealing: x.r.ID(), Says: strings.Repeat("5a", 32), Acceptances: cert}, `want "vault-genome/custody-in-force/v1"`},
		"a record in force of more acceptances than a set has": {&InForce{Head: head(InForceSchema), Redealing: x.r.ID(), Says: strings.Repeat("5a", 32), Acceptances: make([]AcceptanceRef, keyshare.MaxShares+1)}, "a certificate of 256 acceptances"},
	} {
		raw, err := handmade(t, c.s, two)
		require.ErrorContains(t, err, c.says, name)
		require.Nil(t, raw, name)
	}
	// Nor does a Maker say anything of a re-dealing that is none: a renewal
	// with a seat changed.
	none := x.r
	none.Rank = 0
	_, err := two.maker().Accept(none, refs, nil, at)
	require.ErrorContains(t, err, "a renewal deals to the set that holds the shares")
	_, err = two.maker().PutInForce(none, strings.Repeat("5a", 32), cert, at)
	require.ErrorContains(t, err, "a renewal deals to the set that holds the shares")
	// And one that is well formed, of a machine that the re-dealing does not
	// seat where it says: a dealing by custodian 2 from place 3.
	d := &Dealing{Head: head(DealingSchema), Redealing: x.r, Offers: x.offers(2), Generations: []GenerationDealing{}}
	d.Place = 3
	_, err = handmade(t, d, two)
	require.ErrorContains(t, err, "custodian-2 in place 3 does not deal in this re-dealing")
	// What is no statement at all.
	check := RedealingCheck{Check: x.check(2), Redealing: x.r}
	_, err = ParseAcceptance([]byte("{"), check)
	require.ErrorContains(t, err, "decode")
	_, err = ParseInForce([]byte("{"), check)
	require.ErrorContains(t, err, "decode")
	_, err = ParseDealing([]byte("{"), x.dealing(2))
	require.ErrorContains(t, err, "decode")
	_, err = ParseAcceptance(bytes.Repeat([]byte(" "), MaxDealingBytes+1), check)
	require.ErrorContains(t, err, "a statement is at most")
	// A record in force is no acceptance, and an acceptance no dealing:
	// each has fields the other does not.
	inForce, err := two.maker().PutInForce(x.r, strings.Repeat("5a", 32), cert, at)
	require.NoError(t, err)
	_, err = ParseAcceptance(inForce, check)
	require.ErrorContains(t, err, "decode")
	acceptance, err := two.maker().Accept(x.r, refs, nil, at)
	require.NoError(t, err)
	_, err = ParseDealing(acceptance, x.dealing(2))
	require.ErrorContains(t, err, "decode")
	_, err = ParseInForce(acceptance, check)
	require.ErrorContains(t, err, "decode")
}

// The dealing by which a dealer opens a re-dealing says which sharings it
// holds a share of: under its signature with the rest, the generations
// oldest first and under each its sharings, each once, each with its
// commitments — and only an opening says it. A dealing of a generation
// that the opening names deals one of the sharings named for it, or the
// two together show their dealer wrong, whoever reads them.
func TestDealing_AnOpeningSaysWhatItsDealerHolds(t *testing.T) {
	x := newReplacement(t)
	gens, _ := x.dealt(2)
	two := x.members[2]
	// Sharings that re-dealings made, of which the rig deals nothing.
	other := func() keyshare.Commitments {
		_, cm, err := keyshare.Split(make([]byte, 32), 2, 3, rand.Reader)
		require.NoError(t, err)
		return cm
	}
	foreign, later := other(), other()
	made := foreign.ID()
	// The dealer holds the first generation by two sharings — one in force
	// for it, and one it has joined that is not yet —, and the second by one.
	holds := []Holding{
		{KeyID: x.kids[0], Sharing: made, Commitments: foreign},
		{KeyID: x.kids[0], Sharing: later.ID(), Commitments: later},
		{KeyID: x.kids[1], Sharing: x.old[1].ID(), Commitments: x.old[1]},
	}
	raw, err := two.maker().Open(x.r, x.offers(2), holds, at)
	require.NoError(t, err)
	opening, err := ParseDealing(raw, x.dealing(2))
	require.NoError(t, err)
	require.Equal(t, holds, opening.Holds)
	require.Empty(t, opening.Generations)
	// The sharings of a generation, in the opening's order, each with its
	// commitments: whoever reads the opening has what a share of any of
	// them is held to.
	require.Equal(t, holds[:2], opening.Held(x.kids[0]))
	require.Equal(t, holds[2:], opening.Held(x.kids[1]))
	require.Equal(t, made, opening.Held(x.kids[0])[0].Commitments.ID())
	unnamed := bundle.NewKeyID("sha256:"+strings.Repeat("00", 32), 6, make([]byte, 32))
	require.Empty(t, opening.Held(unnamed))
	// A machine that kept it reads the same.
	kept, err := ReadDealing(raw)
	require.NoError(t, err)
	require.Equal(t, holds, kept.Holds)
	// What it says is under its signature: with another sharing in its
	// place it is nobody's statement, and shows nothing of the dealer.
	_, err = ParseDealing(bytes.Replace(raw, []byte(made), []byte(strings.Repeat("ef", 32)), 1), x.dealing(2))
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrDealerFault)

	// A dealer that holds nothing by a re-dealing names nothing: its opening
	// is the dealing of no generation, with no word of what it holds.
	bare, err := two.maker().Open(x.r, x.offers(2), nil, at)
	require.NoError(t, err)
	require.NotContains(t, string(bare), `"holds"`)
	plain, err := ParseDealing(bare, x.dealing(2))
	require.NoError(t, err)
	require.Empty(t, plain.Holds)
	require.Empty(t, plain.Generations)
	// A dealer opens a re-dealing once, whatever each opening says it holds.
	require.ErrorIs(t, x.dealing(2).Twice(raw, bare), ErrDealerFault)

	// As many sharings of one generation as may be, and as many generations.
	full := make([]Holding, MaxHeld)
	for i := range full {
		cm := other()
		full[i] = Holding{KeyID: x.kids[0], Sharing: cm.ID(), Commitments: cm}
	}
	_, err = two.maker().Open(x.r, x.offers(2), full, at)
	require.NoError(t, err)
	wide := make([]Holding, MaxGenerations)
	for i := range wide {
		wide[i] = Holding{KeyID: bundle.NewKeyID("sha256:"+strings.Repeat("00", 32), uint64(10+i), make([]byte, 32)), Sharing: made, Commitments: foreign}
	}
	_, err = two.maker().Open(x.r, x.offers(2), wide, at)
	require.NoError(t, err)

	// Two generations of one number — of two chains, after a failover —, each
	// held by a sharing a re-dealing made: the opening names both, the one
	// whose key's ID comes first before the other.
	too := Holding{KeyID: twinOf(t, x.kids[1]), Sharing: made, Commitments: foreign}
	paired := []Holding{holds[0], holds[1], holds[2], too}
	ofTwins, err := two.maker().Open(x.r, x.offers(2), paired, at)
	require.NoError(t, err)
	named, err := ParseDealing(ofTwins, x.dealing(2))
	require.NoError(t, err)
	require.Equal(t, paired, named.Holds)
	require.Equal(t, paired[3:], named.Held(too.KeyID))
	require.Equal(t, paired[2:3], named.Held(x.kids[1]))

	// What no opening says: a Maker makes none of these, and one that its
	// dealer signed all the same shows the dealer wrong by itself.
	head := Head{Schema: DealingSchema, PolicySerial: serial, PolicySHA256: x.policy, From: two.id, SigningKey: KeyDigest(two.key.Public()), Place: 2, At: at}
	one := other()
	many := append(slices.Clone(wide), Holding{KeyID: bundle.NewKeyID("sha256:"+strings.Repeat("00", 32), uint64(10+len(wide)), make([]byte, 32)), Sharing: made, Commitments: foreign})
	// What is of the size of commitments and is no point of the curve.
	junk := keyshare.Commitments{make([]byte, len(foreign[0])), make([]byte, len(foreign[1]))}
	once := "names each sharing of " + x.kids[0] + " that its dealer holds a share of once, and at most 4 of them"
	for name, c := range map[string]struct {
		holds []Holding
		says  string
	}{
		"the newest generation first":                        {[]Holding{holds[2], holds[0]}, "are in order — oldest first, and two of one number by their keys —, the sharings of each together"},
		"two generations of one number, the later key first": {[]Holding{holds[0], too, holds[2]}, "are in order — oldest first, and two of one number by their keys —, the sharings of each together"},
		"the sharings of a generation apart":                 {[]Holding{holds[0], holds[2], holds[1]}, "are in order — oldest first, and two of one number by their keys —, the sharings of each together"},
		"a sharing of a generation twice":                    {[]Holding{holds[0], holds[0]}, once},
		"a sharing twice, with another between":              {[]Holding{holds[0], holds[1], holds[0]}, once},
		"more sharings of a generation than may be":          {append(slices.Clone(full), Holding{KeyID: x.kids[0], Sharing: one.ID(), Commitments: one}), once},
		"what is no genome key":                              {[]Holding{{KeyID: "a-key", Sharing: made, Commitments: foreign}}, "which is no genome key, or names no sharing of it"},
		"what is no sharing":                                 {[]Holding{{KeyID: x.kids[0], Sharing: "the sentinel's", Commitments: foreign}}, "which is no genome key, or names no sharing of it"},
		"a sharing with no commitments":                      {[]Holding{{KeyID: x.kids[0], Sharing: made}}, "names the sharing " + made[:12] + " of " + x.kids[0] + ", and what it carries with it are not the commitments of that sharing"},
		"a sharing with those of another":                    {[]Holding{{KeyID: x.kids[0], Sharing: made, Commitments: x.old[1]}}, "are not the commitments of that sharing"},
		"a sharing with one commitment of its two":           {[]Holding{{KeyID: x.kids[0], Sharing: foreign[:1].ID(), Commitments: foreign[:1]}}, "are not the commitments of that sharing"},
		"commitments that are no points":                     {[]Holding{{KeyID: x.kids[0], Sharing: junk.ID(), Commitments: junk}}, "are not the commitments of that sharing"},
		"more generations than a re-dealing deals":           {many, "names more generations its dealer holds than 64"},
		"the second sharing of a generation unsound":         {[]Holding{holds[0], {KeyID: x.kids[0], Sharing: later.ID(), Commitments: x.old[1]}}, "are not the commitments of that sharing"},
	} {
		_, err := two.maker().Open(x.r, x.offers(2), c.holds, at)
		require.ErrorContains(t, err, c.says, name)
		_, err = ParseDealing(unruly(t, &Dealing{Head: head, Redealing: x.r, Offers: x.offers(2), Holds: c.holds, Generations: []GenerationDealing{}}, two), x.dealing(2))
		require.ErrorContains(t, err, c.says, name)
		require.ErrorIs(t, err, ErrDealerFault, name)
	}
	// Only an opening says it.
	_, err = ParseDealing(unruly(t, &Dealing{Head: head, Redealing: x.r, Offers: x.offers(2), Holds: holds, Generations: gens}, two), x.dealing(2))
	require.ErrorContains(t, err, "a dealing that deals a generation says nothing of what its dealer holds")
	require.ErrorIs(t, err, ErrDealerFault)

	// A dealing held to its dealer's opening. The rig's dealings deal each
	// generation by the sharing the rig split it into: the first is none of
	// the sharings the opening names for it, the second is the one named.
	dealt := func(m *machine, place uint32, gens []GenerationDealing) Dealing {
		raw, err := m.maker().Deal(x.r, gens, at)
		require.NoError(t, err)
		d, err := ParseDealing(raw, x.dealing(place))
		require.NoError(t, err)
		return d
	}
	both := dealt(two, 2, gens)
	err = Opened(opening, both)
	require.ErrorIs(t, err, ErrDealerFault)
	require.ErrorContains(t, err, "custodian-2 says in its opening which sharings of "+x.kids[0]+" it holds a share of, and deals the sharing "+x.old[0].ID()[:12]+" of it, which is none of them")
	require.NoError(t, Opened(opening, dealt(two, 2, gens[1:])), "the generation dealt by the sharing its opening names")
	// Either of the sharings the opening names for a generation: the one
	// named first, and the one named last.
	for _, cm := range []keyshare.Commitments{foreign, later} {
		of := slices.Clone(gens)
		of[0].Sharing = cm.ID()
		require.NoError(t, Opened(opening, dealt(two, 2, of)), "the sharing %.12s", cm.ID())
	}
	// And none that it names for another generation.
	of := slices.Clone(gens)
	of[0].Sharing = x.old[1].ID()
	require.ErrorIs(t, Opened(opening, dealt(two, 2, of)), ErrDealerFault)
	require.NoError(t, Opened(plain, both), "an opening that names nothing says nothing of a dealing")
	// What is no opening and its dealing shows nothing.
	gens3, _ := x.dealt(3)
	require.ErrorContains(t, Opened(opening, dealt(x.members[3], 3, gens3)), "the opening and the dealing are not of one dealer in one re-dealing")
	next := x.r
	next.Rank, next.To = 2, []Seat{{1, "reserve-2"}, {2, "custodian-2"}, {3, "custodian-3"}}
	elsewhere := both
	elsewhere.Redealing = next
	require.ErrorContains(t, Opened(opening, elsewhere), "the opening and the dealing are not of one dealer in one re-dealing")
	another := both
	another.Place = 3
	require.ErrorContains(t, Opened(opening, another), "the opening and the dealing are not of one dealer in one re-dealing")
	renamed := both
	renamed.From = "custodian-3"
	require.ErrorContains(t, Opened(opening, renamed), "the opening and the dealing are not of one dealer in one re-dealing")
	require.ErrorContains(t, Opened(both, both), "what is given for an opening deals a generation")
}
