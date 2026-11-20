// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package escrow

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// redealing is a key held 2 of 3 by custodians 1, 2 and 3, with custodian
// 1 lost: custodians 2 and 3 each deal their own share to the new set —
// themselves, and the machine that takes place 1.
type redealing struct {
	kid      string
	dek      []byte
	old      keyshare.Commitments
	dealings map[uint32]keyshare.Dealing
	// subs are the sub-shares by dealer, then by member.
	subs map[uint32]map[uint32]keyshare.SubShare
}

func newRedealing(t *testing.T) redealing {
	t.Helper()
	kid, dek := sealed(t)
	shares, old, err := keyshare.Split(dek, 2, 3, rand.Reader)
	require.NoError(t, err)
	r := redealing{kid: kid, dek: dek, old: old, dealings: map[uint32]keyshare.Dealing{}, subs: map[uint32]map[uint32]keyshare.SubShare{}}
	for _, dealer := range []uint32{2, 3} {
		subs, dealing, err := keyshare.Deal(shares[dealer-1], old, 2, []uint32{1, 2, 3}, rand.Reader)
		require.NoError(t, err)
		r.dealings[dealer], r.subs[dealer] = dealing, map[uint32]keyshare.SubShare{}
		for _, ss := range subs {
			r.subs[dealer][ss.Index] = ss
		}
	}
	return r
}

// where is the place of the sub-share of that dealer for that member.
func (r redealing) where(dealer, member uint32) SubShareContext {
	return SubShareContext{Redealing: strings.Repeat("5a", 32), KeyID: r.kid, Sharing: r.old.ID(), Dealer: dealer, Member: member, Dealing: r.dealings[dealer].ID()}
}

// Each dealer's sub-shares travel in envelopes to keys the members made for
// them. Every member opens its own, holds each to its dealer's commitments,
// and joins them into its share of the new sharing; any two of the new set
// then give the key, which was assembled nowhere on the way — under every
// suite.
func TestSubShare_TheNewSetIsDealtThroughEnvelopes(t *testing.T) {
	for _, suite := range kms.CurrentSuites() {
		if !suite.Available() {
			continue
		}
		t.Run(string(suite), func(t *testing.T) {
			r := newRedealing(t)
			dealings := []keyshare.Dealing{r.dealings[2], r.dealings[3]}
			var shares []keyshare.Share
			var sharing keyshare.Commitments
			for _, member := range []uint32{1, 2, 3} {
				var subs []keyshare.SubShare
				for _, dealer := range []uint32{2, 3} {
					// A key of the member's for this dealer, and for nothing else.
					key := mustKey(t, suite)
					env, err := SealSubShare(r.subs[dealer][member], key.PublicKey(), r.where(dealer, member))
					require.NoError(t, err)
					require.Equal(t, SealedSubShare{Member: member, Key: KeyTag(key.PublicKey()), Suite: string(suite), Ciphertext: env.Ciphertext}, env)
					ss, err := env.Open(key, r.where(dealer, member))
					require.NoError(t, err)
					require.Equal(t, r.subs[dealer][member].Bytes(), ss.Bytes())
					require.NoError(t, r.dealings[dealer].Check(r.old, ss))
					subs = append(subs, ss)
				}
				share, cm, err := keyshare.Join(r.old, dealings, subs)
				require.NoError(t, err)
				shares, sharing = append(shares, share), cm
			}
			require.NotEqual(t, r.old.ID(), sharing.ID())
			for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
				key, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, sharing)
				require.NoError(t, err)
				require.Equal(t, r.dek, key)
			}
		})
	}
}

// An envelope opens with the key it was sealed to, at the place it belongs,
// and nowhere else.
func TestSubShare_AnEnvelopeMovedDoesNotOpen(t *testing.T) {
	r := newRedealing(t)
	key, other := mustKey(t, writes(t)), mustKey(t, writes(t))
	at := r.where(2, 1)
	env, err := SealSubShare(r.subs[2][1], key.PublicKey(), at)
	require.NoError(t, err)
	_, err = env.Open(key, at)
	require.NoError(t, err)

	second := newRedealing(t)
	for name, c := range map[string]struct {
		move func(e *SealedSubShare, c *SubShareContext)
		says string
	}{
		"to another re-dealing":            {func(_ *SealedSubShare, c *SubShareContext) { c.Redealing = strings.Repeat("6b", 32) }, "open the sub-share of dealer 2 for member 1"},
		"to another generation":            {func(_ *SealedSubShare, c *SubShareContext) { c.KeyID = second.kid }, "open the sub-share"},
		"to another sharing of the key":    {func(_ *SealedSubShare, c *SubShareContext) { c.Sharing = second.old.ID() }, "open the sub-share"},
		"to another dealing of the dealer": {func(_ *SealedSubShare, c *SubShareContext) { c.Dealing = r.dealings[3].ID() }, "open the sub-share"},
		"to another dealer":                {func(_ *SealedSubShare, c *SubShareContext) { c.Dealer = 3 }, "open the sub-share of dealer 3 for member 1"},
		"to another member, by the place":  {func(_ *SealedSubShare, c *SubShareContext) { c.Member = 3 }, "the envelope is of a sub-share for member 1, not for member 3"},
		"to another member, by both":       {func(e *SealedSubShare, c *SubShareContext) { e.Member, c.Member = 3, 3 }, "open the sub-share of dealer 2 for member 3"},
		"a byte of it changed":             {func(e *SealedSubShare, _ *SubShareContext) { e.Ciphertext[len(e.Ciphertext)-1] ^= 1 }, "open the sub-share"},
		"cut short":                        {func(e *SealedSubShare, _ *SubShareContext) { e.Ciphertext = e.Ciphertext[:len(e.Ciphertext)-1] }, "open the sub-share"},
		"said to be under another suite":   {func(e *SealedSubShare, _ *SubShareContext) { e.Suite = "no-such-suite" }, `the sub-share is under KEM suite "no-such-suite"`},
		"said to be under the suite of an earlier release": {func(e *SealedSubShare, _ *SubShareContext) { e.Suite = string(earlier(t, key.Suite())) },
			fmt.Sprintf("one sealed to the key it is opened with is under %q", key.Suite())},
	} {
		t.Run(name, func(t *testing.T) {
			e, c2 := env, at
			e.Ciphertext = bytes.Clone(env.Ciphertext)
			c.move(&e, &c2)
			_, err := e.Open(key, c2)
			require.ErrorContains(t, err, c.says)
		})
	}
	_, err = env.Open(other, at)
	require.ErrorIs(t, err, ErrNotThisKey)
	// Another key said to be the one: the tag is the envelope's to say, and
	// what opens is the key.
	lie := env
	lie.Key = KeyTag(other.PublicKey())
	_, err = lie.Open(other, at)
	require.ErrorContains(t, err, "open the sub-share")
	_, err = env.Open(nil, at)
	require.ErrorContains(t, err, "no private key")
}

// What an envelope holds is the sub-share its place names. A dealer that
// puts another member's sub-share, or another dealer's, into an envelope is
// found by the member that opens it.
func TestSubShare_AnEnvelopeThatHoldsAnotherSubShare(t *testing.T) {
	r := newRedealing(t)
	key := mustKey(t, writes(t))
	at := r.where(2, 1)
	for name, c := range map[string]struct {
		inside keyshare.SubShare
		says   string
	}{
		"another member's": {r.subs[2][3], "the envelope of dealer 2 for member 1 holds a sub-share of dealer 2 for member 3"},
		"another dealer's": {r.subs[3][1], "the envelope of dealer 2 for member 1 holds a sub-share of dealer 3 for member 1"},
		"no sub-share":     {keyshare.SubShare{}, "the sub-share of dealer 2 for member 1"},
	} {
		t.Run(name, func(t *testing.T) {
			pt := c.inside.Bytes()
			if name == "no sub-share" {
				pt = []byte("not a sub-share")
			}
			ct, err := key.Suite().Wrap(kms.PurposeEscrowSubShare, pt, key.PublicKey().Bytes(), at.aad())
			require.NoError(t, err)
			_, err = SealedSubShare{Member: 1, Key: KeyTag(key.PublicKey()), Suite: string(key.Suite()), Ciphertext: ct}.Open(key, at)
			require.ErrorContains(t, err, c.says)
		})
	}
	// And a share of the key sealed as a share is no sub-share: another
	// purpose opens nothing here.
	ct, err := key.Suite().Wrap(kms.PurposeEscrowShare, r.subs[2][1].Bytes(), key.PublicKey().Bytes(), at.aad())
	require.NoError(t, err)
	_, err = SealedSubShare{Member: 1, Key: KeyTag(key.PublicKey()), Suite: string(key.Suite()), Ciphertext: ct}.Open(key, at)
	require.ErrorContains(t, err, "open the sub-share")
}

// earlier is the suite of an earlier release in the family of a suite this
// build writes: opened by this build where a document of that release is
// read, and never written.
func earlier(t *testing.T, suite kms.Suite) kms.Suite {
	t.Helper()
	for _, s := range kms.AllSuites() {
		if s.ReadOnly() && s.SameFamily(suite) {
			return s
		}
	}
	t.Fatalf("no earlier suite in the family of %s", suite)
	return ""
}

// A key that names the suite of an earlier release — one read from a file
// of that release — is sealed to under the suite this build writes for its
// family, and the envelope says that suite: there is one way an envelope
// to a key is made, whatever the key calls itself.
func TestSubShare_IsUnderTheSuiteThisBuildWrites(t *testing.T) {
	r := newRedealing(t)
	fresh := mustKey(t, writes(t))
	old, err := NewPrivateKey(earlier(t, fresh.Suite()), fresh.Bytes())
	require.NoError(t, err)
	require.NotEqual(t, fresh.Suite(), old.Suite())
	at := r.where(2, 1)
	env, err := SealSubShare(r.subs[2][1], old.PublicKey(), at)
	require.NoError(t, err)
	require.Equal(t, string(fresh.Suite()), env.Suite)
	for _, key := range []*PrivateKey{old, fresh} {
		ss, err := env.Open(key, at)
		require.NoError(t, err)
		require.Equal(t, r.subs[2][1].Bytes(), ss.Bytes())
	}
}

func TestSubShare_WhatIsNotSealed(t *testing.T) {
	r := newRedealing(t)
	key := mustKey(t, writes(t))
	good := r.where(2, 1)
	for name, c := range map[string]struct {
		change func(c *SubShareContext)
		says   string
	}{
		"no re-dealing":           {func(c *SubShareContext) { c.Redealing = "" }, "each named by a digest"},
		"a re-dealing by a name":  {func(c *SubShareContext) { c.Redealing = "the first" }, "each named by a digest"},
		"a sharing in upper case": {func(c *SubShareContext) { c.Sharing = strings.ToUpper(c.Sharing) }, "each named by a digest"},
		"no dealing":              {func(c *SubShareContext) { c.Dealing = "" }, "each named by a digest"},
		"a dealer with no index":  {func(c *SubShareContext) { c.Dealer = 0 }, "a sub-share of dealer 0 for member 1"},
		"a member past the last":  {func(c *SubShareContext) { c.Member = keyshare.MaxShares + 1 }, "a sub-share of dealer 2 for member 256"},
		"no key of a generation":  {func(c *SubShareContext) { c.KeyID = "a key" }, `"a key" is not a genome key id`},
		"another dealer's place":  {func(c *SubShareContext) { c.Dealer = 3; c.Dealing = r.dealings[3].ID() }, "a sub-share of dealer 2 for member 1 is not sealed as one of dealer 3 for member 1"},
		"another member's place":  {func(c *SubShareContext) { c.Member = 3 }, "a sub-share of dealer 2 for member 1 is not sealed as one of dealer 2 for member 3"},
	} {
		t.Run(name, func(t *testing.T) {
			at := good
			c.change(&at)
			_, err := SealSubShare(r.subs[2][1], key.PublicKey(), at)
			require.ErrorContains(t, err, c.says)
			if !strings.Contains(c.says, "is not sealed as") {
				_, err = SealedSubShare{Member: at.Member}.Open(key, at)
				require.ErrorContains(t, err, c.says)
			}
		})
	}
	_, err := SealSubShare(r.subs[2][1], PublicKey{}, good)
	require.ErrorContains(t, err, "no key of member 1 to seal a sub-share to")
}
