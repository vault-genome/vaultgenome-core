// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package escrow

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// writes is the suite the default profile writes under in this process:
// X25519, or P-384 under fips140=only.
func writes(t *testing.T) kms.Suite {
	t.Helper()
	p, err := kms.ParseProfile("")
	require.NoError(t, err)
	return p.Writes()
}

func custodians(t *testing.T, suites ...kms.Suite) ([]*PrivateKey, []PublicKey) {
	t.Helper()
	keys, pubs := make([]*PrivateKey, len(suites)), make([]PublicKey, len(suites))
	for i, s := range suites {
		keys[i] = mustKey(t, s)
		pubs[i] = keys[i].PublicKey()
	}
	return keys, pubs
}

// Each custodian opens its own share and no other; any two of three give
// the key back and the document says nothing more to anyone — under every
// suite, and with custodians under different suites in one dealing.
func TestSealShares_EachCustodianOpensItsOwn(t *testing.T) {
	var mixed []kms.Suite
	for _, suite := range kms.CurrentSuites() {
		if suite.Available() {
			mixed = append(mixed, suite)
		}
	}
	cases := map[string][]kms.Suite{"one suite each": mixed}
	for _, suite := range mixed {
		cases[string(suite)] = []kms.Suite{suite, suite, suite}
	}
	for name, suites := range cases {
		t.Run(name, func(t *testing.T) {
			if len(suites) < 2 {
				t.Skip("fewer than two suites available")
			}
			kid, dek := sealed(t)
			keys, pubs := custodians(t, suites...)
			doc, err := SealShares(dek, kid, 2, pubs, rand.Reader)
			require.NoError(t, err)
			require.Equal(t, SharesSchema, doc.Schema)
			require.Equal(t, keyshare.Scheme, doc.Scheme)
			require.Equal(t, doc.Commitments.ID(), doc.Sharing)
			require.Len(t, doc.Shares, len(suites))

			raw, err := doc.Marshal()
			require.NoError(t, err)
			require.NotContains(t, string(raw), string(dek))
			back, err := ParseShares(raw)
			require.NoError(t, err)
			require.Equal(t, doc, back)

			opened := make([]keyshare.Share, len(keys))
			for i, k := range keys {
				require.Equal(t, KeyTag(k.PublicKey()), back.Custodians()[i])
				opened[i], err = back.Open(k)
				require.NoError(t, err)
				require.EqualValues(t, i+1, opened[i].Index)
			}
			for a := 0; a < len(opened); a++ {
				for b := a + 1; b < len(opened); b++ {
					got, err := keyshare.Combine([]keyshare.Share{opened[a], opened[b]}, back.Commitments)
					require.NoError(t, err)
					require.Equal(t, dek, got)
				}
			}
			stranger := mustKey(t, suites[0])
			_, err = back.Open(stranger)
			require.ErrorIs(t, err, ErrNoShare)
			_, err = back.Open(nil)
			require.ErrorContains(t, err, "no escrow private key")
		})
	}
}

// What cannot be a dealing is refused when it is made: a key that is not
// the one named, a threshold of one, fewer custodians than the threshold,
// a custodian without a key, and one key named for two custodians.
func TestSealShares_Refusals(t *testing.T) {
	kid, dek := sealed(t)
	_, pubs := custodians(t, writes(t), writes(t), writes(t))

	wrong := append([]byte{}, dek...)
	wrong[0] ^= 1
	_, err := SealShares(wrong, kid, 2, pubs, rand.Reader)
	require.ErrorContains(t, err, "this key is not")

	_, err = SealShares(dek, kid, 1, pubs, rand.Reader)
	require.ErrorContains(t, err, "the threshold is at least 2")
	_, err = SealShares(dek, kid, 4, pubs, rand.Reader)
	require.ErrorContains(t, err, "the threshold is at least 2")
	_, err = SealShares(dek, kid, 2, pubs[:1], rand.Reader)
	require.ErrorContains(t, err, "the threshold is at least 2")

	_, err = SealShares(dek, kid, 2, []PublicKey{pubs[0], {}, pubs[2]}, rand.Reader)
	require.ErrorContains(t, err, "custodian 2 has no escrow public key")
	_, err = SealShares(dek, kid, 2, []PublicKey{pubs[0], pubs[1], pubs[0]}, rand.Reader)
	require.ErrorContains(t, err, "named for two custodians")

	// a source of randomness that fails, and a key the suite cannot
	// encapsulate to (none can be made through this package's own doors):
	// the dealing fails whole, and no share of it is returned
	_, err = SealShares(dek, kid, 2, pubs, iotest.ErrReader(errors.New("entropy source: input/output error")))
	require.ErrorContains(t, err, "escrow: seal shares: keyshare: random bytes: entropy source")
	broken := PublicKey{suite: pubs[1].suite, raw: []byte{1, 2, 3}}
	doc, err := SealShares(dek, kid, 2, []PublicKey{pubs[0], broken, pubs[2]}, rand.Reader)
	require.ErrorContains(t, err, "escrow: seal share 2")
	require.Empty(t, doc.Shares)

	// the same check, before anything is split
	require.NoError(t, CheckCustodians(2, pubs))
	require.NoError(t, CheckCustodians(3, pubs))
	require.ErrorContains(t, CheckCustodians(0, pubs), "custody of 0 of 3")
	tooMany := make([]PublicKey, keyshare.MaxShares+1)
	for i := range tooMany {
		tooMany[i] = pubs[0]
	}
	require.ErrorContains(t, CheckCustodians(2, tooMany), "at most 255 custodians")
}

// A document changed anywhere does not give a custodian a share: the
// form is held first, each envelope is bound to its place, and what opens
// is held to the commitments.
func TestShares_AChangedDocumentOpensNothing(t *testing.T) {
	kid, dek := sealed(t)
	otherKid, otherDEK := sealed(t)
	keys, pubs := custodians(t, writes(t), writes(t), writes(t))
	doc, err := SealShares(dek, kid, 2, pubs, rand.Reader)
	require.NoError(t, err)
	other, err := SealShares(otherDEK, otherKid, 2, pubs, rand.Reader)
	require.NoError(t, err)
	again, err := SealShares(dek, kid, 2, pubs, rand.Reader)
	require.NoError(t, err)
	require.NotEqual(t, doc.Sharing, again.Sharing, "two dealings of one key are two sharings")

	clone := func() Shares {
		raw, err := json.Marshal(doc)
		require.NoError(t, err)
		var c Shares
		require.NoError(t, json.Unmarshal(raw, &c))
		return c
	}
	for name, c := range map[string]struct {
		change func(*Shares)
		want   string
	}{
		"another schema":           {func(d *Shares) { d.Schema = "vault-genome/key-shares/v0" }, "schema"},
		"not a key id":             {func(d *Shares) { d.KeyID = "genome" }, "not a genome key id"},
		"another scheme":           {func(d *Shares) { d.Scheme = "shamir-gf256" }, "of scheme"},
		"a threshold of one":       {func(d *Shares) { d.Threshold = 1 }, "threshold of 1"},
		"a threshold not its own":  {func(d *Shares) { d.Threshold = 3 }, "threshold of 3"},
		"fewer shares than needed": {func(d *Shares) { d.Shares = d.Shares[:1] }, "has 1 shares"},
		"another sharing's name":   {func(d *Shares) { d.Sharing = again.Sharing }, "commitments are another's"},
		"shares out of order":      {func(d *Shares) { d.Shares[0], d.Shares[1] = d.Shares[1], d.Shares[0] }, "order of their indices"},
		"an index changed":         {func(d *Shares) { d.Shares[2].Index = 9 }, "order of their indices"},
		"a custodian named twice":  {func(d *Shares) { d.Shares[1].Custodian = d.Shares[0].Custodian }, "already has a share"},
		"no custodian":             {func(d *Shares) { d.Shares[1].Custodian = "" }, "names no custodian"},
		"an unknown suite":         {func(d *Shares) { d.Shares[1].Suite = "hpke-none" }, "unknown KEM suite"},
		"an empty share":           {func(d *Shares) { d.Shares[1].Ciphertext = nil }, "is empty"},
		"a commitment that is no point": {func(d *Shares) {
			d.Commitments[1] = append([]byte{4}, d.Commitments[1][1:]...)
			d.Sharing = d.Commitments.ID()
		}, "commitment 1"},
		"another key's id":              {func(d *Shares) { d.KeyID = otherKid }, "open share"},
		"another dealing's envelope":    {func(d *Shares) { d.Shares[0].Ciphertext = again.Shares[0].Ciphertext }, "open share"},
		"another key's envelope":        {func(d *Shares) { d.Shares[0].Ciphertext = other.Shares[0].Ciphertext }, "open share"},
		"a neighbour's envelope":        {func(d *Shares) { d.Shares[0].Ciphertext = d.Shares[1].Ciphertext }, "open share"},
		"a bit of the envelope":         {func(d *Shares) { d.Shares[0].Ciphertext[len(d.Shares[0].Ciphertext)-1] ^= 1 }, "open share"},
		"another dealing's commitments": {func(d *Shares) { d.Commitments, d.Sharing = again.Commitments, again.Sharing }, "open share"},
	} {
		t.Run(name, func(t *testing.T) {
			d := clone()
			c.change(&d)
			_, err := d.Open(keys[0])
			require.ErrorContains(t, err, c.want)
			raw, merr := d.Marshal()
			require.NoError(t, merr)
			if _, perr := ParseShares(raw); perr == nil {
				// the form holds; the refusal is the envelope's
				require.Contains(t, c.want, "open share")
			}
		})
	}

	_, err = ParseShares([]byte(`{"schema":"vault-genome/key-shares/v1","extra":1}`))
	require.ErrorContains(t, err, "unknown field")
	_, err = ParseShares([]byte(`not json`))
	require.Error(t, err)
	raw, err := doc.Marshal()
	require.NoError(t, err)
	for _, after := range []string{"{}", "}", "]", "\n}"} {
		_, err = ParseShares(append(append([]byte(nil), raw...), after...))
		require.ErrorContains(t, err, "trailing data", "%q after the shares", after)
	}
}

// A share that opens under the custodian's key and is not a share of the
// committed sharing is refused by its check, and the refusal says so: the
// envelope of a dealer that put another value in it.
func TestShares_AShareThatDoesNotCheckIsRefused(t *testing.T) {
	kid, dek := sealed(t)
	keys, pubs := custodians(t, writes(t), writes(t), writes(t))
	doc, err := SealShares(dek, kid, 2, pubs, rand.Reader)
	require.NoError(t, err)
	// a dealer's envelope for custodian 1 that holds a share of another
	// sharing of the same key, under the right binding
	stray, _, err := keyshare.Split(dek, 2, 3, rand.Reader)
	require.NoError(t, err)
	seal := func(sh keyshare.Share, index uint32) []byte {
		ct, err := pubs[0].Suite().Wrap(kms.PurposeEscrowShare, sh.Bytes(), pubs[0].Bytes(), sharesAAD(kid, doc.Sharing, index, 2, 3))
		require.NoError(t, err)
		return ct
	}
	doc.Shares[0].Ciphertext = seal(stray[0], 1)
	_, err = doc.Open(keys[0])
	var bad *keyshare.BadShareError
	require.True(t, errors.As(err, &bad), "%v", err)
	require.EqualValues(t, 1, bad.Index)

	// a share with another index in the envelope of index 1
	doc.Shares[0].Ciphertext = seal(stray[1], 1)
	_, err = doc.Open(keys[0])
	require.ErrorContains(t, err, "holds a share with index 2")

	// bytes that are not a share at all
	ct, err := pubs[0].Suite().Wrap(kms.PurposeEscrowShare, []byte("not a share"), pubs[0].Bytes(), sharesAAD(kid, doc.Sharing, 1, 2, 3))
	require.NoError(t, err)
	doc.Shares[0].Ciphertext = ct
	_, err = doc.Open(keys[0])
	require.ErrorContains(t, err, "a share is 100 bytes")

	// an envelope under a suite that is not the custodian's key's
	for _, s := range kms.CurrentSuites() {
		if s.Available() && !s.SameFamily(keys[0].Suite()) {
			doc.Shares[0].Suite = string(s)
			_, err = doc.Open(keys[0])
			require.ErrorContains(t, err, "this custodian's escrow key is under")
			break
		}
	}
}

// A share dealt to a key that came in a custodian's word carries that
// word beside it, byte for byte, through the document's encoding; a share
// dealt to the escrow key of the policy carries none.
func TestSealSharesTo_CarriesTheWordAKeyCameIn(t *testing.T) {
	kid, dek := sealed(t)
	keys, pubs := custodians(t, writes(t), writes(t), writes(t))
	word := []byte(`{"schema":"vault-genome/custody-word/v1","seq":7}`)
	doc, err := SealSharesTo(dek, kid, 2, []Recipient{{Key: pubs[0]}, {Key: pubs[1], Word: word}, {Key: pubs[2]}}, rand.Reader)
	require.NoError(t, err)
	raw, err := doc.Marshal()
	require.NoError(t, err)
	back, err := ParseShares(raw)
	require.NoError(t, err)
	require.Empty(t, back.Shares[0].Word)
	require.JSONEq(t, string(word), string(back.Shares[1].Word))
	require.Empty(t, back.Shares[2].Word)
	for _, k := range keys {
		_, err := back.Open(k)
		require.NoError(t, err)
	}
	// Without words it is the document SealShares writes.
	plain, err := SealShares(dek, kid, 2, pubs, rand.Reader)
	require.NoError(t, err)
	plainRaw, err := plain.Marshal()
	require.NoError(t, err)
	require.NotContains(t, string(plainRaw), `"word"`)

	// A word that is no document, and one too long.
	_, err = SealSharesTo(dek, kid, 2, []Recipient{{Key: pubs[0], Word: []byte("held")}, {Key: pubs[1]}, {Key: pubs[2]}}, rand.Reader)
	require.ErrorContains(t, err, "the word custodian 1's key came in")
	long := append(append([]byte(`{"p":"`), make([]byte, MaxWordBytes)...), `"}`...)
	for i := 6; i < len(long)-2; i++ {
		long[i] = 'a'
	}
	_, err = SealSharesTo(dek, kid, 2, []Recipient{{Key: pubs[0]}, {Key: pubs[1], Word: long}, {Key: pubs[2]}}, rand.Reader)
	require.ErrorContains(t, err, "the word custodian 2's key came in")
	back.Shares[1].Word = long
	require.ErrorContains(t, back.Validate(), "carries a word of")
}
