// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func hexInt(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(strings.Join(strings.Fields(s), ""), 16)
	require.True(t, ok, s)
	return v
}

// The test vectors of RFC 9380, Appendix J.2.1, for the suite
// P384_XMD:SHA-384_SSWU_RO_: the two field elements, the two points they
// map to, and their sum.
func TestHashToCurve_RFC9380Vectors(t *testing.T) {
	const dst = "QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_"
	vectors := []struct {
		msg                                string
		px, py, u0, u1, q0x, q0y, q1x, q1y string
	}{
		{"",
			"eb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83",
			"0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a",
			"25c8d7dc1acd4ee617766693f7f8829396065d1b447eedb155871feffd9c6653279ac7e5c46edb7010a0e4ff64c9f3b4",
			"59428be4ed69131df59a0c6a8e188d2d4ece3f1b2a3a02602962b47efa4d7905945b1e2cc80b36aa35c99451073521ac",
			"e4717e29eef38d862bee4902a7d21b44efb58c464e3e1f0d03894d94de310f8ffc6de86786dd3e15a1541b18d4eb2846",
			"6b95a6e639822312298a47526bb77d9cd7bcf76244c991c8cd70075e2ee6e8b9a135c4a37e3c0768c7ca871c0ceb53d4",
			"509527cfc0750eedc53147e6d5f78596c8a3b7360e0608e2fab0563a1670d58d8ae107c9f04bcf90e89489ace5650efd",
			"33337b13cb35e173fdea4cb9e8cce915d836ff57803dbbeb7998aa49d17df2ff09b67031773039d09fbd9305a1566bc4"},
		{"abc",
			"e02fc1a5f44a7519419dd314e29863f30df55a514da2d655775a81d413003c4d4e7fd59af0826dfaad4200ac6f60abe1",
			"01f638d04d98677d65bef99aef1a12a70a4cbb9270ec55248c04530d8bc1f8f90f8a6a859a7c1f1ddccedf8f96d675f6",
			"53350214cb6bef0b51abb791b1c4209a2b4c16a0c67e1ab1401017fad774cd3b3f9a8bcdf7f6229dd8dd5a075cb149a0",
			"c0473083898f63e03f26f14877a2407bd60c75ad491e7d26cbc6cc5ce815654075ec6b6898c7a41d74ceaf720a10c02e",
			"fc853b69437aee9a19d5acf96a4ee4c5e04cf7b53406dfaa2afbdd7ad2351b7f554e4bbc6f5db4177d4d44f933a8f6ee",
			"7e042547e01834c9043b10f3a8221c4a879cb156f04f72bfccab0c047a304e30f2aa8b2e260d34c4592c0c33dd0c6482",
			"57912293709b3556b43a2dfb137a315d256d573b82ded120ef8c782d607c05d930d958e50cb6dc1cc480b9afc38c45f1",
			"de9387dab0eef0bda219c6f168a92645a84665c4f2137c14270fb424b7532ff84843c3da383ceea24c47fa343c227bb8"},
		{"abcdef0123456789",
			"bdecc1c1d870624965f19505be50459d363c71a699a496ab672f9a5d6b78676400926fbceee6fcd1780fe86e62b2aa89",
			"57cf1f99b5ee00f3c201139b3bfe4dd30a653193778d89a0accc5e0f47e46e4e4b85a0595da29c9494c1814acafe183c",
			"aab7fb87238cf6b2ab56cdcca7e028959bb2ea599d34f68484139dde85ec6548a6e48771d17956421bdb7790598ea52e",
			"26e8d833552d7844d167833ca5a87c35bcfaa5a0d86023479fb28e5cd6075c18b168bf1f5d2a0ea146d057971336d8d1",
			"0ceece45b73f89844671df962ad2932122e878ad2259e650626924e4e7f132589341dec1480ebcbbbe3509d11fb570b7",
			"fafd71a3115298f6be4ae5c6dfc96c400cfb55760f185b7b03f3fa45f3f91eb65d27628b3c705cafd0466fafa54883ce",
			"dea1be8d3f9be4cbf4fab9d71d549dde76875b5d9b876832313a083ec81e528cbc2a0a1d0596b3bcb0ba77866b129776",
			"eb15fe71662214fb03b65541f40d3eb0f4cf5c3b559f647da138c9f9b7484c48a08760e02c16f1992762cb7298fa52cf"},
	}
	for _, v := range vectors {
		t.Run("msg="+v.msg, func(t *testing.T) {
			u, err := hashToField([]byte(v.msg), []byte(dst), 2)
			require.NoError(t, err)
			require.Zero(t, u[0].Cmp(hexInt(t, v.u0)), "u[0]")
			require.Zero(t, u[1].Cmp(hexInt(t, v.u1)), "u[1]")
			q0, q1 := mapToCurve(u[0]), mapToCurve(u[1])
			require.True(t, q0.equal(point{hexInt(t, v.q0x), hexInt(t, v.q0y)}), "Q0")
			require.True(t, q1.equal(point{hexInt(t, v.q1x), hexInt(t, v.q1y)}), "Q1")
			p, err := hashToCurve([]byte(v.msg), []byte(dst))
			require.NoError(t, err)
			require.True(t, p.equal(point{hexInt(t, v.px), hexInt(t, v.py)}), "P")
		})
	}
}

// The second generator of the commitments is what RFC 9380's hash to the
// curve gives for this package's label, and nothing else: the bytes fixed
// in h.go are derived here again.
func TestPedersenH(t *testing.T) {
	h, err := hashToCurve([]byte(hLabel), []byte(hDST))
	require.NoError(t, err)
	enc, err := h.encode()
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(enc), hex.EncodeToString(pedersenHBytes),
		"the second generator in h.go is not the hash of its label")
	require.False(t, pedersenH.infinity())
	require.False(t, pedersenH.equal(baseTimes(scalars.encode(scalars.public(big.NewInt(1))))), "H is the base point")
}

// The lengths expand_message_xmd is defined for are held (RFC 9380,
// §5.3.1, step 2), and the map's exceptional input, zero, still lands on
// the curve (§6.6.2).
func TestHashToCurve_LimitsAndTheExceptionalCase(t *testing.T) {
	_, err := expandMessageXMD(nil, make([]byte, 256), 48)
	require.ErrorContains(t, err, "out of range")
	_, err = expandMessageXMD(nil, []byte("d"), 65536)
	require.ErrorContains(t, err, "out of range")
	_, err = expandMessageXMD(nil, []byte("d"), 255*48+1)
	require.ErrorContains(t, err, "out of range")
	_, err = hashToField(nil, make([]byte, 256), 2)
	require.Error(t, err)
	_, err = hashToCurve(nil, make([]byte, 256))
	require.Error(t, err)
	out, err := expandMessageXMD([]byte("m"), []byte("d"), 200)
	require.NoError(t, err)
	require.Len(t, out, 200)

	for _, u := range []*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(2)} {
		p := mapToCurve(u)
		enc, err := p.encode()
		require.NoError(t, err)
		back, err := parsePoint(enc)
		require.NoError(t, err, "the image of %s is a point of the curve", u)
		require.True(t, back.equal(p))
	}
}
