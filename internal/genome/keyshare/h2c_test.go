// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// hashToCurve is RFC 9380's hash_to_curve for the suite
// P384_XMD:SHA-384_SSWU_RO_ (§3, §5.2, §5.3.1, §6.6.2, §8.3): a point of
// P-384 that depends on msg and dst as a random oracle would make it
// depend, so that nobody knows its logarithm to any other point. The
// second generator of the commitments is fixed in h.go, and TestPedersenH
// derives it again with this: a public constant, so nothing here attempts
// to run in constant time.
func hashToCurve(msg, dst []byte) (point, error) {
	u, err := hashToField(msg, dst, 2)
	if err != nil {
		return point{}, err
	}
	// h_eff is 1 for P-384: there is no cofactor to clear.
	return mapToCurve(u[0]).plus(mapToCurve(u[1])), nil
}

// The suite's parameters (RFC 9380, §8.3).
const (
	h2cL      = 72  // bytes of expand_message per field element: ceil((384 + 192) / 8)
	h2cHashB  = 48  // bytes of SHA-384's output
	h2cHashS  = 128 // bytes of SHA-384's input block
	h2cMaxDST = 255
)

var h2cZ = big.NewInt(-12)

// expandMessageXMD is expand_message_xmd with SHA-384 (§5.3.1).
func expandMessageXMD(msg, dst []byte, n int) ([]byte, error) {
	ell := (n + h2cHashB - 1) / h2cHashB
	if ell > 255 || n > 65535 || len(dst) > h2cMaxDST {
		return nil, errors.New("keyshare: expand_message_xmd: a length out of range")
	}
	dstPrime := append(append([]byte{}, dst...), byte(len(dst)))
	h := sha512.New384()
	h.Write(make([]byte, h2cHashS))
	h.Write(msg)
	h.Write([]byte{byte(n >> 8), byte(n), 0})
	h.Write(dstPrime)
	b0 := h.Sum(nil)

	h.Reset()
	h.Write(b0)
	h.Write([]byte{1})
	h.Write(dstPrime)
	bi := h.Sum(nil)
	out := append([]byte{}, bi...)
	for i := 2; i <= ell; i++ {
		x := make([]byte, len(b0))
		for j := range x {
			x[j] = b0[j] ^ bi[j]
		}
		h.Reset()
		h.Write(x)
		h.Write([]byte{byte(i)})
		h.Write(dstPrime)
		bi = h.Sum(nil)
		out = append(out, bi...)
	}
	return out[:n], nil
}

// hashToField is hash_to_field for the prime field of P-384 (§5.2, m = 1).
func hashToField(msg, dst []byte, count int) ([]*big.Int, error) {
	uniform, err := expandMessageXMD(msg, dst, count*h2cL)
	if err != nil {
		return nil, err
	}
	p := curve.Params().P
	u := make([]*big.Int, count)
	for i := range u {
		u[i] = new(big.Int).SetBytes(uniform[i*h2cL : (i+1)*h2cL])
		u[i].Mod(u[i], p)
	}
	return u, nil
}

// mapToCurve is map_to_curve_simple_swu for P-384 (§6.6.2), written as the
// ten steps of the section, with the square root by the exponent
// (p + 1) / 4, which P-384's prime allows (p = 3 mod 4).
func mapToCurve(u *big.Int) point {
	p := curve.Params().P
	a := big.NewInt(-3)
	b := curve.Params().B
	mod := func(v *big.Int) *big.Int { return v.Mod(v, p) }
	mul := func(x, y *big.Int) *big.Int { return mod(new(big.Int).Mul(x, y)) }
	add := func(x, y *big.Int) *big.Int { return mod(new(big.Int).Add(x, y)) }
	inv0 := func(x *big.Int) *big.Int {
		if x.Sign() == 0 {
			return new(big.Int)
		}
		return new(big.Int).ModInverse(x, p)
	}
	g := func(x *big.Int) *big.Int { // x^3 + A·x + B
		return add(add(mul(mul(x, x), x), mul(a, x)), b)
	}

	u2 := mul(u, u)
	zu2 := mul(h2cZ, u2)
	// 1. tv1 = inv0(Z^2 · u^4 + Z · u^2)
	tv1 := inv0(add(mul(zu2, zu2), zu2))
	// 2. x1 = (-B / A) · (1 + tv1)
	minusBOverA := mul(mod(new(big.Int).Neg(b)), inv0(mod(new(big.Int).Set(a))))
	x1 := mul(minusBOverA, add(big.NewInt(1), tv1))
	// 3. If tv1 == 0, set x1 = B / (Z · A)
	if tv1.Sign() == 0 {
		x1 = mul(b, inv0(mul(h2cZ, a)))
	}
	// 4. gx1 = x1^3 + A · x1 + B
	gx1 := g(x1)
	// 5. x2 = Z · u^2 · x1
	x2 := mul(zu2, x1)
	// 6. gx2 = x2^3 + A · x2 + B
	gx2 := g(x2)
	// 7. and 8. the one of gx1, gx2 that is a square gives x and y
	exp := new(big.Int).Rsh(new(big.Int).Add(p, big.NewInt(1)), 2)
	x, y := x1, new(big.Int).Exp(gx1, exp, p)
	if mul(y, y).Cmp(gx1) != 0 {
		x, y = x2, new(big.Int).Exp(gx2, exp, p)
	}
	// 9. If sgn0(u) != sgn0(y), set y = -y
	if u.Bit(0) != y.Bit(0) {
		y = mod(new(big.Int).Neg(y))
	}
	return point{x, y}
}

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
