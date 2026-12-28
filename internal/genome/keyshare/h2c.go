// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"crypto/sha512"
	"errors"
	"math/big"
)

// hashToCurve is RFC 9380's hash_to_curve for the suite
// P384_XMD:SHA-384_SSWU_RO_ (§3, §5.2, §5.3.1, §6.6.2, §8.3): a point of
// P-384 that depends on msg and dst as a random oracle would make it
// depend, so that nobody knows its logarithm to any other point. It is
// used on public constants only — the second generator of the
// commitments — and makes no attempt to run in constant time.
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
