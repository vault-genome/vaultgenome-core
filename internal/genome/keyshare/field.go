// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/bits"
)

// limbs is the number of 64-bit limbs of a field element: enough for a
// modulus of 384 bits.
const limbs = 6

// elem is a field element: an integer below its field's modulus, least
// significant limb first. Shares and the coefficients of the polynomials
// are elems; nothing that depends on their values goes through math/big.
type elem [limbs]uint64

// field is the integers modulo a prime below 2^384.
//
// Every secret value in this package meets only two operations: a sum of
// two secret values, and a product of a secret value with a public one —
// an index, a power of an index, an interpolation weight. The sum is one
// addition and one subtraction on fixed-size limbs with no branch on a
// value; the product is a chain of such sums whose shape is given by the
// bits of the public factor. No secret is ever multiplied by a secret,
// so there is no multi-precision multiplication or reduction here to get
// wrong or to leak through. Arithmetic on public values is math/big's.
type field struct {
	q    elem     // the modulus
	qBig *big.Int // the same
	size int      // bytes of an element's encoding, big-endian
	top  byte     // mask of the top byte of a value below a power of two above q
}

// newField returns the field of integers modulo the prime q.
func newField(q *big.Int) (*field, error) {
	if q.Sign() <= 0 || q.BitLen() > 64*limbs || !q.ProbablyPrime(32) {
		return nil, fmt.Errorf("keyshare: the modulus must be a prime of at most %d bits", 64*limbs)
	}
	f := &field{qBig: new(big.Int).Set(q), size: (q.BitLen() + 7) / 8}
	f.q = bigToElem(q)
	f.top = byte(0xff >> (uint(8*f.size) - uint(q.BitLen())))
	return f, nil
}

func bigToElem(v *big.Int) elem {
	var e elem
	var buf [8 * limbs]byte
	v.FillBytes(buf[:])
	for i := range e {
		for j := 0; j < 8; j++ {
			e[i] |= uint64(buf[len(buf)-1-8*i-j]) << (8 * uint(j))
		}
	}
	return e
}

// public returns the public value v, reduced into the field, as an elem.
func (f *field) public(v *big.Int) elem {
	return bigToElem(new(big.Int).Mod(v, f.qBig))
}

// add returns a + b modulo q for a and b below q. Its running time does
// not depend on their values.
func (f *field) add(a, b elem) elem {
	var s, d elem
	var carry, borrow uint64
	for i := range s {
		s[i], carry = bits.Add64(a[i], b[i], carry)
	}
	for i := range d {
		d[i], borrow = bits.Sub64(s[i], f.q[i], borrow)
	}
	// a + b is s with the carry above it, and is below 2q. It is at least
	// q exactly when the addition carried out of the top limb or the
	// subtraction of q did not borrow; then the result is d.
	mask := -(carry | (1 ^ borrow))
	for i := range s {
		s[i] = (d[i] & mask) | (s[i] &^ mask)
	}
	return s
}

// mulPublic returns a·k modulo q for a below q and a public k of the
// field. The sequence of additions is given by the bits of k alone.
func (f *field) mulPublic(a elem, k *big.Int) elem {
	var acc elem
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc = f.add(acc, acc)
		if k.Bit(i) == 1 {
			acc = f.add(acc, a)
		}
	}
	return acc
}

// eval returns the value at the public point x of the polynomial whose
// coefficients are c, the constant term first (Horner's rule).
func (f *field) eval(c []elem, x *big.Int) elem {
	acc := c[len(c)-1]
	for j := len(c) - 2; j >= 0; j-- {
		acc = f.add(f.mulPublic(acc, x), c[j])
	}
	return acc
}

// weights returns, for the distinct non-zero public points xs, the
// interpolation weights at zero: the value at zero of the polynomial of
// degree below len(xs) through (xs[i], ys[i]) is the sum of
// weights[i]·ys[i]. All of it is public.
func (f *field) weights(xs []*big.Int) ([]*big.Int, error) {
	seen := make(map[string]bool, len(xs))
	for _, x := range xs {
		r := new(big.Int).Mod(x, f.qBig)
		if r.Sign() == 0 {
			return nil, errors.New("keyshare: a share's index is zero in the field")
		}
		if seen[r.String()] {
			return nil, errors.New("keyshare: two shares with one index")
		}
		seen[r.String()] = true
	}
	ws := make([]*big.Int, len(xs))
	for i, xi := range xs {
		num, den := big.NewInt(1), big.NewInt(1)
		for l, xl := range xs {
			if l == i {
				continue
			}
			num.Mul(num, xl)
			num.Mod(num, f.qBig)
			den.Mul(den, new(big.Int).Sub(xl, xi))
			den.Mod(den, f.qBig)
		}
		ws[i] = num.Mul(num, den.ModInverse(den, f.qBig))
		ws[i].Mod(ws[i], f.qBig)
	}
	return ws, nil
}

// combine returns the sum of ws[i]·ys[i]: with the weights of the points
// the ys were evaluated at, the polynomial's value at zero.
func (f *field) combine(ys []elem, ws []*big.Int) elem {
	var acc elem
	for i := range ys {
		acc = f.add(acc, f.mulPublic(ys[i], ws[i]))
	}
	return acc
}

// parse reads an element from its fixed-length big-endian encoding and
// refuses a value that is not below q.
func (f *field) parse(b []byte) (elem, error) {
	var e elem
	if len(b) != f.size {
		return e, fmt.Errorf("keyshare: a field element is %d bytes, this is %d", f.size, len(b))
	}
	for i, v := range b {
		pos := len(b) - 1 - i
		e[pos/8] |= uint64(v) << (8 * uint(pos%8))
	}
	var borrow uint64
	for i := range e {
		_, borrow = bits.Sub64(e[i], f.q[i], borrow)
	}
	if borrow != 1 {
		return elem{}, errors.New("keyshare: the value is not below the field's modulus")
	}
	return e, nil
}

// encode writes e in its fixed-length big-endian encoding.
func (f *field) encode(e elem) []byte {
	b := make([]byte, f.size)
	for pos := range b {
		b[len(b)-1-pos] = byte(e[pos/8] >> (8 * uint(pos%8)))
	}
	return b
}

// random returns an element drawn uniformly from the field: bytes from
// rnd, as many bits as the modulus has, drawn again until the value is
// below it (RFC 9591, Appendix D.1). For the order of P-384 a value is
// drawn again with a probability of about 2^-194.
func (f *field) random(rnd io.Reader) (elem, error) {
	b := make([]byte, f.size)
	for {
		if _, err := io.ReadFull(rnd, b); err != nil {
			return elem{}, fmt.Errorf("keyshare: random bytes: %w", err)
		}
		b[0] &= f.top
		if e, err := f.parse(b); err == nil {
			clear(b)
			return e, nil
		}
	}
}
