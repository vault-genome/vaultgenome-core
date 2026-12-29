// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// stream is a reproducible source of bytes for the tests: SHA-256 over a
// label and a counter. It is not a random generator for anything else.
type stream struct {
	label string
	n     uint64
	buf   []byte
}

func (s *stream) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], s.n)
		s.n++
		sum := sha256.Sum256(append([]byte(s.label), c[:]...))
		s.buf = append(s.buf, sum[:]...)
	}
	copy(p, s.buf[:len(p)])
	s.buf = s.buf[len(p):]
	return len(p), nil
}

var _ io.Reader = (*stream)(nil)

func mustField(t *testing.T, q *big.Int) *field {
	t.Helper()
	f, err := newField(q)
	require.NoError(t, err)
	return f
}

func (f *field) big(e elem) *big.Int { return new(big.Int).SetBytes(f.encode(e)) }

// public returns the public value v, reduced into the field, as an elem.
func (f *field) public(v *big.Int) elem {
	return bigToElem(new(big.Int).Mod(v, f.qBig))
}

// testFields are the field the package uses, a field of another size
// (the scalars of P-256, for RFC 9591's vectors) and two small ones.
func testFields(t *testing.T) map[string]*field {
	return map[string]*field{
		"P-384 scalars": scalars,
		"P-256 scalars": mustField(t, elliptic.P256().Params().N),
		"mod 251":       mustField(t, big.NewInt(251)),
		"mod 13":        mustField(t, big.NewInt(13)),
	}
}

// edges are the values a carry or a borrow is most likely to go wrong at.
func edges(f *field) []*big.Int {
	q := f.qBig
	vs := []*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(2)}
	for _, d := range []int64{1, 2, 3} {
		vs = append(vs, new(big.Int).Sub(q, big.NewInt(d)))
	}
	half := new(big.Int).Rsh(q, 1)
	vs = append(vs, half, new(big.Int).Add(half, big.NewInt(1)))
	for _, bit := range []uint{63, 64, 127, 128, 191, 192, 255, 256, 319, 320, 383} {
		v := new(big.Int).Lsh(big.NewInt(1), bit)
		for _, w := range []*big.Int{v, new(big.Int).Sub(v, big.NewInt(1))} {
			if w.Cmp(q) < 0 {
				vs = append(vs, w)
			}
		}
	}
	return vs
}

// The sum of two elements is the sum math/big gives, at every pair of the
// edge values and at random ones.
func TestField_AddIsAdditionModuloQ(t *testing.T) {
	for name, f := range testFields(t) {
		t.Run(name, func(t *testing.T) {
			vs := edges(f)
			rnd := &stream{label: "add " + name}
			for i := 0; i < 400; i++ {
				e, err := f.random(rnd)
				require.NoError(t, err)
				vs = append(vs, f.big(e))
			}
			for _, a := range vs {
				for _, b := range vs {
					want := new(big.Int).Add(a, b)
					want.Mod(want, f.qBig)
					got := f.big(f.add(f.public(a), f.public(b)))
					require.Zerof(t, got.Cmp(want), "%s + %s: got %s, want %s", a, b, got, want)
				}
			}
		})
	}
}

// The product of an element with a public value is the product math/big
// gives.
func TestField_MulPublicIsMultiplicationModuloQ(t *testing.T) {
	for name, f := range testFields(t) {
		t.Run(name, func(t *testing.T) {
			vs := edges(f)
			rnd := &stream{label: "mul " + name}
			for i := 0; i < 60; i++ {
				e, err := f.random(rnd)
				require.NoError(t, err)
				vs = append(vs, f.big(e))
			}
			for _, a := range vs {
				for _, k := range vs {
					want := new(big.Int).Mul(a, k)
					want.Mod(want, f.qBig)
					got := f.big(f.mulPublic(f.public(a), k))
					require.Zerof(t, got.Cmp(want), "%s · %s: got %s, want %s", a, k, got, want)
				}
			}
		})
	}
}

// An element's encoding is read back as the element, and a value that is
// not below the modulus is refused.
func TestField_EncodingAndRange(t *testing.T) {
	for name, f := range testFields(t) {
		t.Run(name, func(t *testing.T) {
			for _, v := range edges(f) {
				b := f.encode(f.public(v))
				require.Len(t, b, f.size)
				e, err := f.parse(b)
				require.NoError(t, err)
				require.Zero(t, f.big(e).Cmp(v))
			}
			for _, d := range []int64{0, 1, 2} {
				over := new(big.Int).Add(f.qBig, big.NewInt(d))
				if over.BitLen() > 8*f.size {
					continue
				}
				_, err := f.parse(over.FillBytes(make([]byte, f.size)))
				require.ErrorContains(t, err, "not below the field's modulus", "q + %d", d)
			}
			_, err := f.parse(make([]byte, f.size+1))
			require.Error(t, err)
			_, err = f.parse(make([]byte, f.size-1))
			require.Error(t, err)
		})
	}
}

// Elements drawn from the field are below the modulus, and on a small
// field every value turns up.
func TestField_RandomIsInTheField(t *testing.T) {
	for name, f := range testFields(t) {
		t.Run(name, func(t *testing.T) {
			rnd := &stream{label: "random " + name}
			seen := map[string]bool{}
			for i := 0; i < 3000; i++ {
				e, err := f.random(rnd)
				require.NoError(t, err)
				v := f.big(e)
				require.Negative(t, v.Cmp(f.qBig))
				seen[v.String()] = true
			}
			if f.qBig.BitLen() <= 8 {
				require.Len(t, seen, int(f.qBig.Int64()), "every value of a small field is drawn")
			}
		})
	}
	_, err := scalars.random(&io.LimitedReader{R: &stream{label: "short"}, N: 10})
	require.ErrorContains(t, err, "random bytes")
}

// A modulus that is not a prime of at most 384 bits is refused.
func TestNewField_RefusesWhatIsNotAPrimeThatFits(t *testing.T) {
	for _, q := range []*big.Int{big.NewInt(0), big.NewInt(-7), big.NewInt(15), new(big.Int).Lsh(big.NewInt(1), 384)} {
		_, err := newField(q)
		require.Error(t, err, q.String())
	}
	big385, ok := new(big.Int).SetString("1"+hex.EncodeToString(make([]byte, 48)), 16)
	require.True(t, ok)
	_, err := newField(big385.Add(big385, big.NewInt(231)))
	require.Error(t, err)
}

// The value of a polynomial at a point, and the value at zero from its
// values at k points, are what math/big gives.
func TestField_EvalAndInterpolation(t *testing.T) {
	for name, f := range testFields(t) {
		t.Run(name, func(t *testing.T) {
			rnd := &stream{label: "poly " + name}
			for _, k := range []int{2, 3, 5} {
				if int64(k) >= f.qBig.Int64() && f.qBig.IsInt64() {
					continue
				}
				coeff := make([]elem, k)
				for j := range coeff {
					var err error
					coeff[j], err = f.random(rnd)
					require.NoError(t, err)
				}
				ref := func(x int64) *big.Int {
					acc := new(big.Int)
					for j := k - 1; j >= 0; j-- {
						acc.Mul(acc, big.NewInt(x))
						acc.Add(acc, f.big(coeff[j]))
						acc.Mod(acc, f.qBig)
					}
					return acc
				}
				var xs []*big.Int
				var ys []elem
				for x := int64(1); x <= int64(k)+2 && (!f.qBig.IsInt64() || x < f.qBig.Int64()); x++ {
					y := f.eval(coeff, big.NewInt(x))
					require.Zero(t, f.big(y).Cmp(ref(x)), "the value at %d", x)
					xs, ys = append(xs, big.NewInt(x)), append(ys, y)
				}
				// any k of the points give the constant term
				for start := 0; start+k <= len(xs); start++ {
					ws, err := f.weights(xs[start : start+k])
					require.NoError(t, err)
					require.Zero(t, f.big(f.combine(ys[start:start+k], ws)).Cmp(f.big(coeff[0])))
				}
			}
		})
	}
}

// Interpolation refuses a point at zero and two points at one place.
func TestField_WeightsRefuseZeroAndRepeats(t *testing.T) {
	f := scalars
	_, err := f.weights([]*big.Int{big.NewInt(1), big.NewInt(0)})
	require.ErrorContains(t, err, "zero")
	_, err = f.weights([]*big.Int{big.NewInt(2), big.NewInt(2)})
	require.ErrorContains(t, err, "one index")
	_, err = f.weights([]*big.Int{big.NewInt(1), new(big.Int).Add(f.qBig, big.NewInt(1))})
	require.ErrorContains(t, err, "one index", "two points equal in the field")
	_, err = f.weights([]*big.Int{big.NewInt(1), f.qBig})
	require.ErrorContains(t, err, "zero", "the modulus is zero in the field")
}
