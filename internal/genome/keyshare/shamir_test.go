// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"crypto/elliptic"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// RFC 9591, Appendix E.4, FROST(P-256, SHA-256): a secret shared 2 of 3
// over the scalars of P-256 — the secret, the polynomial's other
// coefficient and the three shares. The same field arithmetic that
// carries this package's shares gives those shares from those
// coefficients, and gives the secret back from every two of them.
func TestShamir_RFC9591Vectors(t *testing.T) {
	f := mustField(t, elliptic.P256().Params().N)
	secret := hexInt(t, "8ba9bba2e0fd8c4767154d35a0b7562244a4aaf6f36c8fb8735fa48b301bd8de")
	coeff1 := hexInt(t, "80f25e6c0709353e46bfbe882a11bdbb1f8097e46340eb8673b7e14556e6c3a4")
	shares := []*big.Int{
		hexInt(t, "0c9c1a0fe806c184add50bbdcac913dda73e482daf95dcb9f35dbb0d8a9f7731"),
		hexInt(t, "8d8e787bef0ff6c2f494ca45f4dad198c6bee01212d6c84067159c52e1863ad5"),
		hexInt(t, "0e80d6e8f6192c003b5488ce1eec8f5429587d48cf001541e713b2d53c09d928"),
	}
	poly := []elem{f.public(secret), f.public(coeff1)}
	ys := make([]elem, 3)
	for i := range ys {
		ys[i] = f.eval(poly, big.NewInt(int64(i+1)))
		require.Zerof(t, f.big(ys[i]).Cmp(shares[i]), "the share of participant %d", i+1)
	}
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}, {2, 0}} {
		ws, err := f.weights([]*big.Int{big.NewInt(int64(pair[0] + 1)), big.NewInt(int64(pair[1] + 1))})
		require.NoError(t, err)
		got := f.combine([]elem{ys[pair[0]], ys[pair[1]]}, ws)
		require.Zerof(t, f.big(got).Cmp(secret), "the secret from participants %d and %d", pair[0]+1, pair[1]+1)
	}
	// the group public key of the vector is the secret times the base point
	x, y := elliptic.P256().ScalarBaseMult(secret.Bytes()) //nolint:staticcheck // SA1019: the vector's own check
	require.Equal(t, "023a309ad94e9fe8a7ba45dfc58f38bf091959d3c99cfbd02b4dc00585ec45ab70",
		hexOf(elliptic.MarshalCompressed(elliptic.P256(), x, y)))
}

// subsets calls fn with every k-element subset of 0..n-1.
func subsets(n, k int, fn func([]int)) {
	idx := make([]int, k)
	var rec func(start, depth int)
	rec = func(start, depth int) {
		if depth == k {
			fn(append([]int{}, idx...))
			return
		}
		for i := start; i < n; i++ {
			idx[depth] = i
			rec(i+1, depth+1)
		}
	}
	rec(0, 0)
}

// Shamir's two properties, by exhaustion on a small field, for 2 of 3 and
// for 3 of 5: over every polynomial of the right degree, every k shares
// give the secret; and whatever values k − 1 shares take, every secret is
// consistent with them equally often — so k − 1 shares say nothing about
// it (Shamir 1979, §2).
func TestShamir_ExhaustiveOnASmallField(t *testing.T) {
	for _, c := range []struct {
		q    int64
		k, n int
	}{{251, 2, 3}, {13, 2, 3}, {13, 3, 5}} {
		f := mustField(t, big.NewInt(c.q))
		xs := make([]*big.Int, c.n)
		for i := range xs {
			xs[i] = big.NewInt(int64(i + 1))
		}
		// counts[subset of k-1 indices][their values] -> how often each secret occurs
		type seen map[string]map[int64]int
		below := map[string]seen{}
		subsets(c.n, c.k-1, func(s []int) { below[key(s)] = seen{} })

		coeff := make([]int64, c.k)
		var walk func(j int)
		polys := 0
		walk = func(j int) {
			if j < c.k {
				for v := int64(0); v < c.q; v++ {
					coeff[j] = v
					walk(j + 1)
				}
				return
			}
			polys++
			poly := make([]elem, c.k)
			for j := range poly {
				poly[j] = f.public(big.NewInt(coeff[j]))
			}
			ys := make([]elem, c.n)
			vals := make([]int64, c.n)
			for i := range ys {
				ys[i] = f.eval(poly, xs[i])
				vals[i] = f.big(ys[i]).Int64()
			}
			subsets(c.n, c.k, func(s []int) {
				px, py := make([]*big.Int, c.k), make([]elem, c.k)
				for a, i := range s {
					px[a], py[a] = xs[i], ys[i]
				}
				ws, err := f.weights(px)
				require.NoError(t, err)
				require.Equal(t, coeff[0], f.big(f.combine(py, ws)).Int64())
			})
			subsets(c.n, c.k-1, func(s []int) {
				v := make([]int, len(s))
				for a, i := range s {
					v[a] = int(vals[i])
				}
				m := below[key(s)]
				if m[key(v)] == nil {
					m[key(v)] = map[int64]int{}
				}
				m[key(v)][coeff[0]]++
			})
		}
		walk(0)
		require.EqualValues(t, pow(c.q, c.k), polys)
		for s, byValues := range below {
			require.Lenf(t, byValues, int(pow(c.q, c.k-1)), "%d of %d mod %d: every tuple of values of the shares %s occurs", c.k, c.n, c.q, s)
			for v, secrets := range byValues {
				require.Lenf(t, secrets, int(c.q), "shares %s with the values %s: every secret is consistent with them", s, v)
				for secret, times := range secrets {
					require.Equalf(t, 1, times, "shares %s with the values %s: the secret %d", s, v, secret)
				}
			}
		}
	}
}

func key(v []int) string { return fmt.Sprint(v) }

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func pow(b int64, e int) int64 {
	r := int64(1)
	for ; e > 0; e-- {
		r *= b
	}
	return r
}
