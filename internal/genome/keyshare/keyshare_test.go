// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func testKey(t *testing.T, label string) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	_, err := io.ReadFull(&stream{label: "key " + label}, k)
	require.NoError(t, err)
	return k
}

func pick(shares []Share, idx []int) []Share {
	out := make([]Share, len(idx))
	for a, i := range idx {
		out[a] = shares[i]
	}
	return out
}

// Every share of a sharing checks against its commitments, every k of the
// n shares give the key back, in any order, and the thresholds and counts
// the formats allow all work.
func TestSplitAndCombine_EveryKOfNGiveTheKey(t *testing.T) {
	for _, c := range []struct{ k, n int }{{2, 2}, {2, 3}, {3, 5}, {4, 7}, {5, 9}} {
		key := testKey(t, "round trip")
		shares, cm, err := Split(key, c.k, c.n, rand.Reader)
		require.NoError(t, err)
		require.Len(t, shares, c.n)
		require.Equal(t, c.k, cm.Threshold())
		for i, sh := range shares {
			require.EqualValues(t, i+1, sh.Index)
			require.NoError(t, cm.Check(sh))
		}
		subsets(c.n, c.k, func(s []int) {
			got, err := Combine(pick(shares, s), cm)
			require.NoErrorf(t, err, "%d of %d, shares %v", c.k, c.n, s)
			require.Equal(t, key, got)
			// the order of the shares is not the order of their indices
			rev := make([]int, len(s))
			for a := range s {
				rev[a] = s[len(s)-1-a]
			}
			got, err = Combine(pick(shares, rev), cm)
			require.NoError(t, err)
			require.Equal(t, key, got)
		})
	}
}

// The most shares the format allows, and keys at the ends of the range.
func TestSplitAndCombine_TheEndsOfTheRange(t *testing.T) {
	for name, key := range map[string][]byte{
		"all zero": make([]byte, KeySize),
		"all ones": bytes.Repeat([]byte{0xff}, KeySize),
		"one":      append(make([]byte, KeySize-1), 1),
	} {
		shares, cm, err := Split(key, 2, 3, rand.Reader)
		require.NoError(t, err, name)
		got, err := Combine(shares[1:], cm)
		require.NoError(t, err, name)
		require.Equal(t, key, got, name)
	}
	key := testKey(t, "many")
	shares, cm, err := Split(key, 3, MaxShares, rand.Reader)
	require.NoError(t, err)
	require.Len(t, shares, MaxShares)
	got, err := Combine([]Share{shares[0], shares[127], shares[MaxShares-1]}, cm)
	require.NoError(t, err)
	require.Equal(t, key, got)
}

// A sharing that one share opens, more shares than indices, a threshold
// above the number of shares and a key that is not a genome key are
// refused.
func TestSplit_Refusals(t *testing.T) {
	key := testKey(t, "refusals")
	for _, c := range []struct{ k, n int }{{1, 3}, {0, 3}, {-1, 3}, {4, 3}, {2, MaxShares + 1}, {2, 1}} {
		_, _, err := Split(key, c.k, c.n, rand.Reader)
		require.ErrorContainsf(t, err, "the threshold is at least 2", "%d of %d", c.k, c.n)
	}
	for _, n := range []int{0, 16, 31, 33, 48} {
		_, _, err := Split(make([]byte, n), 2, 3, rand.Reader)
		require.ErrorContains(t, err, "the key to split is 32 bytes")
	}
	// the source of the coefficients running dry, at the first and at a later one
	for _, n := range []int64{40, scalarSize + 10, 2*scalarSize + 10} {
		_, _, err := Split(key, 2, 3, &io.LimitedReader{R: rand.Reader, N: n})
		require.ErrorContainsf(t, err, "random bytes", "after %d bytes", n)
	}
}

// A share spoiled in any of its bytes, a share of another sharing and a
// share put under another index do not check, and the error names the
// index.
func TestCheck_ASpoiledShareIsNamed(t *testing.T) {
	key := testKey(t, "spoiled")
	shares, cm, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	other, otherCM, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	require.NotEqual(t, cm.ID(), otherCM.ID(), "two sharings of one key are two sharings")

	var bad *BadShareError
	for bit := 0; bit < 8*(ShareSize-4); bit += 7 {
		b := shares[1].Bytes()
		b[4+bit/8] ^= 1 << (bit % 8)
		sh, perr := ParseShare(b)
		if perr != nil {
			continue // the flipped value left the field: refused earlier still
		}
		err := cm.Check(sh)
		require.ErrorAsf(t, err, &bad, "bit %d", bit)
		require.EqualValues(t, 2, bad.Index)
	}
	require.ErrorAs(t, cm.Check(other[0]), &bad, "a share of another sharing of the same key")
	require.EqualValues(t, 1, bad.Index)

	moved := shares[0]
	moved.Index = 3
	require.ErrorAs(t, cm.Check(moved), &bad, "a share under another index")
	require.EqualValues(t, 3, bad.Index)
	moved.Index = 0
	require.ErrorContains(t, cm.Check(moved), "index is 1 to 255")
}

// Combining refuses too few shares and too many, two shares with one
// index, and names a spoiled share before anything is combined.
func TestCombine_Refusals(t *testing.T) {
	key := testKey(t, "combine refusals")
	shares, cm, err := Split(key, 3, 5, rand.Reader)
	require.NoError(t, err)

	_, err = Combine(shares[:2], cm)
	require.ErrorContains(t, err, "needs 3 shares, 2 were given")
	_, err = Combine(shares[:4], cm)
	require.ErrorContains(t, err, "needs 3 shares, 4 were given")
	_, err = Combine([]Share{shares[0], shares[1], shares[0]}, cm)
	require.ErrorContains(t, err, "two shares with one index")

	spoiled := shares[3]
	spoiled.s = scalars.add(spoiled.s, scalars.public(big.NewInt(1)))
	_, err = Combine([]Share{shares[0], spoiled, shares[4]}, cm)
	var bad *BadShareError
	require.ErrorAs(t, err, &bad)
	require.EqualValues(t, 4, bad.Index)

	// shares of one sharing held to the commitments of another
	_, otherCM, err := Split(key, 3, 5, rand.Reader)
	require.NoError(t, err)
	_, err = Combine(shares[:3], otherCM)
	require.ErrorAs(t, err, &bad)
}

// What the shares give must be a 256-bit key: a sharing of a field
// element above 2^256, which Split never makes, checks share by share and
// is refused at the end.
func TestCombine_RefusesAValueThatIsNotAKey(t *testing.T) {
	f := scalars
	rnd := &stream{label: "not a key"}
	big257 := f.public(new(big.Int).Lsh(big.NewInt(1), 256))
	fc, gc := []elem{big257, {}}, []elem{{}, {}}
	var err error
	fc[1], err = f.random(rnd)
	require.NoError(t, err)
	for j := range gc {
		gc[j], err = f.random(rnd)
		require.NoError(t, err)
	}
	shares, cm, err := deal(fc, gc, 3)
	require.NoError(t, err)
	for _, sh := range shares {
		require.NoError(t, cm.Check(sh))
	}
	_, err = Combine(shares[:2], cm)
	require.ErrorContains(t, err, "not a 256-bit key")
}

// Commitments that are not points of the curve in their one encoding, too
// few of them, and none are refused.
func TestCommitments_Refusals(t *testing.T) {
	key := testKey(t, "commitments")
	shares, cm, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)

	require.NoError(t, cm.Validate())
	require.ErrorContains(t, Commitments{}.Check(shares[0]), "0 commitments")
	require.ErrorContains(t, Commitments{}.Validate(), "0 commitments")
	require.ErrorContains(t, cm[:1].Check(shares[0]), "1 commitments")
	require.ErrorContains(t, cm[:1].Validate(), "1 commitments")
	tooMany := make(Commitments, MaxShares+1)
	for j := range tooMany {
		tooMany[j] = cm[0]
	}
	require.ErrorContains(t, tooMany.Validate(), "256 commitments")

	short := Commitments{cm[0], cm[1][:PointSize-1]}
	require.ErrorContains(t, short.Check(shares[0]), "49 bytes")

	off := append([]byte{}, cm[1]...)
	off[PointSize-1] ^= 1
	offCurve := Commitments{cm[0], off}
	err = offCurve.Check(shares[0])
	if err == nil || errors.As(err, new(*BadShareError)) {
		// one bit of x off may still be a point of the curve: then it is
		// another commitment and the share does not open it
		require.Error(t, err)
	} else {
		require.ErrorContains(t, err, "commitment 1")
	}

	uncompressed := append([]byte{4}, make([]byte, PointSize-1)...)
	require.ErrorContains(t, Commitments{cm[0], uncompressed}.Check(shares[0]), "not a point of P-384")
	require.ErrorContains(t, Commitments{cm[0], uncompressed}.Validate(), "commitment 1")
	infinity := make([]byte, PointSize)
	require.ErrorContains(t, Commitments{cm[0], infinity}.Check(shares[0]), "not a point of P-384")
	require.ErrorContains(t, Commitments{infinity, cm[1]}.Validate(), "commitment 0")
	require.ErrorContains(t, short.Validate(), "49 bytes")

	_, err = Combine(shares[:2], Commitments{cm[0]})
	require.ErrorContains(t, err, "1 commitments")
}

// A share's encoding is read back as the share; a wrong length, an index
// out of range and a value outside the field are refused.
func TestShare_Encoding(t *testing.T) {
	key := testKey(t, "encoding")
	shares, cm, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	for _, sh := range shares {
		b := sh.Bytes()
		require.Len(t, b, ShareSize)
		back, err := ParseShare(b)
		require.NoError(t, err)
		require.Equal(t, sh, back)
		require.NoError(t, cm.Check(back))
	}
	b := shares[0].Bytes()
	_, err = ParseShare(b[:ShareSize-1])
	require.ErrorContains(t, err, "a share is 100 bytes")
	_, err = ParseShare(append(b, 0))
	require.ErrorContains(t, err, "a share is 100 bytes")

	for _, idx := range [][]byte{{0, 0, 0, 0}, {0, 0, 1, 0}, {0xff, 0xff, 0xff, 0xff}} {
		c := append(append([]byte{}, idx...), b[4:]...)
		_, err = ParseShare(c)
		require.ErrorContains(t, err, "index is 1 to 255")
	}
	q := scalars.qBig.FillBytes(make([]byte, scalarSize))
	_, err = ParseShare(append(append(append([]byte{}, b[:4]...), q...), b[4+scalarSize:]...))
	require.ErrorContains(t, err, "not below the field's modulus")
	_, err = ParseShare(append(append([]byte{}, b[:4+scalarSize]...), q...))
	require.ErrorContains(t, err, "not below the field's modulus")
}

// The commitments travel as JSON and come back the same, and the
// sharing's ID is theirs alone.
func TestCommitments_JSONAndID(t *testing.T) {
	key := testKey(t, "json")
	shares, cm, err := Split(key, 3, 4, rand.Reader)
	require.NoError(t, err)
	raw, err := json.Marshal(cm)
	require.NoError(t, err)
	var back Commitments
	require.NoError(t, json.Unmarshal(raw, &back))
	require.Equal(t, cm, back)
	require.Equal(t, cm.ID(), back.ID())
	require.Len(t, cm.ID(), 64)
	for _, sh := range shares {
		require.NoError(t, back.Check(sh))
	}
	swapped := Commitments{cm[1], cm[0], cm[2]}
	require.NotEqual(t, cm.ID(), swapped.ID())
}

// The first commitment says nothing of the key: with the blinding value
// free, every key has a blinding value under which it opens the same
// commitment. Shown here for two keys by solving for the second blinding
// value with the logarithm of a generator the test chooses for itself.
func TestCommitment_IsOpenedByEveryKeyUnderSomeBlinding(t *testing.T) {
	f := scalars
	rnd := &stream{label: "hiding"}
	// a second generator whose logarithm d the test knows: H' = d·P
	d, err := f.random(rnd)
	require.NoError(t, err)
	hPrime := baseTimes(f.encode(d))
	commitWith := func(s, tt elem) point { return baseTimes(f.encode(s)).plus(hPrime.times(f.encode(tt))) }

	k1, err := f.random(rnd)
	require.NoError(t, err)
	t1, err := f.random(rnd)
	require.NoError(t, err)
	k2, err := f.random(rnd)
	require.NoError(t, err)
	// k1 + d·t1 = k2 + d·t2  =>  t2 = t1 + (k1 - k2)/d
	q := f.qBig
	diff := new(big.Int).Sub(f.big(k1), f.big(k2))
	diff.Mul(diff, new(big.Int).ModInverse(f.big(d), q))
	t2 := f.public(diff.Add(diff, f.big(t1)))
	require.True(t, commitWith(k1, t1).equal(commitWith(k2, t2)),
		"one commitment, two keys: who knows the logarithm opens it either way, and who does not learns nothing from it")
}

// The error for a spoiled share says which share.
func TestBadShareError_NamesTheIndex(t *testing.T) {
	require.EqualError(t, &BadShareError{Index: 7}, "keyshare: the share with index 7 does not check against the commitments")
}

// A coefficient pair of zero and zero would commit to the point at
// infinity, which has no encoding: such a sharing is not dealt.
func TestDeal_RefusesACommitmentAtInfinity(t *testing.T) {
	f := scalars
	one := f.public(big.NewInt(1))
	_, _, err := deal([]elem{one, {}}, []elem{one, {}}, 3)
	require.ErrorContains(t, err, "the point at infinity is not a commitment")
	_, err = point{new(big.Int), new(big.Int)}.encode()
	require.ErrorContains(t, err, "the point at infinity")
}

// The constants of the package are held to what they must be when the
// package loads: bytes that are not hex or not a point stop it.
func TestConstants_AreCheckedAtLoad(t *testing.T) {
	require.Panics(t, func() { mustHex("zz") })
	require.Panics(t, func() { mustPoint(make([]byte, PointSize)) })
	require.Panics(t, func() { mustPoint([]byte{2, 1}) })
}
