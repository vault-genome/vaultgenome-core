// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Redealt returns the commitments of the sharing that the dealings make
// of the sharing whose commitments are old: the combination of the
// dealers' commitments by the interpolation weights of their indices.
// All of it is public, so whoever holds the dealings computes the same.
// The first commitment of the result is the first of old: the new
// sharing is of the same key.
func Redealt(old Commitments, dealings []Dealing) (Commitments, error) {
	oldPts, err := old.points()
	if err != nil {
		return nil, err
	}
	newPts, _, err := redealt(oldPts, dealings)
	if err != nil {
		return nil, err
	}
	out := make(Commitments, len(newPts))
	for j, p := range newPts {
		if out[j], err = p.encode(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// redealing is one re-dealing of a sharing, as a test holds it: what
// each dealer made, and what each member of the new set has of it.
type redealing struct {
	dealings []Dealing
	subs     map[uint32][]SubShare // by the member's index, in the order of the dealings
	shares   map[uint32]Share
	cm       Commitments
}

// redeal has the holders of old with the indices in from deal their
// shares to the members of the new set, and every member join what it
// was dealt.
func redeal(t *testing.T, shares []Share, old Commitments, from []uint32, threshold int, members []uint32) redealing {
	t.Helper()
	r := redealing{subs: map[uint32][]SubShare{}, shares: map[uint32]Share{}}
	for _, d := range from {
		subs, dealing, err := Deal(shares[d-1], old, threshold, members, rand.Reader)
		require.NoError(t, err)
		require.Len(t, subs, len(members))
		require.Equal(t, d, dealing.Dealer)
		require.Len(t, dealing.Fresh, threshold-1)
		r.dealings = append(r.dealings, dealing)
		for i, j := range members {
			require.Equal(t, j, subs[i].Index)
			require.Equal(t, d, subs[i].Dealer)
			require.NoError(t, dealing.Check(old, subs[i]))
			r.subs[j] = append(r.subs[j], subs[i])
		}
	}
	var err error
	r.cm, err = Redealt(old, r.dealings)
	require.NoError(t, err)
	for _, j := range members {
		sh, cm, err := Join(old, r.dealings, r.subs[j])
		require.NoError(t, err)
		require.Equal(t, r.cm, cm, "every member computes the same commitments of the new sharing")
		require.Equal(t, j, sh.Index)
		require.NoError(t, r.cm.Check(sh))
		r.shares[j] = sh
	}
	return r
}

func indices(n int) []uint32 {
	out := make([]uint32, n)
	for i := range out {
		out[i] = uint32(i + 1)
	}
	return out
}

func without(all []uint32, lost uint32) []uint32 {
	var out []uint32
	for _, i := range all {
		if i != lost {
			out = append(out, i)
		}
	}
	return out
}

// A sharing with one holder lost is dealt anew by the holders that stay,
// to themselves and to a newcomer in the lost one's place: every k of
// the new shares give the key, the new sharing's first commitment is the
// old one's, and it is another sharing. Whichever holder is lost; with
// every holder that stays dealing, and, where more stay than the
// threshold, with exactly as many as the threshold.
func TestRedeal_EveryKOfTheNewSetGivesTheKey(t *testing.T) {
	for _, c := range []struct{ k, n int }{{2, 3}, {3, 4}, {3, 5}} {
		key := testKey(t, "redeal")
		shares, old, err := Split(key, c.k, c.n, rand.Reader)
		require.NoError(t, err)
		all := indices(c.n)
		losses := all
		if c.n > 4 {
			losses = []uint32{1, uint32(c.n)} // the first and the last: each re-dealing is a few hundred scalar multiplications
		}
		for _, lost := range losses {
			stay := without(all, lost)
			sets := [][]uint32{stay}
			if len(stay) > c.k {
				sets = append(sets, stay[:c.k], stay[len(stay)-c.k:])
			}
			for _, from := range sets {
				name := fmt.Sprintf("%d of %d, %d lost, dealt by %v", c.k, c.n, lost, from)
				r := redeal(t, shares, old, from, c.k, all)
				require.Equal(t, c.k, r.cm.Threshold(), name)
				require.Equal(t, old[0], r.cm[0], "%s: the first commitment is the old one", name)
				require.NotEqual(t, old.ID(), r.cm.ID(), "%s: it is another sharing", name)
				subsets(c.n, c.k, func(s []int) {
					held := make([]Share, len(s))
					for a, i := range s {
						held[a] = r.shares[all[i]]
					}
					got, err := Combine(held, r.cm)
					require.NoErrorf(t, err, "%s, new shares %v", name, s)
					require.Equal(t, key, got)
				})
			}
		}
	}
}

// Renewal is the same act with the same holders: nobody is lost, every
// holder deals, and the shares are all new.
func TestRedeal_RenewalWithTheSameHolders(t *testing.T) {
	key := testKey(t, "renewal")
	shares, old, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	r := redeal(t, shares, old, indices(3), 2, indices(3))
	for _, sh := range shares {
		require.NotEqual(t, sh.Bytes(), r.shares[sh.Index].Bytes(), "the share with index %d is a new one", sh.Index)
	}
	got, err := Combine([]Share{r.shares[3], r.shares[1]}, r.cm)
	require.NoError(t, err)
	require.Equal(t, key, got)
	// and a sharing can be dealt anew again, from the new shares
	again := redeal(t, []Share{r.shares[1], r.shares[2], r.shares[3]}, r.cm, []uint32{1, 3}, 2, indices(3))
	require.Equal(t, old[0], again.cm[0])
	got, err = Combine([]Share{again.shares[2], again.shares[3]}, again.cm)
	require.NoError(t, err)
	require.Equal(t, key, got)
}

// The new set may be of another size and another threshold than the old.
func TestRedeal_ToASetOfAnotherShape(t *testing.T) {
	key := testKey(t, "another shape")
	shares, old, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	members := []uint32{2, 4, 5, 7, 9}
	r := redeal(t, shares, old, []uint32{1, 3}, 3, members)
	require.Equal(t, 3, r.cm.Threshold())
	got, err := Combine([]Share{r.shares[9], r.shares[2], r.shares[5]}, r.cm)
	require.NoError(t, err)
	require.Equal(t, key, got)
	_, err = Combine([]Share{r.shares[9], r.shares[2]}, r.cm)
	require.Error(t, err, "two shares of a sharing whose threshold is three")
}

// A share of the old sharing is no share of the new one, and a share of
// the new is none of the old: each is refused by the other's commitments,
// by name.
func TestRedeal_AShareOfTheOldSharingIsNoShareOfTheNew(t *testing.T) {
	key := testKey(t, "old and new")
	shares, old, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	r := redeal(t, shares, old, []uint32{2, 3}, 2, indices(3))
	var bad *BadShareError
	for _, sh := range shares {
		require.ErrorAs(t, r.cm.Check(sh), &bad, "the old share with index %d against the new commitments", sh.Index)
		require.ErrorAs(t, old.Check(r.shares[sh.Index]), &bad, "the new share with index %d against the old commitments", sh.Index)
	}
	_, err = Combine([]Share{shares[0], r.shares[2]}, r.cm)
	require.ErrorAs(t, err, &bad)
	require.EqualValues(t, 1, bad.Index, "the old share is the one named")
	_, err = Combine([]Share{shares[0], r.shares[2]}, old)
	require.ErrorAs(t, err, &bad)
	require.EqualValues(t, 2, bad.Index, "the new share is the one named")
}

// A sub-share is held to its own dealing, to the index it was dealt for,
// and to the share the sharing being replaced has for its dealer.
func TestRedeal_ASubShareIsHeldToItsDealing(t *testing.T) {
	key := testKey(t, "sub-share")
	shares, old, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	members := indices(3)
	subs, dealing, err := Deal(shares[1], old, 2, members, rand.Reader)
	require.NoError(t, err)
	var bad *BadSubShareError

	// spoiled: every byte of the two values, one bit each
	raw := subs[0].Bytes()
	for i := 8; i < len(raw); i++ {
		b := append([]byte{}, raw...)
		b[i] ^= 0x01
		ss, err := ParseSubShare(b)
		if err != nil {
			continue // the value left the field: refused before any check
		}
		require.ErrorAs(t, dealing.Check(old, ss), &bad, "byte %d", i)
		require.EqualValues(t, 2, bad.Dealer)
		require.EqualValues(t, 1, bad.Index)
	}

	// dealt for another index
	other := subs[0]
	other.Index = 3
	require.ErrorAs(t, dealing.Check(old, other), &bad)
	require.EqualValues(t, 3, bad.Index)

	// of another dealing of the same share
	again, dealingAgain, err := Deal(shares[1], old, 2, members, rand.Reader)
	require.NoError(t, err)
	require.NotEqual(t, dealing.Fresh, dealingAgain.Fresh, "a share dealt again is dealt by other polynomials")
	require.ErrorAs(t, dealing.Check(old, again[0]), &bad)
	require.NoError(t, dealingAgain.Check(old, again[0]))

	// of another dealer: not this dealing's at all
	subs3, dealing3, err := Deal(shares[2], old, 2, members, rand.Reader)
	require.NoError(t, err)
	err = dealing.Check(old, subs3[0])
	require.Error(t, err)
	require.False(t, errors.As(err, &bad), "a sub-share of another dealer is not a bad sub-share of this one: %v", err)

	// a dealer that deals something else than its share of the sharing
	// being replaced: the commitment to what it dealt is not taken from
	// it, so every sub-share of it fails
	otherShares, otherOld, err := Split(testKey(t, "another key"), 2, 3, rand.Reader)
	require.NoError(t, err)
	lie, lieDealing, err := Deal(otherShares[1], otherOld, 2, members, rand.Reader)
	require.NoError(t, err)
	for _, ss := range lie {
		require.ErrorAs(t, lieDealing.Check(old, ss), &bad, "a share of another sharing, dealt as share 2 of this one")
	}

	// and Join names the sub-share that fails
	_, _, err = Join(old, []Dealing{dealing, dealing3}, []SubShare{again[0], subs3[0]})
	require.ErrorAs(t, err, &bad)
	require.EqualValues(t, 2, bad.Dealer)
	_, _, err = Join(old, []Dealing{dealing, dealing3}, []SubShare{subs[0], subs3[0]})
	require.NoError(t, err)
}

// What Deal, Redealt and Join refuse before they compute anything.
func TestRedeal_WhatIsRefused(t *testing.T) {
	key := testKey(t, "refused")
	shares, old, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	members := indices(3)

	// Deal
	otherShares, _, err := Split(testKey(t, "another key"), 2, 3, rand.Reader)
	require.NoError(t, err)
	var badShare *BadShareError
	_, _, err = Deal(otherShares[1], old, 2, members, rand.Reader)
	require.ErrorAs(t, err, &badShare, "a share that is not of the sharing is not dealt")
	for name, m := range map[string][]uint32{
		"an index twice":           {1, 2, 2},
		"the index zero":           {0, 1, 2},
		"an index above the bound": {1, 2, MaxShares + 1},
		"fewer than the threshold": {1},
		"more than the bound":      make([]uint32, MaxShares+1),
	} {
		_, _, err = Deal(shares[1], old, 2, m, rand.Reader)
		require.Error(t, err, name)
	}
	_, _, err = Deal(shares[1], old, 1, members, rand.Reader)
	require.Error(t, err, "a threshold of one")
	_, _, err = Deal(shares[1], old, 4, members, rand.Reader)
	require.Error(t, err, "a threshold above the number of members")
	_, _, err = Deal(shares[1], Commitments{old[0]}, 2, members, rand.Reader)
	require.Error(t, err, "commitments that are not a sharing's")
	_, _, err = Deal(shares[1], old, 2, members, bytes.NewReader(make([]byte, 10)))
	require.Error(t, err, "a source of randomness that runs out")

	subs2, d2, err := Deal(shares[1], old, 2, members, rand.Reader)
	require.NoError(t, err)
	subs3, d3, err := Deal(shares[2], old, 2, members, rand.Reader)
	require.NoError(t, err)
	_, d3of3, err := Deal(shares[2], old, 3, members, rand.Reader)
	require.NoError(t, err)

	// Redealt
	for name, ds := range map[string][]Dealing{
		"fewer dealings than the threshold":   {d2},
		"no dealing":                          {},
		"one share dealt twice":               {d2, d2},
		"dealings of two thresholds":          {d2, d3of3},
		"a dealing with no commitment":        {d2, {Dealer: 3}},
		"a dealer with the index zero":        {d2, {Dealer: 0, Fresh: d3.Fresh}},
		"a commitment that is not a point":    {d2, {Dealer: 3, Fresh: [][]byte{make([]byte, PointSize)}}},
		"a commitment of the wrong length":    {d2, {Dealer: 3, Fresh: [][]byte{d3.Fresh[0][:PointSize-1]}}},
		"a dealer with an index above bounds": {d2, {Dealer: MaxShares + 1, Fresh: d3.Fresh}},
	} {
		_, err = Redealt(old, ds)
		require.Error(t, err, name)
		_, _, err = Join(old, ds, []SubShare{subs2[0], subs3[0]})
		require.Error(t, err, name)
	}
	_, err = Redealt(Commitments{old[0]}, []Dealing{d2, d3})
	require.Error(t, err, "commitments that are not a sharing's")

	// Check
	require.Error(t, d2.Check(Commitments{old[0]}, subs2[0]), "commitments that are not a sharing's")
	require.Error(t, Dealing{Dealer: 0, Fresh: d2.Fresh}.Check(old, subs2[0]), "a dealing of the index zero")
	require.Error(t, Dealing{Dealer: 2}.Check(old, subs2[0]), "a dealing with no commitment")
	zero := subs2[0]
	zero.Index = 0
	require.Error(t, d2.Check(old, zero), "a sub-share for the index zero")
	require.EqualError(t, &BadSubShareError{Dealer: 2, Index: 1},
		"keyshare: the sub-share of share 2 for index 1 does not check against its dealing")

	// Join
	both := []Dealing{d2, d3}
	_, _, err = Join(old, both, []SubShare{subs2[0]})
	require.Error(t, err, "fewer sub-shares than dealings")
	_, _, err = Join(old, both, []SubShare{subs2[0], subs3[1]})
	require.Error(t, err, "sub-shares for two indices")
	_, _, err = Join(old, both, []SubShare{subs3[0], subs2[0]})
	require.Error(t, err, "the sub-shares in another order than their dealings")
	sh, cm, err := Join(old, both, []SubShare{subs2[0], subs3[0]})
	require.NoError(t, err)
	require.NoError(t, cm.Check(sh))

	// a dealing that names another share than the one it deals: its
	// constant term is then held to another commitment, and nothing joins
	swapped := []Dealing{{Dealer: 3, Fresh: d2.Fresh}, {Dealer: 2, Fresh: d3.Fresh}}
	wrong := []SubShare{subs2[0], subs3[0]}
	wrong[0].Dealer, wrong[1].Dealer = 3, 2
	var badSub *BadSubShareError
	_, _, err = Join(old, swapped, wrong)
	require.ErrorAs(t, err, &badSub)
}

// A sub-share's encoding: its length, its fields, and what is refused.
func TestSubShare_Encoding(t *testing.T) {
	key := testKey(t, "encoding")
	shares, old, err := Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	subs, dealing, err := Deal(shares[2], old, 2, indices(3), rand.Reader)
	require.NoError(t, err)
	for _, ss := range subs {
		b := ss.Bytes()
		require.Len(t, b, SubShareSize)
		require.Equal(t, []byte{0, 0, 0, 3}, b[:4])
		require.Equal(t, []byte{0, 0, 0, byte(ss.Index)}, b[4:8])
		back, err := ParseSubShare(b)
		require.NoError(t, err)
		require.Equal(t, ss, back)
		require.NoError(t, dealing.Check(old, back))
	}
	b := subs[0].Bytes()
	_, err = ParseSubShare(b[:len(b)-1])
	require.Error(t, err, "a byte short")
	_, err = ParseSubShare(append(append([]byte{}, b...), 0))
	require.Error(t, err, "a byte long")
	zeroDealer := append([]byte{0, 0, 0, 0}, b[4:]...)
	_, err = ParseSubShare(zeroDealer)
	require.Error(t, err, "the dealer's index zero")
	zeroIndex := append(append([]byte{}, b[:4]...), append([]byte{0, 0, 0, 0}, b[8:]...)...)
	_, err = ParseSubShare(zeroIndex)
	require.Error(t, err, "the member's index zero")
	q := scalars.encode(scalars.q)
	_, err = ParseSubShare(append(append([]byte{}, b[:8]...), append(q, b[8+scalarSize:]...)...))
	require.Error(t, err, "a first value that is not below the modulus")
	_, err = ParseSubShare(append(append([]byte{}, b[:8+scalarSize]...), q...))
	require.Error(t, err, "a second value that is not below the modulus")
}

// view is what an adversary holds of one re-dealing, and how often each
// key is consistent with each value of it.
type view struct {
	name       string
	determined bool // the key follows from it; otherwise it says nothing of the key
	of         func(w *world) [3]int64
	seen       []int32 // seen[value of the view][key]
}

// world is one re-dealing on a small field, 2 of 3: the old polynomial,
// the fresh coefficient of each dealer, and what follows.
type world struct {
	old  [4]int64    // old[i]: the share with index i of the sharing being replaced
	sub  [4][4]int64 // sub[d][j]: what the holder of share d deals the member with index j
	new  [4]int64    // new[j]: the share with index j of the new sharing
	coef [4]int64    // coef[d]: the fresh coefficient of dealer d
}

// The properties the re-dealing is taken for, by exhaustion on a small
// field, for 2 of 3 with the holder of share 1 lost and the holders of
// shares 2 and 3 dealing. Over every old polynomial and every pair of
// fresh ones: every two of the new shares give the key; and whatever the
// adversary of ADR 0042 holds — the lost share with one new share; with
// everything the newcomer was dealt; with a sub-share shown in an
// accusation and a new share; with a new share and the sub-share it came
// by; or a dealer's own share, dealing and sub-share — every key is
// consistent with it equally often, so it says nothing of the key (Wong,
// Wang and Wing 2002, Theorem 2; Desmedt and Jajodia 1997, Corollary 3).
// What does give the key is there too, as the control: two shares of the
// old sharing, and the lost share with two sub-shares of one dealing.
// The sub-shares are evaluated by the function Deal evaluates them with,
// and joined as Join joins them: the weights of the dealers' indices,
// computed once here, and the combination by them.
func TestRedeal_ExhaustiveOnASmallField(t *testing.T) {
	for _, q := range []int64{13, 17} {
		f := mustField(t, big.NewInt(q))
		no := int64(0) // a view of two values has no third
		views := []*view{
			{name: "the lost share and the new share with index 1", of: func(w *world) [3]int64 { return [3]int64{w.old[1], w.new[1], no} }},
			{name: "the lost share and the new share with index 2", of: func(w *world) [3]int64 { return [3]int64{w.old[1], w.new[2], no} }},
			{name: "the lost share and the new share with index 3", of: func(w *world) [3]int64 { return [3]int64{w.old[1], w.new[3], no} }},
			{name: "the lost share and all the newcomer was dealt", of: func(w *world) [3]int64 { return [3]int64{w.old[1], w.sub[2][1], w.sub[3][1]} }},
			{name: "the lost share, a sub-share shown and a new share", of: func(w *world) [3]int64 { return [3]int64{w.old[1], w.sub[2][1], w.new[3]} }},
			{name: "the lost share, a new share and the sub-share it came by", of: func(w *world) [3]int64 { return [3]int64{w.old[1], w.new[3], w.sub[2][3]} }},
			{name: "a dealer's own share, its dealing and the sub-share it was dealt", of: func(w *world) [3]int64 { return [3]int64{w.old[3], w.coef[3], w.sub[2][3]} }},
			{name: "two shares of the old sharing", determined: true, of: func(w *world) [3]int64 { return [3]int64{w.old[1], w.old[3], no} }},
			{name: "the lost share and two sub-shares of one dealing", determined: true, of: func(w *world) [3]int64 { return [3]int64{w.old[1], w.sub[2][1], w.sub[2][3]} }},
		}
		for _, v := range views {
			v.seen = make([]int32, q*q*q*q)
		}
		xs := []*big.Int{nil, big.NewInt(1), big.NewInt(2), big.NewInt(3)}
		els := make([]elem, q)
		for v := range els {
			els[v] = f.public(big.NewInt(int64(v)))
		}
		// a value of a field this small is its lowest limb
		num := func(e elem) int64 { return int64(e[0]) }
		for v := int64(0); v < q; v++ {
			require.Equal(t, v, f.big(els[v]).Int64())
			require.Equal(t, v, num(els[v]))
		}
		dealerW, err := f.weights([]*big.Int{xs[2], xs[3]})
		require.NoError(t, err)
		pairs := [][2]int{{1, 2}, {1, 3}, {2, 3}}
		pairW := make([][]*big.Int, len(pairs))
		for i, pair := range pairs {
			pairW[i], err = f.weights([]*big.Int{xs[pair[0]], xs[pair[1]]})
			require.NoError(t, err)
		}
		members := []uint32{1, 2, 3}
		worlds := 0
		for s := int64(0); s < q; s++ {
			for a := int64(0); a < q; a++ {
				oldPoly := []elem{els[s], els[a]}
				var w world
				var oldEl [4]elem
				for i := 1; i <= 3; i++ {
					oldEl[i] = f.eval(oldPoly, xs[i])
					w.old[i] = num(oldEl[i])
				}
				for b2 := int64(0); b2 < q; b2++ {
					for b3 := int64(0); b3 < q; b3++ {
						worlds++
						w.coef[2], w.coef[3] = b2, b3
						var subEl [4][]SubShare
						for _, d := range []uint32{2, 3} {
							// the second polynomial of a dealing is the first here: one field, one check
							poly := []elem{oldEl[d], els[w.coef[d]]}
							subEl[d] = f.subShares(d, poly, poly, members)
							for i, ss := range subEl[d] {
								w.sub[d][i+1] = num(ss.s)
							}
						}
						var newEl [4]elem
						for j := 1; j <= 3; j++ {
							newEl[j] = f.combine([]elem{subEl[2][j-1].s, subEl[3][j-1].s}, dealerW)
							w.new[j] = num(newEl[j])
						}
						for i, pair := range pairs {
							if got := num(f.combine([]elem{newEl[pair[0]], newEl[pair[1]]}, pairW[i])); got != s {
								t.Fatalf("mod %d: the key %d from the new shares %v is %d", q, s, pair, got)
							}
						}
						for _, v := range views {
							x := v.of(&w)
							v.seen[((x[0]*q+x[1])*q+x[2])*q+s]++
						}
					}
				}
			}
		}
		require.EqualValues(t, pow(q, 4), worlds)
		for _, v := range views {
			values := 0
			for at := int64(0); at < q*q*q; at++ {
				keys := v.seen[at*q : (at+1)*q]
				with, times := 0, int32(0)
				for _, n := range keys {
					if n > 0 {
						with++
						times = n
					}
				}
				if with == 0 {
					continue // the view never takes this value
				}
				values++
				if v.determined {
					require.Equalf(t, 1, with, "mod %d, %s, value %d: one key", q, v.name, at)
					continue
				}
				require.Equalf(t, int(q), with, "mod %d, %s, value %d: every key is consistent with it", q, v.name, at)
				for key, n := range keys {
					require.Equalf(t, times, n, "mod %d, %s, value %d: the key %d as often as the others", q, v.name, at, key)
				}
			}
			require.NotZero(t, values, v.name)
		}
		// and Join's own combination is that one: the weights, then the sum
		s1, t1, err := f.join([]elem{els[3], els[5]}, []elem{els[7], els[11]}, []*big.Int{xs[2], xs[3]})
		require.NoError(t, err)
		require.Equal(t, f.combine([]elem{els[3], els[5]}, dealerW), s1)
		require.Equal(t, f.combine([]elem{els[7], els[11]}, dealerW), t1)
	}
}

// The same for 3 of 4, with the holder of share 1 lost and every holder
// that stays dealing — three dealers for a threshold of three — in plain
// arithmetic modulo 5: every three of the new shares give the key, and
// two shares of the old sharing with two of the new, or with all the
// newcomer was dealt, say nothing of it.
func TestRedeal_ExhaustiveThreeOfFour(t *testing.T) {
	const q = 5
	mod := func(v int64) int64 { return ((v % q) + q) % q }
	inv := func(v int64) int64 {
		for x := int64(1); x < q; x++ {
			if mod(v*x) == 1 {
				return x
			}
		}
		t.Fatalf("no inverse of %d modulo %d", v, q)
		return 0
	}
	weights := func(xs []int64) []int64 {
		ws := make([]int64, len(xs))
		for i, xi := range xs {
			num, den := int64(1), int64(1)
			for l, xl := range xs {
				if l != i {
					num, den = mod(num*xl), mod(den*(xl-xi))
				}
			}
			ws[i] = mod(num * inv(den))
		}
		return ws
	}
	eval := func(c []int64, x int64) int64 {
		acc := int64(0)
		for j := len(c) - 1; j >= 0; j-- {
			acc = mod(acc*x + c[j])
		}
		return acc
	}
	dealerW := weights([]int64{2, 3, 4})
	triples := [][]int64{{1, 2, 3}, {1, 2, 4}, {1, 3, 4}, {2, 3, 4}}
	tripleW := make([][]int64, len(triples))
	for i, tr := range triples {
		tripleW[i] = weights(tr)
	}
	// counts[value of the view][key], the values of a view read as the digits of a number
	type counts []int32
	names := []string{
		"two old shares and two new ones",
		"two old shares and all the newcomer was dealt",
		"two old shares, a new one and the sub-share shown",
	}
	views := make([]counts, len(names))
	for i := range views {
		views[i] = make(counts, pow(q, 6))
	}
	control := make(counts, pow(q, 6))
	note := func(c counts, key int64, values ...int64) {
		at := int64(0)
		for _, v := range values {
			at = at*q + v
		}
		c[at*q+key]++
	}
	worlds := 0
	var fresh [5][2]int64
	var walk func(d int, old [5]int64, key int64)
	walk = func(d int, old [5]int64, key int64) {
		if d <= 4 {
			for a := int64(0); a < q; a++ {
				for b := int64(0); b < q; b++ {
					fresh[d] = [2]int64{a, b}
					walk(d+1, old, key)
				}
			}
			return
		}
		worlds++
		var sub [5][5]int64
		var newShare [5]int64
		for j := int64(1); j <= 4; j++ {
			for i, dd := range []int64{2, 3, 4} {
				sub[dd][j] = eval([]int64{old[dd], fresh[dd][0], fresh[dd][1]}, j)
				newShare[j] = mod(newShare[j] + dealerW[i]*sub[dd][j])
			}
		}
		for i, tr := range triples {
			got := int64(0)
			for a, j := range tr {
				got = mod(got + tripleW[i][a]*newShare[j])
			}
			if got != key {
				t.Fatalf("the key %d from the new shares %v is %d", key, tr, got)
			}
		}
		note(views[0], key, old[1], old[2], newShare[3], newShare[4])
		note(views[1], key, old[1], old[2], sub[2][1], sub[3][1], sub[4][1])
		note(views[2], key, old[1], old[2], newShare[3], sub[4][1])
		note(control, key, old[1], old[2], old[3])
	}
	for s := int64(0); s < q; s++ {
		for a1 := int64(0); a1 < q; a1++ {
			for a2 := int64(0); a2 < q; a2++ {
				var old [5]int64
				for i := int64(1); i <= 4; i++ {
					old[i] = eval([]int64{s, a1, a2}, i)
				}
				walk(2, old, s)
			}
		}
	}
	require.EqualValues(t, pow(q, 9), worlds)
	// consistent returns, for each value a view takes, how many keys go with it, and whether each as often
	consistent := func(c counts) (values int, keys map[int]bool, evenly bool) {
		keys, evenly = map[int]bool{}, true
		for at := 0; at < len(c); at += q {
			with, times := 0, int32(0)
			for _, n := range c[at : at+q] {
				if n > 0 {
					with++
					if times != 0 && n != times {
						evenly = false
					}
					times = n
				}
			}
			if with > 0 {
				values++
				keys[with] = true
			}
		}
		return values, keys, evenly
	}
	for i, c := range views {
		values, keys, evenly := consistent(c)
		require.NotZero(t, values, names[i])
		require.Equalf(t, map[int]bool{q: true}, keys, "%s: every key is consistent with every value of it", names[i])
		require.Truef(t, evenly, "%s: each key as often as the others", names[i])
	}
	values, keys, _ := consistent(control)
	require.NotZero(t, values)
	require.Equal(t, map[int]bool{1: true}, keys, "three shares of the old sharing: one key")
}

// A dealing's ID names the dealer and its commitments, each as it is.
func TestDealing_ID(t *testing.T) {
	a, b := bytes.Repeat([]byte{2}, 49), bytes.Repeat([]byte{3}, 49)
	d := Dealing{Dealer: 2, Fresh: [][]byte{a, b}}
	id := d.ID()
	require.Len(t, id, 64)
	require.Equal(t, id, Dealing{Dealer: 2, Fresh: [][]byte{bytes.Clone(a), bytes.Clone(b)}}.ID())
	for name, other := range map[string]Dealing{
		"another dealer":                   {Dealer: 3, Fresh: [][]byte{a, b}},
		"its commitments in another order": {Dealer: 2, Fresh: [][]byte{b, a}},
		"one commitment fewer":             {Dealer: 2, Fresh: [][]byte{a}},
		"none":                             {Dealer: 2},
		"a byte of one changed":            {Dealer: 2, Fresh: [][]byte{a, append(bytes.Clone(b[:48]), 4)}},
		"the same bytes cut elsewhere":     {Dealer: 2, Fresh: [][]byte{append(bytes.Clone(a), b[:1]...), b[1:]}},
		"the same bytes as one":            {Dealer: 2, Fresh: [][]byte{append(bytes.Clone(a), b...)}},
	} {
		require.NotEqual(t, id, other.ID(), name)
	}
}
