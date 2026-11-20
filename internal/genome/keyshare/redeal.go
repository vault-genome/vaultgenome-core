// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// The re-dealing of a sharing (ADR 0042, decision 8): the holders of a
// sharing make a new sharing of the same key for a new set of holders,
// and the key is assembled nowhere.
//
// A holder deals its own share as a key is dealt. Its share (s, t) with
// index d is the pair of constant terms of two fresh polynomials F_d and
// G_d of the new threshold, and the member of the new set with index j
// is dealt the sub-share (F_d(j), G_d(j)) (Desmedt and Jajodia 1997, §4).
// With the sub-shares of the dealers D, a member's share of the new
// sharing is their combination by the interpolation weights of the
// dealers' indices at zero: s′_j = Σ w_d·F_d(j), and the same for t. The
// polynomial through those values is Σ w_d·F_d, whose constant term is
// Σ w_d·s_d — the key, when the dealers are at least as many as the
// threshold of the sharing they hold. Its other coefficients are the
// dealers' fresh ones alone: nothing of the old polynomial is in it but
// the key, and a share of the old sharing lies on no new polynomial.
//
// Every step can be checked against what is public (Wong, Wang and Wing
// 2002, §4, with Pedersen's commitments in place of Feldman's). A dealer
// publishes commitments to its fresh coefficients, the terms above the
// constant ones. The commitment to the constant terms is not taken from
// the dealer: it is the commitment the sharing being replaced has for
// the dealer's share, Σ d^j·E_j, which anyone computes. A sub-share is
// then checked as a share is. The commitments of the new sharing are the
// same combination of the dealers' commitments, and the first of them is
// the old E_0: the key is the same, and whoever holds the two records
// sees that it is.
//
// The arithmetic on secret values stays what field.go allows: a sum of
// two secret values, and a product of a secret value with a public one —
// an index, its power, an interpolation weight.

// SubShareSize is the length of a sub-share's encoding: the dealer's
// index, the member's index, then the two field elements.
const SubShareSize = 8 + 2*scalarSize

// SubShare is what the holder of a share deals to one member of a new
// set: the values, at that member's index, of the two polynomials whose
// constant terms are the dealer's share. It is as secret as a share:
// as many sub-shares of one dealing as the new threshold give the share
// that was dealt.
type SubShare struct {
	// Dealer is the index of the share that was dealt, in the sharing
	// being replaced.
	Dealer uint32
	// Index is the index of the member it was dealt to, in the new
	// sharing.
	Index uint32
	s, t  elem
}

// Bytes encodes the sub-share: the two indices, big-endian, then the two
// values. The encoding is as secret as the sub-share.
func (ss SubShare) Bytes() []byte {
	b := make([]byte, 0, SubShareSize)
	b = binary.BigEndian.AppendUint32(b, ss.Dealer)
	b = binary.BigEndian.AppendUint32(b, ss.Index)
	b = append(b, scalars.encode(ss.s)...)
	return append(b, scalars.encode(ss.t)...)
}

// ParseSubShare decodes a sub-share and refuses an index or a value out
// of range.
func ParseSubShare(b []byte) (SubShare, error) {
	if len(b) != SubShareSize {
		return SubShare{}, fmt.Errorf("keyshare: a sub-share is %d bytes, this is %d", SubShareSize, len(b))
	}
	ss := SubShare{Dealer: binary.BigEndian.Uint32(b), Index: binary.BigEndian.Uint32(b[4:])}
	if err := checkIndex(ss.Dealer); err != nil {
		return SubShare{}, err
	}
	if err := checkIndex(ss.Index); err != nil {
		return SubShare{}, err
	}
	var err error
	if ss.s, err = scalars.parse(b[8 : 8+scalarSize]); err != nil {
		return SubShare{}, err
	}
	if ss.t, err = scalars.parse(b[8+scalarSize:]); err != nil {
		return SubShare{}, err
	}
	return ss, nil
}

// Dealing is the public half of one holder's dealing of its own share:
// whose share it is, and the commitments to the fresh coefficients of
// the two polynomials it was dealt by, the terms above the constant ones
// in order — as many compressed points of P-384 as the new threshold
// less one. The commitment to the constant terms is not part of a
// dealing: it is computed from the sharing being replaced.
type Dealing struct {
	Dealer uint32
	Fresh  [][]byte
}

// ID names the dealing: the hex of a SHA-256 over the scheme, the dealer
// and its commitments, each with its length. Two dealings of one share
// have different IDs, and so have the same commitments under two dealers.
// It is what the envelope of a sub-share is bound to, and what a member
// names when it says which dealings its new share was joined from.
func (d Dealing) ID() string {
	h := sha256.New()
	h.Write([]byte("vault-genome key-dealing v1\x00" + Scheme + "\x00"))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], d.Dealer)
	h.Write(n[:])
	binary.BigEndian.PutUint32(n[:], uint32(len(d.Fresh)))
	h.Write(n[:])
	for _, e := range d.Fresh {
		binary.BigEndian.PutUint32(n[:], uint32(len(e)))
		h.Write(n[:])
		h.Write(e)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// commitments returns the commitments the dealing's sub-shares are held
// to: the commitment the sharing being replaced has for the dealer's
// share, then the dealer's commitments to its fresh coefficients.
func (d Dealing) commitments(old []point) ([]point, error) {
	if err := checkIndex(d.Dealer); err != nil {
		return nil, err
	}
	if len(d.Fresh) < MinThreshold-1 || len(d.Fresh) > MaxShares-1 {
		return nil, fmt.Errorf("keyshare: a dealing with %d commitments: a new threshold is %d to %d, and a dealing has one fewer", len(d.Fresh), MinThreshold, MaxShares)
	}
	pts := make([]point, 0, 1+len(d.Fresh))
	pts = append(pts, expected(old, d.Dealer))
	for j, b := range d.Fresh {
		p, err := parsePoint(b)
		if err != nil {
			return nil, fmt.Errorf("keyshare: the dealing of share %d, commitment %d: %w", d.Dealer, j+1, err)
		}
		pts = append(pts, p)
	}
	return pts, nil
}

// BadSubShareError says that a sub-share does not open the commitment
// its dealing has for it: the dealer dealt something else than its share
// of the sharing being replaced, or dealt this member something else
// than it committed to, or the sub-share was spoiled.
type BadSubShareError struct{ Dealer, Index uint32 }

func (e *BadSubShareError) Error() string {
	return fmt.Sprintf("keyshare: the sub-share of share %d for index %d does not check against its dealing", e.Dealer, e.Index)
}

// Check holds a sub-share to its dealing and to the sharing being
// replaced, whose commitments are old.
func (d Dealing) Check(old Commitments, ss SubShare) error {
	oldPts, err := old.points()
	if err != nil {
		return err
	}
	pts, err := d.commitments(oldPts)
	if err != nil {
		return err
	}
	return d.check(pts, ss)
}

func (d Dealing) check(pts []point, ss SubShare) error {
	if ss.Dealer != d.Dealer {
		return fmt.Errorf("keyshare: a sub-share of share %d held to the dealing of share %d", ss.Dealer, d.Dealer)
	}
	if err := checkIndex(ss.Index); err != nil {
		return err
	}
	if !scalars.commit(ss.s, ss.t).equal(expected(pts, ss.Index)) {
		return &BadSubShareError{Dealer: ss.Dealer, Index: ss.Index}
	}
	return nil
}

// checkMembers holds the indices of a set to their form: each an index,
// no two the same.
func checkMembers(what string, members []uint32) error {
	if len(members) > MaxShares {
		return fmt.Errorf("keyshare: %d %s; at most %d", len(members), what, MaxShares)
	}
	seen := make(map[uint32]bool, len(members))
	for _, i := range members {
		if err := checkIndex(i); err != nil {
			return err
		}
		if seen[i] {
			return fmt.Errorf("keyshare: the index %d twice among the %s", i, what)
		}
		seen[i] = true
	}
	return nil
}

// Deal deals the share sh, a share of the sharing whose commitments are
// old, to the members of a new set: it returns a sub-share for each of
// the indices in members, in their order, and the dealing they are
// checked against. threshold is that of the new sharing. A share that
// does not check against old is not dealt. rnd is the source of the
// fresh coefficients and must be a cryptographic one; everything drawn
// from it is zeroed before Deal returns.
//
// A holder deals a share once for a new set. What it dealt is what the
// others hold it to, so it keeps the dealing and the sub-shares where a
// restart finds them before it sends any of them.
func Deal(sh Share, old Commitments, threshold int, members []uint32, rnd io.Reader) ([]SubShare, Dealing, error) {
	oldPts, err := old.points()
	if err != nil {
		return nil, Dealing{}, err
	}
	if err := check(oldPts, sh); err != nil {
		return nil, Dealing{}, err
	}
	if err := checkMembers("members of the new set", members); err != nil {
		return nil, Dealing{}, err
	}
	if threshold < MinThreshold || len(members) < threshold {
		return nil, Dealing{}, fmt.Errorf("keyshare: %d of %d: the threshold is at least %d and at most the number of members", threshold, len(members), MinThreshold)
	}
	f := scalars
	fc, gc := make([]elem, threshold), make([]elem, threshold)
	defer func() {
		clear(fc)
		clear(gc)
	}()
	fc[0], gc[0] = sh.s, sh.t
	d := Dealing{Dealer: sh.Index, Fresh: make([][]byte, threshold-1)}
	for j := 1; j < threshold; j++ {
		if fc[j], err = f.random(rnd); err != nil {
			return nil, Dealing{}, err
		}
		if gc[j], err = f.random(rnd); err != nil {
			return nil, Dealing{}, err
		}
		if d.Fresh[j-1], err = f.commit(fc[j], gc[j]).encode(); err != nil {
			return nil, Dealing{}, err
		}
	}
	return f.subShares(sh.Index, fc, gc, members), d, nil
}

// subShares evaluates the two dealing polynomials at the members'
// indices.
func (f *field) subShares(dealer uint32, fc, gc []elem, members []uint32) []SubShare {
	out := make([]SubShare, len(members))
	for i, j := range members {
		x := big.NewInt(int64(j))
		out[i] = SubShare{Dealer: dealer, Index: j, s: f.eval(fc, x), t: f.eval(gc, x)}
	}
	return out
}

// dealers returns the indices of the dealings' shares as the public
// points their weights are computed for, after holding the dealings to
// the sharing they deal: at least as many as its threshold, no index
// twice, and one new threshold for all.
func dealers(old []point, dealings []Dealing) ([]*big.Int, error) {
	if len(dealings) < len(old) {
		return nil, fmt.Errorf("keyshare: %d dealings of a sharing whose threshold is %d: fewer holders than the threshold do not hold the key", len(dealings), len(old))
	}
	indices := make([]uint32, len(dealings))
	xs := make([]*big.Int, len(dealings))
	for i, d := range dealings {
		indices[i], xs[i] = d.Dealer, big.NewInt(int64(d.Dealer))
		if len(d.Fresh) != len(dealings[0].Fresh) {
			return nil, fmt.Errorf("keyshare: the dealing of share %d is of the threshold %d, that of share %d of %d", d.Dealer, len(d.Fresh)+1, dealings[0].Dealer, len(dealings[0].Fresh)+1)
		}
	}
	if err := checkMembers("dealers", indices); err != nil {
		return nil, err
	}
	return xs, nil
}

// weighted returns the sum of ws[i]·pts[i]. All of it is public.
func weighted(pts []point, ws []*big.Int) point {
	acc := point{new(big.Int), new(big.Int)}
	k := make([]byte, scalarSize)
	for i, p := range pts {
		acc = acc.plus(p.times(ws[i].FillBytes(k)))
	}
	return acc
}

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

// redealt returns the commitments of the new sharing as points, and for
// each dealing the commitments its sub-shares are held to.
func redealt(old []point, dealings []Dealing) ([]point, [][]point, error) {
	xs, err := dealers(old, dealings)
	if err != nil {
		return nil, nil, err
	}
	ws, err := scalars.weights(xs)
	if err != nil {
		return nil, nil, err
	}
	each := make([][]point, len(dealings))
	for i, d := range dealings {
		if each[i], err = d.commitments(old); err != nil {
			return nil, nil, err
		}
	}
	out := make([]point, len(each[0]))
	column := make([]point, len(dealings))
	for j := range out {
		for i := range each {
			column[i] = each[i][j]
		}
		out[j] = weighted(column, ws)
	}
	// The dealers' shares lie on the old polynomials, so the commitments
	// to them interpolate to the old first commitment. The check stays so
	// that an error in this package's own interpolation cannot make a
	// sharing of another key pass for one of this key.
	if !out[0].equal(old[0]) {
		return nil, nil, errors.New("keyshare: the dealers' shares do not interpolate to the sharing's first commitment")
	}
	return out, each, nil
}

// Join gives a member of the new set its share of the new sharing from
// the sub-shares the dealers dealt it: subs[i] is the sub-share of
// dealings[i], all of them for one index. Every sub-share is held to its
// dealing and to the sharing being replaced first, and one that fails is
// named by a *BadSubShareError. Join returns the share and the
// commitments of the new sharing, which the share has been held to.
func Join(old Commitments, dealings []Dealing, subs []SubShare) (Share, Commitments, error) {
	oldPts, err := old.points()
	if err != nil {
		return Share{}, nil, err
	}
	newPts, each, err := redealt(oldPts, dealings)
	if err != nil {
		return Share{}, nil, err
	}
	if len(subs) != len(dealings) {
		return Share{}, nil, fmt.Errorf("keyshare: %d sub-shares for %d dealings", len(subs), len(dealings))
	}
	f := scalars
	xs := make([]*big.Int, len(subs))
	ss, ts := make([]elem, len(subs)), make([]elem, len(subs))
	defer func() {
		clear(ss)
		clear(ts)
	}()
	for i, sub := range subs {
		if sub.Index != subs[0].Index {
			return Share{}, nil, fmt.Errorf("keyshare: sub-shares for the indices %d and %d: a share is joined from the sub-shares for one", subs[0].Index, sub.Index)
		}
		if err := dealings[i].check(each[i], sub); err != nil {
			return Share{}, nil, err
		}
		xs[i], ss[i], ts[i] = big.NewInt(int64(sub.Dealer)), sub.s, sub.t
	}
	s, t, err := f.join(ss, ts, xs)
	if err != nil {
		return Share{}, nil, err
	}
	sh := Share{Index: subs[0].Index, s: s, t: t}
	// When every sub-share has checked, their combination opens the
	// commitment the new sharing has for this index. The check stays for
	// the reason Combine keeps its own.
	if err := check(newPts, sh); err != nil {
		return Share{}, nil, errors.New("keyshare: the sub-shares do not join into a share of the new sharing")
	}
	out := make(Commitments, len(newPts))
	for j, p := range newPts {
		if out[j], err = p.encode(); err != nil {
			return Share{}, nil, err
		}
	}
	return sh, out, nil
}

// join combines the values the dealers with the indices xs dealt one
// member, by the interpolation weights of those indices at zero.
func (f *field) join(ss, ts []elem, xs []*big.Int) (elem, elem, error) {
	ws, err := f.weights(xs)
	if err != nil {
		return elem{}, elem{}, err
	}
	return f.combine(ss, ws), f.combine(ts, ws), nil
}
