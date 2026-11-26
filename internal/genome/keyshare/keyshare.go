// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package keyshare splits a genome key into shares of which any k give
// the key back and fewer give nothing, and lets every share be checked
// against public commitments that reveal nothing of the key (ADR 0042).
//
// The sharing is Shamir's (Communications of the ACM 22(11), 1979) over
// the field of scalars of NIST P-384: the key, thirty-two bytes read as
// an integer K, is the value at zero of a random polynomial F of degree
// k − 1, and the share with index i holds F(i). Beside F runs a second
// random polynomial G of the same degree, and the share holds G(i) too:
// the commitments are Pedersen's (CRYPTO '91), E_j = f_j·P + g_j·H to
// the j-th coefficients of F and G, with P the base point of P-384 and H
// a second point whose logarithm to P nobody knows. A share (s, t) with
// index i is valid when s·P + t·H is the sum of i^j·E_j. E_0 is uniformly
// distributed whatever the key is, so the commitments tell nothing of
// it; a share's check holds unless that logarithm is found.
//
// The holders of a sharing can deal it anew, to themselves or to another
// set, without the key being assembled (redeal.go; ADR 0042, decision
// 8): each deals its own share as a key is dealt, a member of the new set
// joins what it was dealt into its share of a new sharing of the same
// key, and a share of the old sharing is no share of the new one.
//
// What must not leak is handled without a branch or a table on its
// value: the field arithmetic of field.go for the shares and the
// coefficients, and the standard library's constant-time scalar
// multiplication for the commitments. Intermediate values are zeroed
// where the language lets a caller do so; Go gives no way to wipe what
// the runtime copied.
package keyshare

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// Scheme names this sharing in the formats that carry one.
const Scheme = "shamir-pedersen-p384-v1"

const (
	// KeySize is the length of the key that is split: a genome key.
	KeySize = 32
	// MaxShares bounds the number of shares of one sharing, and so the
	// indices: 1 to MaxShares.
	MaxShares = 255
	// MinThreshold is the least number of shares that may be enough: a
	// sharing that one share opens is not a sharing (ADR 0042, decision 2;
	// FIPS 140-3 Implementation Guidance 9.5.A, [09.23]).
	MinThreshold = 2

	scalarSize = 48
	// ShareSize is the length of a share's encoding: the index, then the
	// two field elements.
	ShareSize = 4 + 2*scalarSize
)

// scalars is the field of scalars of P-384: the integers modulo the
// order of its group.
var scalars = func() *field {
	f, err := newField(curve.Params().N)
	if err != nil {
		panic(err)
	}
	return f
}()

// Share is one share of a key: the index it was dealt under and the
// values of the two polynomials there.
type Share struct {
	Index uint32
	s, t  elem
}

// Wipe erases the share's two values: whoever combined a key from shares
// holds them no longer than the combining (finding A8-10). The index, which
// is no secret, stays.
func (sh *Share) Wipe() { sh.s, sh.t = elem{}, elem{} }

// Bytes encodes the share: the index, big-endian, then the two values.
// The encoding is as secret as the share.
func (sh Share) Bytes() []byte {
	b := make([]byte, 0, ShareSize)
	b = binary.BigEndian.AppendUint32(b, sh.Index)
	b = append(b, scalars.encode(sh.s)...)
	return append(b, scalars.encode(sh.t)...)
}

// ParseShare decodes a share and refuses an index or a value out of range.
func ParseShare(b []byte) (Share, error) {
	if len(b) != ShareSize {
		return Share{}, fmt.Errorf("keyshare: a share is %d bytes, this is %d", ShareSize, len(b))
	}
	sh := Share{Index: binary.BigEndian.Uint32(b)}
	if err := checkIndex(sh.Index); err != nil {
		return Share{}, err
	}
	var err error
	if sh.s, err = scalars.parse(b[4 : 4+scalarSize]); err != nil {
		return Share{}, err
	}
	if sh.t, err = scalars.parse(b[4+scalarSize:]); err != nil {
		return Share{}, err
	}
	return sh, nil
}

func checkIndex(i uint32) error {
	if i < 1 || i > MaxShares {
		return fmt.Errorf("keyshare: a share's index is 1 to %d, this is %d", MaxShares, i)
	}
	return nil
}

// Commitments are the commitments to the coefficients of a sharing's two
// polynomials, the constant terms first: as many compressed points of
// P-384 as the sharing's threshold. They are public.
type Commitments [][]byte

// Threshold is the number of shares that give the key.
func (c Commitments) Threshold() int { return len(c) }

// ID names the sharing: the hex of a SHA-256 over the scheme and the
// commitments. Two sharings of one key have different IDs.
func (c Commitments) ID() string {
	h := sha256.New()
	h.Write([]byte("vault-genome key-sharing v1\x00" + Scheme + "\x00"))
	h.Write([]byte{byte(len(c))})
	for _, e := range c {
		h.Write(e)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Validate holds the commitments to their form: as many as a threshold
// may be, each a point of P-384 in its compressed encoding. A reader
// calls it on what it was sent before it relies on any of it.
func (c Commitments) Validate() error {
	_, err := c.points()
	return err
}

func (c Commitments) points() ([]point, error) {
	if len(c) < MinThreshold || len(c) > MaxShares {
		return nil, fmt.Errorf("keyshare: %d commitments: a threshold is %d to %d", len(c), MinThreshold, MaxShares)
	}
	pts := make([]point, len(c))
	for j, b := range c {
		var err error
		if pts[j], err = parsePoint(b); err != nil {
			return nil, fmt.Errorf("keyshare: commitment %d: %w", j, err)
		}
	}
	return pts, nil
}

// expected returns the commitment the share with the given index must
// open: the sum of index^j·E_j. All of it is public.
func expected(pts []point, index uint32) point {
	q := scalars.qBig
	x, pow := big.NewInt(int64(index)), big.NewInt(1)
	acc := point{new(big.Int), new(big.Int)}
	k := make([]byte, scalarSize)
	for _, e := range pts {
		acc = acc.plus(e.times(pow.FillBytes(k)))
		pow.Mul(pow, x)
		pow.Mod(pow, q)
	}
	return acc
}

// BadShareError says that the share with this index does not open the
// commitment the sharing has for it: it is not a share of this sharing,
// or it was spoiled.
type BadShareError struct{ Index uint32 }

func (e *BadShareError) Error() string {
	return fmt.Sprintf("keyshare: the share with index %d does not check against the commitments", e.Index)
}

// Check holds a share to the commitments of its sharing.
func (c Commitments) Check(sh Share) error {
	pts, err := c.points()
	if err != nil {
		return err
	}
	return check(pts, sh)
}

func check(pts []point, sh Share) error {
	if err := checkIndex(sh.Index); err != nil {
		return err
	}
	if !scalars.commit(sh.s, sh.t).equal(expected(pts, sh.Index)) {
		return &BadShareError{Index: sh.Index}
	}
	return nil
}

// Split shares key among `shares` holders so that any `threshold` of them
// can give it back: it returns the shares, with the indices 1 to `shares`
// in order, and the commitments of the sharing. rnd is the source of the
// polynomials' coefficients and must be a cryptographic one; everything
// drawn from it is zeroed before Split returns.
func Split(key []byte, threshold, shares int, rnd io.Reader) ([]Share, Commitments, error) {
	if len(key) != KeySize {
		return nil, nil, fmt.Errorf("keyshare: the key to split is %d bytes, this is %d", KeySize, len(key))
	}
	if threshold < MinThreshold || shares < threshold || shares > MaxShares {
		return nil, nil, fmt.Errorf("keyshare: %d of %d: the threshold is at least %d and at most the number of shares, which is at most %d", threshold, shares, MinThreshold, MaxShares)
	}
	f := scalars
	fc, gc := make([]elem, threshold), make([]elem, threshold)
	defer func() {
		clear(fc)
		clear(gc)
	}()
	// F(0) is the key as an integer: below 2^256, so below the modulus.
	kb := make([]byte, scalarSize)
	copy(kb[scalarSize-KeySize:], key)
	k0, err := f.parse(kb)
	clear(kb)
	if err != nil {
		return nil, nil, err
	}
	fc[0] = k0
	for j := range fc {
		if j > 0 {
			if fc[j], err = f.random(rnd); err != nil {
				return nil, nil, err
			}
		}
		if gc[j], err = f.random(rnd); err != nil {
			return nil, nil, err
		}
	}
	return deal(fc, gc, shares)
}

// deal makes the shares and the commitments of the sharing whose two
// polynomials have the coefficients fc and gc, the constant terms first.
func deal(fc, gc []elem, shares int) ([]Share, Commitments, error) {
	f := scalars
	cm := make(Commitments, len(fc))
	for j := range cm {
		var err error
		if cm[j], err = f.commit(fc[j], gc[j]).encode(); err != nil {
			return nil, nil, err
		}
	}
	out := make([]Share, shares)
	for i := range out {
		x := big.NewInt(int64(i + 1))
		out[i] = Share{Index: uint32(i + 1), s: f.eval(fc, x), t: f.eval(gc, x)}
	}
	return out, cm, nil
}

// Combine gives the key back from exactly as many shares as the sharing's
// threshold, each with a different index. Every share is held to the
// commitments first, and a share that fails is named by a *BadShareError;
// then the key and the blinding value the shares give are held to the
// first commitment. The caller holds the key to its own name (a genome
// key's ID carries its tag).
func Combine(shares []Share, c Commitments) ([]byte, error) {
	pts, err := c.points()
	if err != nil {
		return nil, err
	}
	if len(shares) != len(pts) {
		return nil, fmt.Errorf("keyshare: the sharing needs %d shares, %d were given", len(pts), len(shares))
	}
	f := scalars
	xs := make([]*big.Int, len(shares))
	ss, ts := make([]elem, len(shares)), make([]elem, len(shares))
	defer func() {
		clear(ss)
		clear(ts)
	}()
	for i, sh := range shares {
		if err := check(pts, sh); err != nil {
			return nil, err
		}
		xs[i], ss[i], ts[i] = big.NewInt(int64(sh.Index)), sh.s, sh.t
	}
	ws, err := f.weights(xs)
	if err != nil {
		return nil, err
	}
	k, t := f.combine(ss, ws), f.combine(ts, ws)
	// When every share has checked, what they interpolate to opens the
	// first commitment (Pedersen 1991, Lemma 4.2). The check stays so
	// that an error in this package's own interpolation cannot hand back
	// a key that is not the one committed to.
	if !f.commit(k, t).equal(pts[0]) {
		return nil, errors.New("keyshare: the shares do not open the sharing's first commitment")
	}
	kb := f.encode(k)
	defer clear(kb)
	if subtle.ConstantTimeCompare(kb[:scalarSize-KeySize], make([]byte, scalarSize-KeySize)) != 1 {
		return nil, errors.New("keyshare: what the shares give is not a 256-bit key")
	}
	return append([]byte{}, kb[scalarSize-KeySize:]...), nil
}
