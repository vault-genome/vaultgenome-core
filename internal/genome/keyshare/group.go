// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"crypto/elliptic"
	"encoding/hex"
	"errors"
	"math/big"
)

// The group of the commitments is NIST P-384. Its arithmetic is the
// standard library's, which is crypto/internal/fips140/nistec behind the
// crypto/elliptic interface: the only exported point arithmetic of P-384
// in the toolchain. The methods used are marked deprecated there as a
// "low-level unsafe API" for those who want ECDH; a commitment needs the
// group law itself. A scalar is passed as bytes of the order's length and
// is multiplied in constant time; coordinates come back as big integers.
var curve = elliptic.P384()

// PointSize is the length of a point's compressed encoding (SEC 1,
// Version 2.0, §2.3.3).
const PointSize = 49

// point is a point of the group in affine coordinates; (0, 0) stands for
// the point at infinity, as in crypto/elliptic.
type point struct{ x, y *big.Int }

func (p point) infinity() bool { return p.x.Sign() == 0 && p.y.Sign() == 0 }

func (p point) equal(q point) bool { return p.x.Cmp(q.x) == 0 && p.y.Cmp(q.y) == 0 }

// plus returns p + q.
func (p point) plus(q point) point {
	x, y := curve.Add(p.x, p.y, q.x, q.y) //nolint:staticcheck // SA1019: the group law of P-384, see the comment on curve
	return point{x, y}
}

// times returns k·p for a scalar k given as bytes of the order's length.
func (p point) times(k []byte) point {
	x, y := curve.ScalarMult(p.x, p.y, k) //nolint:staticcheck // SA1019: the group law of P-384, see the comment on curve
	return point{x, y}
}

// baseTimes returns k·P for the base point P.
func baseTimes(k []byte) point {
	x, y := curve.ScalarBaseMult(k) //nolint:staticcheck // SA1019: the group law of P-384, see the comment on curve
	return point{x, y}
}

// encode writes p compressed. The point at infinity has no such encoding,
// and a commitment that is the point at infinity is not one this package
// writes or reads.
func (p point) encode() ([]byte, error) {
	if p.infinity() {
		return nil, errors.New("keyshare: the point at infinity is not a commitment")
	}
	return elliptic.MarshalCompressed(curve, p.x, p.y), nil
}

// parsePoint reads a compressed point and refuses anything that is not a
// point of the curve. A point has one compressed encoding and no other is
// read: the standard library's decoder refuses a coordinate that is not
// reduced, and the point at infinity has none.
func parsePoint(b []byte) (point, error) {
	if len(b) != PointSize {
		return point{}, errors.New("keyshare: a commitment is a compressed point of P-384, 49 bytes")
	}
	x, y := elliptic.UnmarshalCompressed(curve, b)
	if x == nil {
		return point{}, errors.New("keyshare: not a point of P-384")
	}
	return point{x, y}, nil
}

// pedersenH is the second generator of the commitments: the point
// hash_to_curve gives for hLabel under hDST (RFC 9380, suite
// P384_XMD:SHA-384_SSWU_RO_). Nobody knows its logarithm to the base
// point, which is what makes a commitment binding (Pedersen 1991,
// Theorem 3.1). The bytes are fixed here; TestPedersenH derives them
// again.
const (
	hDST   = "VAULT-GENOME-KEYSHARE-V01-with-P384_XMD:SHA-384_SSWU_RO_"
	hLabel = "the second generator of the Pedersen commitments of shamir-pedersen-p384-v1"
)

var pedersenH = mustPoint(pedersenHBytes)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("keyshare: " + err.Error())
	}
	return b
}

func mustPoint(b []byte) point {
	p, err := parsePoint(b)
	if err != nil {
		panic("keyshare: the second generator is not a point: " + err.Error())
	}
	return p
}

// commit returns the Pedersen commitment s·P + t·H to s with the blinding
// value t. With t uniform in the field it is uniform in the group
// whatever s is. The two products, which are not public, pass through
// crypto/elliptic's big integers on their way into the sum: the time of
// that depends on a coordinate only through its length in words, which
// differs from the full length for one coordinate in 2^64, and what the
// runtime keeps of them is not wiped (see the package comment).
func (f *field) commit(s, t elem) point {
	sb, tb := f.encode(s), f.encode(t)
	c := baseTimes(sb).plus(pedersenH.times(tb))
	clear(sb)
	clear(tb)
	return c
}
