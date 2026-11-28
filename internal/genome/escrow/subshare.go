// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package escrow

import (
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// When the holders of a sharing deal it anew (ADR 0042, decision 8), each
// dealer sends every other member of the new set a sub-share of its own
// share, in an envelope to a key that member made for this dealer's
// sub-shares in this re-dealing and offered it under its signing key and
// its chip's report. The envelope is bound to where it belongs: an
// envelope moved to another re-dealing, another generation, another
// sharing of it, another dealer, another member or another dealing of the
// same dealer does not open.
//
// Whether an envelope opens is the same wherever it is opened: a member
// that says one does not open is believed, or not, by whoever opens it
// again with the key the member gives up. So an envelope is under the
// suite this build writes for the family of its key and under no earlier
// one of that family — which a process under fips140=only does not open,
// and another does.

const subShareAADLabel = "vault-genome key-sub-share v1\x00"

var subShareDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// SubShareContext says where a sub-share belongs.
type SubShareContext struct {
	// Redealing names the re-dealing the sub-share is part of: a digest
	// (64 lower-case hex digits) that the dealer and the member compute
	// alike — the operator's policy, the place that is filled, and by
	// which machine.
	Redealing string
	// KeyID is the genome key whose share is dealt anew, and Sharing the
	// ID of the commitments of the sharing being replaced.
	KeyID   string
	Sharing string
	// Dealer and Member are the indices of the holder that deals and of
	// the member the sub-share is for.
	Dealer, Member uint32
	// Dealing is the ID of the dealer's dealing (keyshare.Dealing.ID).
	Dealing string
}

func (c SubShareContext) validate() error {
	switch {
	case !subShareDigestRE.MatchString(c.Redealing) || !subShareDigestRE.MatchString(c.Sharing) || !subShareDigestRE.MatchString(c.Dealing):
		return errors.New("escrow: a sub-share belongs to a re-dealing, a sharing and a dealing, each named by a digest")
	case c.Dealer < 1 || c.Dealer > keyshare.MaxShares || c.Member < 1 || c.Member > keyshare.MaxShares:
		return fmt.Errorf("escrow: a sub-share of dealer %d for member %d; an index is 1 to %d", c.Dealer, c.Member, keyshare.MaxShares)
	case !bundle.IsKeyID(c.KeyID):
		return fmt.Errorf("escrow: %q is not a genome key id", c.KeyID)
	}
	return nil
}

func (c SubShareContext) aad() []byte {
	b := append([]byte(subShareAADLabel), c.Redealing...)
	b = append(b, 0)
	b = append(b, c.KeyID...)
	b = append(b, 0)
	b = append(b, c.Sharing...)
	b = append(b, 0)
	b = append(b, c.Dealing...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint32(b, c.Dealer)
	return binary.BigEndian.AppendUint32(b, c.Member)
}

// SealedSubShare is one sub-share in its envelope.
type SealedSubShare struct {
	// Member is the index of the member it is for.
	Member uint32 `json:"member"`
	// Key is the tag of the public key it is encapsulated to: the key
	// that member offered this dealer.
	Key        string `json:"key"`
	Suite      string `json:"suite"`
	Ciphertext []byte `json:"ciphertext"`
}

// SealSubShare encapsulates a sub-share to the key its member offered,
// bound to where it belongs. The sub-share must be the one the context
// names: of that dealer, for that member.
func SealSubShare(ss keyshare.SubShare, to PublicKey, c SubShareContext) (SealedSubShare, error) {
	if err := c.validate(); err != nil {
		return SealedSubShare{}, err
	}
	switch {
	case ss.Dealer != c.Dealer || ss.Index != c.Member:
		return SealedSubShare{}, fmt.Errorf("escrow: a sub-share of dealer %d for member %d is not sealed as one of dealer %d for member %d", ss.Dealer, ss.Index, c.Dealer, c.Member)
	case to.IsZero():
		return SealedSubShare{}, fmt.Errorf("escrow: no key of member %d to seal a sub-share to", c.Member)
	}
	suite := to.Suite().Latest()
	pt := ss.Bytes()
	ct, err := suite.Wrap(kms.PurposeEscrowSubShare, pt, to.Bytes(), c.aad())
	clear(pt)
	if err != nil {
		return SealedSubShare{}, fmt.Errorf("escrow: seal the sub-share of dealer %d for member %d: %w", c.Dealer, c.Member, err)
	}
	return SealedSubShare{Member: c.Member, Key: KeyTag(to), Suite: string(suite), Ciphertext: ct}, nil
}

// ErrNotThisKey says that a sub-share's envelope is to another key than
// the one it is opened with.
var ErrNotThisKey = errors.New("escrow: the sub-share is sealed to another key")

// Open opens the envelope with the key it was sealed to, at the place it
// belongs. What it returns is the sub-share as it was dealt: of that
// dealer, for that member — and not yet held to the dealer's commitments,
// which is the caller's to do (keyshare.Dealing.Check). An envelope that
// does not open, and one that opens to a sub-share of another dealer or
// for another member, is the dealer's fault and no one else's: nobody but
// the dealer could have made it for this key and this place.
func (s SealedSubShare) Open(key *PrivateKey, c SubShareContext) (keyshare.SubShare, error) {
	if key == nil {
		return keyshare.SubShare{}, errors.New("escrow: no private key to open a sub-share with")
	}
	if err := c.validate(); err != nil {
		return keyshare.SubShare{}, err
	}
	suite := key.Suite().Latest()
	switch {
	case s.Member != c.Member:
		return keyshare.SubShare{}, fmt.Errorf("escrow: the envelope is of a sub-share for member %d, not for member %d", s.Member, c.Member)
	case s.Key != KeyTag(key.PublicKey()):
		return keyshare.SubShare{}, fmt.Errorf("%w: %s, and this key is %s", ErrNotThisKey, s.Key, KeyTag(key.PublicKey()))
	case kms.Suite(s.Suite) != suite:
		return keyshare.SubShare{}, fmt.Errorf("escrow: the sub-share is under KEM suite %q; one sealed to the key it is opened with is under %q", s.Suite, suite)
	}
	raw := key.Bytes()
	pt, err := suite.Unwrap(kms.PurposeEscrowSubShare, s.Ciphertext, raw, c.aad())
	clear(raw)
	if err != nil {
		return keyshare.SubShare{}, fmt.Errorf("escrow: open the sub-share of dealer %d for member %d: %w", c.Dealer, c.Member, err)
	}
	ss, err := keyshare.ParseSubShare(pt)
	clear(pt)
	if err != nil {
		return keyshare.SubShare{}, fmt.Errorf("escrow: the sub-share of dealer %d for member %d: %w", c.Dealer, c.Member, err)
	}
	if ss.Dealer != c.Dealer || ss.Index != c.Member {
		return keyshare.SubShare{}, fmt.Errorf("escrow: the envelope of dealer %d for member %d holds a sub-share of dealer %d for member %d", c.Dealer, c.Member, ss.Dealer, ss.Index)
	}
	return ss, nil
}
