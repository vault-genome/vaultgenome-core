// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a re-dealing deals anew (ADR 0042, decision 8).
//
// A member records a dealer wrong whose dealing names another sharing than
// the one dealt anew, so which sharing that is has to be one thing for
// every member, whatever reached each of them and in whatever order.
//
// The sharing the sentinel dealt of a generation is that: whoever holds the
// sentinel's record of the generation holds the same. A sharing that a
// re-dealing made is not. It comes in force for one custodian before
// another — each on the certificate as it reaches it —, so that for a time
// one holds the generation by the new sharing and the custodian beside it
// by the old. Which of them a custodian holds is its own to say, and it
// says so in its opening (statement.Dealing.Holds): before anything is
// dealt, under its signature, once.
//
// So a re-dealing deals anew, of the generations its dealers hold:
//
//   - by the sharing the sentinel dealt, every generation that the opening
//     of its dealer does not name;
//   - by a sharing that a re-dealing made, every generation that the
//     opening of every dealer names by that sharing.
//
// A generation that the dealers do not all hold alike is not dealt anew
// here. It stays with those who hold it, by the sharings they hold it by —
// at every moment two custodians that work hold shares of one of them —,
// and nobody is at fault.

// opened is the opening of a dealer as this machine keeps it.
type opened struct {
	digest string
	d      statement.Dealing
}

// openings reads the openings this machine keeps of the dealers of the
// re-dealing — its own, when it deals, and those it took —, by the place of
// their dealer.
func (m Member) openings() (map[uint32]opened, error) {
	said, err := m.Kept.Said(kept.Dealing)
	if err != nil {
		return nil, err
	}
	id, out := m.Redealing.ID(), map[uint32]opened{}
	for _, s := range said {
		d, err := statement.ReadDealing(s.Raw)
		if err != nil || d.Place != s.Place || d.Redealing.ID() != id || len(d.Generations) != 0 {
			continue
		}
		out[d.Place] = opened{digest: s.Digest, d: d}
	}
	return out, nil
}

// sharing gives the commitments of a sharing of a genome key by its ID,
// when this machine holds them: the one the sentinel dealt, or one that a
// re-dealing made.
func (m Member) sharing(keyID, id string) (keyshare.Commitments, bool) {
	if m.Sharing != nil {
		if cm, held := m.Sharing(keyID); held && cm.ID() == id {
			return cm, true
		}
	}
	// Whoever asks holds what it is given to the ID it asked by.
	if m.Made != nil {
		return m.Made(keyID, id)
	}
	return nil, false
}

// replaced gives the commitments of the sharing of a genome key that the
// dealer in a place deals anew in this re-dealing, by what this machine
// keeps and holds. named is the sharing a dealing of that dealer names,
// where the question is of a dealing.
//
//   - The dealer's opening names the key by a sharing that a re-dealing
//     made: that sharing, once the opening of every dealer is here and
//     names the key by it, and this machine holds its commitments. An
//     opening that is not here yet, or commitments this machine has not,
//     is ErrNotYet; a dealer that does not hold the key by that sharing is
//     ErrNotHere.
//   - The dealer's opening does not name the key: the sharing the sentinel
//     dealt, as this machine holds its record — ErrNotYet when it holds
//     none.
//   - The dealer's opening is not here yet: the sentinel's sharing, when
//     that is the one named. What the opening says of the key is held
//     against the dealing when it comes (Dealt). Any other sharing named is
//     ErrNotYet: it is the opening that says whether the dealer holds it.
func (m Member) replaced(dealer uint32, keyID, named string) (keyshare.Commitments, error) {
	openings, err := m.openings()
	if err != nil {
		return nil, err
	}
	sealed := func() (keyshare.Commitments, error) {
		if m.Sharing != nil {
			if cm, held := m.Sharing(keyID); held {
				return cm, nil
			}
		}
		return nil, fmt.Errorf("%w: %s", ErrNotYet, keyID)
	}
	opening, here := openings[dealer]
	if !here {
		cm, err := sealed()
		if err != nil {
			return nil, err
		}
		if cm.ID() != named {
			return nil, fmt.Errorf("%w: the opening of the dealer in place %d has not come, and says by which sharing it holds %s", ErrNotYet, dealer, keyID)
		}
		return cm, nil
	}
	of, is := opening.d.Holding(keyID)
	if !is {
		return sealed()
	}
	for _, seat := range m.Redealing.Dealers() {
		other, here := openings[seat.Place]
		if !here {
			return nil, fmt.Errorf("%w: the opening of the dealer in place %d has not come, and says whether it holds %s by the sharing %.12s too", ErrNotYet, seat.Place, keyID, of)
		}
		if theirs, _ := other.d.Holding(keyID); theirs != of {
			return nil, fmt.Errorf("%w: the dealer in place %d holds %s by the sharing %.12s, and the dealer in place %d does not", ErrNotHere, dealer, keyID, of, seat.Place)
		}
	}
	if m.Made != nil {
		if cm, held := m.Made(keyID, of); held && cm.ID() == of {
			return cm, nil
		}
	}
	return nil, fmt.Errorf("%w: the sharing %.12s of %s, which a re-dealing made and this machine has not been shown", ErrNotYet, of, keyID)
}
