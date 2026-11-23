// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a re-dealing deals anew (ADR 0042, decision 8).
//
// A generation is dealt anew from one sharing: every dealer deals its share
// of that one, and every member holds what it is dealt to that one. Which
// sharing it is has to be one thing for all of them, whatever reached each
// and in whatever order.
//
// The sharing the sentinel dealt of a generation is that by itself: whoever
// holds the sentinel's record of the generation holds the same. A sharing
// that a re-dealing made is not. A machine joins its share of it, checks
// it and says so; the sharing comes in force for it when the same word of
// every member has reached it, and that is one moment for one custodian
// and another for the custodian beside it — or none, when a member was
// lost before its word left it. In force says that the shares it replaces
// may go, and no more than that. The share a machine joined and checked is
// its share of that sharing from the moment it checked it.
//
// So which sharings a custodian holds a share of is its own to say, and it
// says so in its opening (statement.Dealing.Holds): before anything is
// dealt, under its signature, once — for each generation every sharing it
// holds a checked share of, in force or not, with the commitments. And a
// re-dealing deals a generation anew from the newest sharing that every
// dealer holds a share of:
//
//   - a dealer that names nothing of a generation holds it by what the
//     sentinel dealt, and by nothing else;
//   - of the sharings the dealer in the lowest place holds, in its order,
//     the newest that every other dealer holds too is the one dealt anew.
//
// That is a function of the openings and of the sentinel's record, and of
// nothing a machine supposes. Two custodians that each joined their share
// of a sharing deal it anew whichever of them it is in force for, and
// whether the third member ever said its word.
//
// A generation of which the dealers hold no sharing in common is not dealt
// anew here. It stays with those who hold it, by the sharings they hold it
// by, and nobody is at fault.
//
// And a re-dealing deals nothing of a generation the sentinel dealt to the
// set it leaves, as that set. The sentinel's record names the set it dealt
// each generation to, the machine in each place (sentinel.Custody.
// Custodians); the re-dealing that set came by, none for a policy's own
// (InForce); and the policy it dealt under. A generation is dealt to the
// set the re-dealing r leaves, as that set, when its record names the
// machines of r's new set in their places, and either names r, under r's
// policy — the sentinel dealt it to the set r left, by the lineage that
// shows r —, or names no re-dealing, under a policy after r's: the
// operator's next policy names the set a re-dealing of the policy before
// left as its own and goes on with that re-dealing (Named.Inherited), and
// the sentinel deals to that set as the next policy's own. Such a
// generation is that set's already — every member holds its share of the
// sentinel's sharing, the machine that came in among them —, and to deal
// it anew would only put another sharing in place of the one the record
// names. So a dealer deals nothing of it, and a dealing of it shows its
// dealer wrong to whoever holds the record.
//
// A record of those machines in those places that was made before r is
// none of that: it says what the sentinel dealt them then, and since then
// a re-dealing may have put a sharing of its own in force for them and
// their shares of the sentinel's gone (decision 8) — a set comes back to
// machines it had before when the operator's next policy names one in its
// reserve. Such a generation is dealt anew as any other.
//
// That too is a function of the sentinel's record and the re-dealing, the
// same for every member whatever reached it first: the rounds of a
// re-dealing go on after it stands, and a generation the sentinel deals
// meanwhile is dealt anew in it, or not, by what the record says, not by
// when it came.

// Sealed is what a re-dealing reads of the sentinel's record of a
// generation, as the record names it: the commitments of the sharing the
// sentinel dealt; the set it dealt it to, each machine in its place; the
// re-dealing that set came by, by its ID, none for a policy's own; and the
// serial of the policy it dealt under. A dealer leaves a generation dealt
// to the set its re-dealing leaves out of what it deals (Deal), a member
// finds the dealer of one wrong (Dealt), and nothing waits for it
// (Waiting).
type Sealed struct {
	Commitments  keyshare.Commitments
	To           []statement.Seat
	InForce      string
	PolicySerial uint64
}

// dealtTo says whether the sentinel dealt the generation to the set the
// re-dealing r leaves, as that set: to the machines of r's new set in their
// places, and by r under r's policy or as the own set of a policy after
// r's.
func (s Sealed) dealtTo(r statement.Redealing) bool {
	switch {
	case !slices.Equal(s.To, r.To):
		return false
	case s.InForce != "":
		return s.InForce == r.ID() && s.PolicySerial == r.PolicySerial
	default:
		return s.PolicySerial > r.PolicySerial
	}
}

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

// sealed gives the commitments of the sharing the sentinel dealt of a
// genome key, as this machine holds its record: ErrNotYet when it holds
// none.
func (m Member) sealed(keyID string) (keyshare.Commitments, error) {
	if m.Sharing != nil {
		if s, held := m.Sharing(keyID); held {
			return s.Commitments, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNotYet, keyID)
}

// sharing gives the commitments of a sharing of a genome key by its ID,
// when this machine holds them: the one the sentinel dealt, from its
// record of the generation; or any other, from the opening of a dealer
// that names it, among the openings given. An opening carries the
// commitments of what it names, and the ID is their digest: they are the
// same in whichever opening they are found.
func (m Member) sharing(openings map[uint32]opened, keyID, id string) (keyshare.Commitments, bool) {
	if m.Sharing != nil {
		if s, held := m.Sharing(keyID); held && s.Commitments.ID() == id {
			return s.Commitments, true
		}
	}
	for _, o := range openings {
		for _, h := range o.d.Held(keyID) {
			if h.Sharing == id {
				return h.Commitments, true
			}
		}
	}
	return nil, false
}

// base gives the sharing that this re-dealing deals a genome key anew
// from: the newest that every dealer holds a share of, by the openings.
// It is what a dealer goes by that named the key in its own opening; one
// that named nothing of it deals what the sentinel dealt, and waits for no
// opening.
//
// The opening of a dealer that is not here yet is ErrNotYet, and so is a
// generation of which this machine has no record of the sentinel's where
// a dealer names nothing of it. Dealers that hold no sharing of the key in
// common are ErrNotHere.
func (m Member) base(openings map[uint32]opened, keyID string) (keyshare.Commitments, error) {
	dealers := m.Redealing.Dealers()
	held := make([][]statement.Holding, len(dealers))
	for i, seat := range dealers {
		o, here := openings[seat.Place]
		if !here {
			return nil, fmt.Errorf("%w: the opening of the dealer in place %d has not come, and says which sharings of %s it holds a share of", ErrNotYet, seat.Place, keyID)
		}
		// A dealer that names nothing of the key holds it by what the
		// sentinel dealt.
		if held[i] = o.d.Held(keyID); len(held[i]) == 0 {
			cm, err := m.sealed(keyID)
			if err != nil {
				return nil, err
			}
			held[i] = []statement.Holding{{KeyID: keyID, Sharing: cm.ID(), Commitments: cm}}
		}
	}
	// Of what the first dealer holds, the newest that every other holds.
	for _, h := range slices.Backward(held[0]) {
		common := true
		for _, theirs := range held[1:] {
			common = common && slices.ContainsFunc(theirs, func(t statement.Holding) bool { return t.Sharing == h.Sharing })
		}
		if common {
			return h.Commitments, nil
		}
	}
	return nil, fmt.Errorf("%w: its dealers hold no share of one sharing of %s in common", ErrNotHere, keyID)
}

// anew gives the commitments of the sharing that a dealing of the dealer
// in a place names for a genome key, and deals anew: what this machine holds every
// sub-share of that dealing to. An error says that nothing is shown and
// the dealing is not taken now; wrong says that the dealer is shown wrong,
// to whoever holds its opening and the sentinel's record.
//
//   - The dealer's opening names the key: the sharing named in the dealing
//     is one of those the opening names (statement.Opened holds the two to
//     that), with the commitments the opening carries. They are of the key
//     the sentinel sealed — their first is the first of the sentinel's
//     record —, or the dealer names, for this key, a sharing of another.
//   - The dealer's opening does not name the key: the dealing names the
//     sharing the sentinel dealt, or the dealer is wrong.
//   - The dealer's opening is not here yet: the sentinel's sharing, when
//     that is the one named, and what the opening says of the key is held
//     against the dealing when it comes (Dealt). Any other sharing named is
//     ErrNotYet: it is the opening that says whether the dealer holds it.
//
// Without the sentinel's record of the key nothing of it is taken:
// ErrNotYet. (A dealing of a key the sentinel dealt to the set this
// re-dealing deals to does not come here: it shows its dealer wrong when it
// comes, in Dealt.)
func (m Member) anew(openings map[uint32]opened, dealer uint32, keyID, named string) (cm keyshare.Commitments, wrong, err error) {
	sealed, err := m.sealed(keyID)
	if err != nil {
		return nil, nil, err
	}
	opening, here := openings[dealer]
	if !here {
		if sealed.ID() != named {
			return nil, nil, fmt.Errorf("%w: the opening of the dealer in place %d has not come, and says which sharings of %s it holds a share of", ErrNotYet, dealer, keyID)
		}
		return sealed, nil, nil
	}
	who := m.Redealing.To[dealer-1].ID
	held := opening.d.Held(keyID)
	if len(held) == 0 {
		if sealed.ID() != named {
			return nil, fmt.Errorf("replace: the dealing of %s by %s names the sharing %.12s; the one this machine holds of that key under the sentinel's record is %.12s", keyID, who, named, sealed.ID()), nil
		}
		return sealed, nil, nil
	}
	for _, h := range held {
		if h.Sharing != named {
			continue
		}
		if !bytes.Equal(h.Commitments[0], sealed[0]) {
			return nil, fmt.Errorf("replace: the opening of %s names the sharing %.12s of %s, which its dealing deals anew, and that is a sharing of another key than the one this machine holds under the sentinel's record", who, named, keyID), nil
		}
		return h.Commitments, nil, nil
	}
	// The two statements of one dealer do not agree, and showed it wrong
	// when the second of them came (Dealt): nothing is taken of this one.
	return nil, nil, fmt.Errorf("replace: the dealing of %s by %s names the sharing %.12s, which its opening does not", keyID, who, named)
}
