// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What the machines of a re-dealing give each other, and what one of them
// does of its own accord (ADR 0042, decision 8).
//
// A machine gives every other member of the new set its own statements of
// the re-dealing, as it keeps them: its dealings, its acceptances, its
// records that something is in force, and its accusations, each with the
// dealing it accuses. With them it gives the dealings of the other dealers
// that it keeps, taken or kept apart: a dealer that gives one member one
// dealing and another a second — two openings, or two dealings of one
// generation — is shown wrong by whoever holds both (statement.Twice), and
// so every member comes to hold both (finding A3-7). Every statement is
// under its maker's signature and its TEE's report, so a parcel is held to
// nothing by itself: what it carries is taken one by one, as its maker's
// or not at all. The order in
// which parcels come, how often one comes and whether one is lost change
// nothing but the time it takes.
//
// A turn is everything a machine does in the re-dealing without being
// asked: it finishes what a restart interrupted, opens and deals when it
// is a custodian that stays, joins and accepts what it has been dealt, has
// the re-dealing stand and puts its generations in force — each as far as
// the rules and what it has heard let it — and makes up its parcel. A
// machine goes through the same turn however often: nothing is done twice.

// ParcelSchema is the schema of a parcel.
const ParcelSchema = "vault-genome/custody-parcel/v1"

// Charge is an accusation, and the dealing it is of.
type Charge struct {
	Accusation []byte `json:"accusation"`
	Dealing    []byte `json:"dealing"`
}

// Parcel is one machine's statements of a re-dealing, as it gives them to
// another member of the new set.
type Parcel struct {
	Schema    string              `json:"schema"`
	Redealing statement.Redealing `json:"redealing"`
	// Dealings are its dealings, the opening first; Acceptances its
	// acceptances; InForce its records that the re-dealing stands, and that
	// generations are in force; Charges its accusations; Taken the dealings
	// of the other dealers it keeps, taken or kept apart, each as it keeps
	// it.
	Dealings    [][]byte `json:"dealings,omitempty"`
	Acceptances [][]byte `json:"acceptances,omitempty"`
	InForce     [][]byte `json:"in_force,omitempty"`
	Charges     []Charge `json:"charges,omitempty"`
	Taken       [][]byte `json:"taken,omitempty"`
}

// Turned is what a turn came to.
type Turned struct {
	// Parcel is what this machine has to give every other member: each
	// statement kept, and on its log.
	Parcel Parcel
	// Stopped says that a fault is on this machine's record of the
	// re-dealing: it accepts nothing more of it, deals nothing more in it
	// and puts nothing more of it in force. Elsewhere says that another
	// re-dealing of the set stands for it. OtherSide says that it accepted
	// the openings of a re-dealing of the set that leaves another holder
	// out, and so takes no part in this one, which stands for nobody; Side
	// says it as the rules do.
	Stopped, Elsewhere, OtherSide bool
	Side                          string
	// Later is what could not be done now and may be done at a later turn,
	// each said: an offer that is still missing, a key the machine has no
	// record of yet, a TEE's report that could not be checked.
	Later []error
}

// later sorts an act's error into what a turn came to: the two states a
// machine can be in, and what is to be tried again.
func (t *Turned) later(what string, err error) {
	switch {
	case err == nil:
	case errors.Is(err, ErrStopped):
		t.Stopped = true
	case errors.Is(err, ErrElsewhere):
		t.Elsewhere = true
	case errors.Is(err, ErrOtherSide):
		t.OtherSide, t.Side = true, err.Error()
	default:
		t.Later = append(t.Later, fmt.Errorf("%s: %w", what, err))
	}
}

// Turn is this machine's turn in the re-dealing. bids are the offers it
// holds of the other members, when it is a custodian that stays: with one
// of each it opens the re-dealing and deals its shares of the genome keys
// named. It returns the parcel to give every other member, and what state
// the machine is in.
//
// An error says that the turn gave nothing: what the machine keeps could
// not be read, or its log could not be written — a parcel carries nothing
// that is not on the log.
func (m Member) Turn(bids []Bid, keyIDs []string) (Turned, error) {
	var t Turned
	if _, err := m.Resume(); err != nil {
		return Turned{}, err
	}
	t.later("judge the accusations it keeps", m.Judge())
	if m.deals() == nil {
		_, err := m.Open(bids)
		t.later("open the re-dealing", err)
		if err == nil {
			_, err = m.Deal(bids, keyIDs)
			t.later("deal its shares", err)
		}
	}
	_, err := m.Join()
	t.later("join and accept", err)
	_, err = m.Stand()
	t.later("have the re-dealing stand", err)
	var gerr error
	if t.Parcel, gerr = m.give(); gerr != nil {
		return Turned{}, gerr
	}
	return t, nil
}

// give makes up this machine's parcel from what it keeps as its own, and
// has each statement on the log before it is in the parcel: a restart that
// fell between the keeping and the record is finished here.
func (m Member) give() (Parcel, error) {
	p := Parcel{Schema: ParcelSchema, Redealing: m.Redealing}
	var err error
	if m.deals() == nil {
		if p.Dealings, err = m.Dealings(); err != nil {
			return Parcel{}, err
		}
	}
	_, parts, rank, err := m.family()
	if err != nil {
		return Parcel{}, err
	}
	for _, own := range parts[rank].own {
		if err := m.record(own); err != nil {
			return Parcel{}, err
		}
		p.Acceptances = append(p.Acceptances, own.raw)
	}
	if p.InForce, err = m.settle(); err != nil {
		return Parcel{}, err
	}
	accusations, err := m.Kept.Said(kept.Accusation)
	if err != nil {
		return Parcel{}, err
	}
	refused, err := m.Kept.Said(kept.Refused)
	if err != nil {
		return Parcel{}, err
	}
	for _, s := range accusations {
		if s.Place != m.Place {
			continue
		}
		var a statement.Accusation
		if err := json.Unmarshal(s.Raw, &a); err != nil {
			return Parcel{}, fmt.Errorf("replace: an accusation this machine keeps as its own: %w", err)
		}
		// Its accusation is of a dealing it did not take, which it keeps
		// beside it (accuse): the one of that digest.
		for _, d := range refused {
			if d.Digest == a.Dealing {
				p.Charges = append(p.Charges, Charge{Accusation: s.Raw, Dealing: d.Raw})
			}
		}
	}
	if p.Taken, err = m.taken(); err != nil {
		return Parcel{}, err
	}
	return p, nil
}

// taken are the dealings of the other dealers this machine keeps, those it
// took and then those it keeps apart, as it keeps them (Parcel.Taken). A
// dealing is kept as one of the two, and never both (Dealt, judge).
func (m Member) taken() ([][]byte, error) {
	var out [][]byte
	for _, kind := range []kept.Kind{kept.Dealing, kept.Refused} {
		said, err := m.Kept.Said(kind)
		if err != nil {
			return nil, err
		}
		for _, s := range said {
			if s.Place != m.Place {
				out = append(out, s.Raw)
			}
		}
	}
	return out, nil
}

// Take takes a parcel as it came: each statement in it as its maker's, or
// not at all — a dealing (Dealt), of the parcel's maker or of another
// dealer, an accusation with its dealing (Accused), an acceptance
// (Accepted), a record that something is in force (InForce). Of the
// dealings of others the parcel carries, one of this machine's own place
// is one it made and keeps, and is passed over; one it did not make is
// said.
// It returns what was not taken, each said; the rest of the parcel is
// taken all the same. What this machine comes to of a dealing — that it
// took it, that it accuses, that the dealing shows its dealer wrong — it
// keeps, and gives at its next turn.
func (m Member) Take(p Parcel) []error {
	if p.Schema != ParcelSchema {
		return []error{fmt.Errorf("replace: a parcel of schema %q; this machine takes %q", p.Schema, ParcelSchema)}
	}
	if p.Redealing.ID() != m.Redealing.ID() {
		return []error{errors.New("replace: the parcel is of another re-dealing than this one")}
	}
	var not []error
	for i, raw := range p.Dealings {
		if _, err := m.Dealt(raw); err != nil {
			not = append(not, fmt.Errorf("dealing %d of the parcel: %w", i+1, err))
		}
	}
	own, err := m.Kept.Said(kept.Dealing)
	if err != nil {
		return append(not, err)
	}
	for i, raw := range p.Taken {
		if place, err := dealer(raw); err == nil && place == m.Place {
			if !has(own, m.Place, statement.Digest(raw)) {
				not = append(not, fmt.Errorf("dealing %d of another dealer in the parcel: one of this machine's place that it did not make", i+1))
			}
			continue
		}
		if _, err := m.Dealt(raw); err != nil {
			not = append(not, fmt.Errorf("dealing %d of another dealer in the parcel: %w", i+1, err))
		}
	}
	for i, c := range p.Charges {
		if _, err := m.Accused(c.Dealing, c.Accusation); err != nil {
			not = append(not, fmt.Errorf("accusation %d of the parcel: %w", i+1, err))
		}
	}
	for i, raw := range p.Acceptances {
		if err := m.Accepted(raw); err != nil {
			not = append(not, fmt.Errorf("acceptance %d of the parcel: %w", i+1, err))
		}
	}
	for i, raw := range p.InForce {
		if err := m.InForce(raw); err != nil {
			not = append(not, fmt.Errorf("record %d of the parcel that something is in force: %w", i+1, err))
		}
	}
	return not
}
