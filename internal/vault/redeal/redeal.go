// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package redeal holds the rules by which the holders of a sharing of a
// genome key deal it anew (ADR 0042, decision 8): in which re-dealings a
// holder deals, when it puts one in force, what it destroys then, and what
// it gives a standby meanwhile.
//
// The arithmetic is internal/genome/keyshare's. What is here is the order
// of things, and it is what keeps a key from being lost. A sharing may be
// dealt anew more than once before any re-dealing of it stands: to the
// next machine of the reserve when the one that was to come in never
// answers, or to the same holders (a renewal) while one of them is being
// lost. Each such re-dealing makes shares of another sharing of the same
// key, and shares of two of them give nothing. A holder that destroyed its
// old share for one re-dealing while another holder destroyed its own for
// a second would leave the key with nobody.
//
// The rules are pure. A Holder is what one machine has done and what it
// holds of the others' signed records; its methods say what it may do
// next, and do it to the Holder. Nothing here signs, sends, checks a
// signature or touches a share: the caller does, and gives a Holder only
// what it has verified. Because every rule only ever asks for more
// records, never for the absence of one, a holder that has not yet seen a
// record does nothing that it could not also do having seen it: the order
// in which records arrive cannot make a holder break a rule.
//
// The rules, for a holder of the sharing being replaced:
//
//   - It deals its share once in a re-dealing, and only while it holds
//     that share.
//   - It accepts a re-dealing — signs that it holds its share of the new
//     sharing, checked — whenever it does. An acceptance binds nobody.
//   - It puts a re-dealing in force when it holds the acceptances of all
//     members of the new set, its own among them — unless it has dealt in
//     a later re-dealing. Then it puts the earlier one in force only when,
//     for every later one it dealt in, it holds the record of another
//     dealer of that later one that it has put the earlier one in force.
//   - Putting a re-dealing in force, it destroys its share of the sharing
//     being replaced and its shares of every other re-dealing of it.
//   - It gives a standby every share it holds: the old one, and that of
//     every re-dealing it has joined.
//
// Why at most one re-dealing of a sharing comes to stand among those who
// deal in the later of two: a re-dealing needs the dealing of every one of
// its dealers, and the first of them to put an earlier re-dealing in force
// has no record of another to go by, so it did so before it dealt in the
// later one — and, its share destroyed, never deals in it.
package redeal

import (
	"errors"
	"fmt"
	"sort"
)

// ID names a machine: a holder of the sharing, or a machine of the reserve.
type ID string

// Attempt is one re-dealing of a sharing. Rank orders the re-dealings of
// one sharing: a renewal by the same holders comes before any replacement,
// and a replacement by an earlier machine of the operator's reserve before
// one by a later machine. Dealers are the holders that deal in it — every
// holder that stays — and Members the new set.
type Attempt struct {
	Rank    int
	Dealers []ID
	Members []ID
}

func has(ids []ID, id ID) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// Progress is what a holder has done in one re-dealing, and whose signed
// records of it the holder holds.
type Progress struct {
	// Dealt: this holder dealt its share in it.
	Dealt bool
	// Share: this holder holds its share of the new sharing, checked.
	Share bool
	// Accepted are the machines whose acceptances this holder holds, its
	// own among them once it has signed.
	Accepted map[ID]bool
	// InForce are the machines whose records that they put this re-dealing
	// in force this holder holds, its own among them once it has.
	InForce map[ID]bool
}

// Holder is one machine's part in the re-dealings of one sharing.
type Holder struct {
	Me ID
	// Old: it holds its share of the sharing being replaced. A machine of
	// the reserve never did.
	Old bool
	// Attempts are the re-dealings of the sharing this machine knows of,
	// by rank, and Seen its progress in each.
	Attempts map[int]Attempt
	Seen     map[int]*Progress
}

// NewHolder returns the part of the machine me in the re-dealings given,
// before anything has happened.
func NewHolder(me ID, holdsOld bool, attempts ...Attempt) (*Holder, error) {
	h := &Holder{Me: me, Old: holdsOld, Attempts: map[int]Attempt{}, Seen: map[int]*Progress{}}
	for _, a := range attempts {
		if err := h.Add(a); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// Add makes a re-dealing known to the holder. A second re-dealing of the
// same rank is refused: a rank names one new set.
func (h *Holder) Add(a Attempt) error {
	if _, ok := h.Attempts[a.Rank]; ok {
		return fmt.Errorf("redeal: a second re-dealing of rank %d", a.Rank)
	}
	if len(a.Dealers) == 0 || len(a.Members) == 0 {
		return fmt.Errorf("redeal: the re-dealing of rank %d has no dealers or no members", a.Rank)
	}
	h.Attempts[a.Rank] = a
	h.Seen[a.Rank] = &Progress{Accepted: map[ID]bool{}, InForce: map[ID]bool{}}
	return nil
}

func (h *Holder) at(rank int) (Attempt, *Progress, error) {
	a, ok := h.Attempts[rank]
	if !ok {
		return Attempt{}, nil, fmt.Errorf("redeal: no re-dealing of rank %d is known", rank)
	}
	return a, h.Seen[rank], nil
}

// Standing returns the rank of the re-dealing this machine has put in
// force, if it has put one.
func (h *Holder) Standing() (int, bool) {
	for rank, p := range h.Seen {
		if p.InForce[h.Me] {
			return rank, true
		}
	}
	return 0, false
}

// MayDeal says whether the holder may deal its share in the re-dealing of
// this rank: it is one of its dealers, it holds the share, and it has not
// dealt in it before.
func (h *Holder) MayDeal(rank int) error {
	a, p, err := h.at(rank)
	if err != nil {
		return err
	}
	switch {
	case !has(a.Dealers, h.Me):
		return fmt.Errorf("redeal: %s does not deal in the re-dealing of rank %d", h.Me, rank)
	case !h.Old:
		return errors.New("redeal: the share of the sharing being replaced is destroyed, and is not dealt")
	case p.Dealt:
		return fmt.Errorf("redeal: %s has dealt in the re-dealing of rank %d: a share is dealt once in a re-dealing", h.Me, rank)
	}
	return nil
}

// Deal records that the holder dealt in the re-dealing of this rank. The
// caller has kept the dealing where a restart finds it.
func (h *Holder) Deal(rank int) error {
	if err := h.MayDeal(rank); err != nil {
		return err
	}
	h.Seen[rank].Dealt = true
	return nil
}

// Join records that the holder holds its share of the new sharing of this
// rank, checked: the caller joined the sub-shares of every dealer.
func (h *Holder) Join(rank int) error {
	a, p, err := h.at(rank)
	if err != nil {
		return err
	}
	if !has(a.Members, h.Me) {
		return fmt.Errorf("redeal: %s is no member of the re-dealing of rank %d", h.Me, rank)
	}
	if _, standing := h.Standing(); standing && !p.InForce[h.Me] {
		return errors.New("redeal: another re-dealing of the sharing stands: no share of this one is taken")
	}
	p.Share = true
	return nil
}

// MayAccept says whether the holder may sign its acceptance of the
// re-dealing of this rank: it holds its share of the new sharing, checked.
func (h *Holder) MayAccept(rank int) error {
	a, p, err := h.at(rank)
	if err != nil {
		return err
	}
	switch {
	case !has(a.Members, h.Me):
		return fmt.Errorf("redeal: %s is no member of the re-dealing of rank %d", h.Me, rank)
	case !p.Share:
		return fmt.Errorf("redeal: %s holds no checked share of the re-dealing of rank %d", h.Me, rank)
	}
	return nil
}

// Accept records the holder's own acceptance.
func (h *Holder) Accept(rank int) error {
	if err := h.MayAccept(rank); err != nil {
		return err
	}
	h.Seen[rank].Accepted[h.Me] = true
	return nil
}

// Accepted records the acceptance of another machine, which the caller has
// verified: its signature, and that it names the dealings and the new
// commitments this holder joined.
func (h *Holder) Accepted(rank int, by ID) error {
	a, p, err := h.at(rank)
	if err != nil {
		return err
	}
	if !has(a.Members, by) {
		return fmt.Errorf("redeal: %s is no member of the re-dealing of rank %d", by, rank)
	}
	p.Accepted[by] = true
	return nil
}

// InForce records another machine's signed record that it put the
// re-dealing of this rank in force, which the caller has verified.
func (h *Holder) InForce(rank int, by ID) error {
	a, p, err := h.at(rank)
	if err != nil {
		return err
	}
	if !has(a.Members, by) {
		return fmt.Errorf("redeal: %s is no member of the re-dealing of rank %d", by, rank)
	}
	p.InForce[by] = true
	return nil
}

// later returns the ranks above rank in which the holder has dealt, in
// order.
func (h *Holder) later(rank int) []int {
	var out []int
	for r, p := range h.Seen {
		if r > rank && p.Dealt {
			out = append(out, r)
		}
	}
	sort.Ints(out)
	return out
}

// MayPutInForce says whether the holder may put the re-dealing of this
// rank in force.
func (h *Holder) MayPutInForce(rank int) error {
	a, p, err := h.at(rank)
	if err != nil {
		return err
	}
	if !has(a.Members, h.Me) {
		return fmt.Errorf("redeal: %s is no member of the re-dealing of rank %d", h.Me, rank)
	}
	if at, standing := h.Standing(); standing {
		return fmt.Errorf("redeal: the re-dealing of rank %d stands for %s already", at, h.Me)
	}
	if !p.Share {
		return fmt.Errorf("redeal: %s holds no checked share of the re-dealing of rank %d", h.Me, rank)
	}
	for _, m := range a.Members {
		if !p.Accepted[m] {
			return fmt.Errorf("redeal: the re-dealing of rank %d has no acceptance of %s: it stands only on the acceptances of all its members", rank, m)
		}
	}
	// It has dealt in a later re-dealing. That one may come to stand with
	// the others that deal in it, so this one is put in force only behind
	// one of them: a dealer of the later one that has put this one in
	// force, and so deals in the later one no more.
	for _, r := range h.later(rank) {
		behind := false
		for _, d := range h.Attempts[r].Dealers {
			if d != h.Me && p.InForce[d] {
				behind = true
				break
			}
		}
		if !behind {
			return fmt.Errorf("redeal: %s has dealt in the re-dealing of rank %d, and holds no record of another of its dealers that the one of rank %d is in force", h.Me, r, rank)
		}
	}
	return nil
}

// PutInForce puts the re-dealing of this rank in force for the holder: its
// share of the sharing being replaced is destroyed, and so are its shares
// of every other re-dealing of it. It returns the ranks of those, in
// order, for the caller to destroy what opens them; the caller has put the
// act on its record first.
func (h *Holder) PutInForce(rank int) (destroyed []int, err error) {
	if err := h.MayPutInForce(rank); err != nil {
		return nil, err
	}
	h.Seen[rank].InForce[h.Me] = true
	h.Old = false
	for r, p := range h.Seen {
		if r != rank && p.Share {
			p.Share = false
			destroyed = append(destroyed, r)
		}
	}
	sort.Ints(destroyed)
	return destroyed, nil
}

// Gives returns what the holder gives a standby at a failover: whether its
// share of the sharing being replaced, and the ranks of the re-dealings
// whose shares it holds, in order. Each share is given under the
// commitments of its own sharing, and the standby combines shares of one.
func (h *Holder) Gives() (old bool, ranks []int) {
	for r, p := range h.Seen {
		if p.Share {
			ranks = append(ranks, r)
		}
	}
	sort.Ints(ranks)
	return h.Old, ranks
}
