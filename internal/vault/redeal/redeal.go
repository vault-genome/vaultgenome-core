// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package redeal holds the rules by which the custodians of a set deal the
// sharings they hold anew (ADR 0042, decision 8): in which re-dealings a
// holder deals, when one stands for it, when it puts the new shares of a
// generation in force, what it destroys then, and what it gives a standby
// meanwhile.
//
// The arithmetic is internal/genome/keyshare's. What is here is the order
// of things, and it is what keeps a key from being lost and a set from
// falling apart. A set holds a sharing for each generation, and a
// re-dealing deals them all anew to one new set: each dealer opens it —
// with a dealing that deals no generation — and deals its share of each
// generation, in as many dealings as that takes. The sharings of a set may
// be dealt anew more than once before any re-dealing stands: to the next
// machine of the reserve when the one that was to come in never answers,
// or to the same holders (a renewal) while one of them is being lost. Each
// re-dealing makes shares of other sharings of the same keys, and shares
// of two of them give nothing. Holders that destroyed their old shares of
// a generation for two re-dealings would leave its key with nobody; and
// holders that put one generation in force in one re-dealing and another
// in a second would be custodians of no one set.
//
// So there are two things a machine does with a re-dealing, in this order.
// The re-dealing comes to stand for it: on the acceptances, by every
// member of the new set, of the openings of all its dealers. That is of
// the set, and of no generation: it is the same when the set holds no
// share yet. And the machine puts the new shares of a generation in force,
// in the re-dealing that stands for it: on the acceptances of every member
// for that generation.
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
// The rules, for a machine that keeps them:
//
//   - It takes part in one re-dealing of a set once one stands for it: in
//     no other does it open, deal, take a share or accept the openings
//     from then on.
//   - It opens a re-dealing once, as a dealer of it. It deals its share of
//     a generation once in a re-dealing it has opened, and only while it
//     holds that share.
//   - It accepts a generation of a re-dealing — signs that it holds its
//     share of the new sharing, checked — whenever it does. An acceptance
//     binds nobody.
//   - Of the re-dealings of the set that leave different holders out —
//     the replacements of different machines — it accepts the openings of
//     those that leave one holder out, and of no other, for good. An
//     acceptance it gave it does not take back: whoever holds it may stand
//     on it. A record of another machine's that it gave one up frees
//     nothing: from a loose machine it may be a lie.
//   - One it can accept the openings of no more it does not open, and one
//     it opened before holds nothing back: it stands for nobody, as it
//     stands only on the acceptances of all its members.
//   - The machine that comes in accepts the openings after every holder
//     that deals: of two re-dealings that would bring it into two places
//     the holders choose, and it follows them.
//   - A re-dealing comes to stand for it when it holds the acceptances of
//     the openings by all members of the new set, its own among them, and
//     none stands for it yet — unless it has opened a later re-dealing.
//     Then only when, for every later one it opened, it holds the record
//     of another dealer of that later one that the earlier one stands for
//     that dealer.
//   - It puts a generation in force in the re-dealing that stands for it,
//     when it holds the acceptances of all members for that generation.
//     Then it destroys its share of that generation's sharing being
//     replaced, and its shares of that generation in every other
//     re-dealing.
//   - It gives a standby every share of a generation it holds: the old
//     one, and that of every re-dealing it has joined.
//
// Why at most one re-dealing comes to stand among those who deal in the
// later of two: a re-dealing stands only on the opening of every one of
// its dealers, and the first of them for whom an earlier one stands had
// nobody to go behind. It had not opened the later one then, and never
// opens it after. So the later one stands for nobody, and nothing of it is
// put in force.
//
// Why of two re-dealings that leave different holders out at most one
// comes to stand: each stands only on the acceptances of its openings by
// every member of its new set; the holders that stay in both are members of
// both, and one of them that keeps the rules accepts the openings of one
// side only. Where fewer machines are astray than the threshold, there is
// such a holder. So a machine may know, and take part in, more than one of
// them — one that a single holder began for reasons of its own among them —
// and its acceptance goes to the side whose openings all come.
//
// What the rules do not give: where the holders that stay in two such
// re-dealings have each accepted the openings of another side — each of
// three named lost by the two others, or two holders of four that stay in
// both and chose two sides —, none of them comes to stand. That is the
// limit the walk finds and says (explore_test.go): nothing is destroyed,
// as a share is destroyed only once a re-dealing stands, and the set opens
// every generation by its old sharing; the operator's next policy carries
// it on. A given acceptance cannot be taken back safely, and no machine
// can tell one that is lost from one that will answer later.
//
// Why no key is lost: a share of a sharing being replaced is destroyed
// only when the generation is put in force, on the acceptances of all
// members of the one re-dealing that stands for the machine — each of
// which says that its signer holds its share of the new sharing.
package redeal

import (
	"errors"
	"fmt"
	"sort"
)

// ErrOtherSide says that the holder has accepted the openings of a
// re-dealing that leaves out another holder than this one does: it takes
// no part in this one (the rule of one side).
var ErrOtherSide = errors.New("redeal: the holder accepted the openings of a re-dealing that leaves another holder out")

// ID names a machine: a holder of the sharings, or a machine of the
// reserve.
type ID string

// Attempt is one re-dealing of the sharings of a set. Rank names it among
// the re-dealings of that set a holder knows, and Order is its place in
// their order: a renewal by the same holders comes before any replacement,
// and a replacement by an earlier machine of the operator's reserve before
// one by a later machine. Two replacements by one machine of the reserve —
// it would come into one place of the set, or into another — have one
// place in that order, and neither is before the other. Dealers are the
// holders that deal in it — every holder that stays — and Members the new
// set.
type Attempt struct {
	Rank    int
	Order   int
	Dealers []ID
	Members []ID
	// Leaves is the holder the re-dealing leaves out of the new set: none,
	// for a renewal.
	Leaves ID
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
	// Opened: this holder opened it — said, in a dealing that deals no
	// generation, that it deals in it.
	Opened bool
	// Agreed are the machines whose acceptances of the openings this holder
	// holds, its own among them once it has signed. Stands are those whose
	// records that the re-dealing stands for them it holds, its own among
	// them once it does.
	Agreed map[ID]bool
	Stands map[ID]bool
	// By generation. Dealt: this holder dealt its share of it here. Share:
	// it holds its share of the new sharing, checked. InForce: it has put
	// the generation in force here.
	Dealt   map[string]bool
	Share   map[string]bool
	InForce map[string]bool
	// Accepted are, by generation, the machines whose acceptances of it
	// this holder holds, its own among them once it has signed.
	Accepted map[string]map[ID]bool
}

// Holder is one machine's part in the re-dealings of the sharings of one
// set.
type Holder struct {
	Me ID
	// Old are the generations whose share of the sharing being replaced it
	// holds. A machine of the reserve holds none.
	Old map[string]bool
	// Attempts are the re-dealings of the set this machine knows of, by
	// rank, and Seen its progress in each.
	Attempts map[int]Attempt
	Seen     map[int]*Progress
}

// NewHolder returns the part of the machine me, which holds its share of
// the sharing being replaced for each generation of old, in the
// re-dealings given, before anything has happened.
func NewHolder(me ID, old []string, attempts ...Attempt) (*Holder, error) {
	h := &Holder{Me: me, Old: map[string]bool{}, Attempts: map[int]Attempt{}, Seen: map[int]*Progress{}}
	for _, g := range old {
		h.Old[g] = true
	}
	for _, a := range attempts {
		if err := h.Add(a); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// Add makes a re-dealing known to the holder. A second re-dealing under
// the same rank is refused: a rank names one re-dealing. Two of them may
// have one place in the order (Attempt.Order).
func (h *Holder) Add(a Attempt) error {
	if _, ok := h.Attempts[a.Rank]; ok {
		return fmt.Errorf("redeal: a second re-dealing of rank %d", a.Rank)
	}
	if len(a.Dealers) == 0 || len(a.Members) == 0 {
		return fmt.Errorf("redeal: the re-dealing of rank %d has no dealers or no members", a.Rank)
	}
	h.Attempts[a.Rank] = a
	h.Seen[a.Rank] = &Progress{Agreed: map[ID]bool{}, Stands: map[ID]bool{},
		Dealt: map[string]bool{}, Share: map[string]bool{}, InForce: map[string]bool{}, Accepted: map[string]map[ID]bool{}}
	return nil
}

func (h *Holder) at(rank int) (Attempt, *Progress, error) {
	a, ok := h.Attempts[rank]
	if !ok {
		return Attempt{}, nil, fmt.Errorf("redeal: no re-dealing of rank %d is known", rank)
	}
	return a, h.Seen[rank], nil
}

// member returns the re-dealing of a rank and the holder's progress in it,
// when the holder is a member of its new set.
func (h *Holder) member(rank int) (Attempt, *Progress, error) {
	a, p, err := h.at(rank)
	if err == nil && !has(a.Members, h.Me) {
		err = fmt.Errorf("redeal: %s is no member of the re-dealing of rank %d", h.Me, rank)
	}
	return a, p, err
}

// Standing returns the rank of the re-dealing that stands for this
// machine, if one does: the earliest, were there two — which the rules do
// not let be.
func (h *Holder) Standing() (rank int, standing bool) {
	for r, p := range h.Seen {
		if p.Stands[h.Me] && (!standing || r < rank) {
			rank, standing = r, true
		}
	}
	return rank, standing
}

// elsewhere refuses a part in the re-dealing of a rank when another
// stands for the holder.
func (h *Holder) elsewhere(rank int) error {
	if at, standing := h.Standing(); standing && at != rank {
		return fmt.Errorf("redeal: the re-dealing of rank %d stands for %s: it takes part in no other", at, h.Me)
	}
	return nil
}

// MayOpen says whether the holder may open the re-dealing of this rank: it
// is one of its dealers, it has not opened it before, and no other stands
// for it.
func (h *Holder) MayOpen(rank int) error {
	a, p, err := h.at(rank)
	if err != nil {
		return err
	}
	switch {
	case !has(a.Dealers, h.Me):
		return fmt.Errorf("redeal: %s does not deal in the re-dealing of rank %d", h.Me, rank)
	case p.Opened:
		return fmt.Errorf("redeal: %s has opened the re-dealing of rank %d: a re-dealing is opened once", h.Me, rank)
	}
	if err := h.barred(rank, a); err != nil {
		return err
	}
	return h.elsewhere(rank)
}

// Open records that the holder opened the re-dealing of this rank. The
// caller has kept its opening where a restart finds it.
func (h *Holder) Open(rank int) error {
	if err := h.MayOpen(rank); err != nil {
		return err
	}
	h.Seen[rank].Opened = true
	return nil
}

// MayDeal says whether the holder may deal its share of a generation in
// the re-dealing of this rank: it has opened it, it holds the share, it
// has not dealt it there before, and no other re-dealing stands for it.
func (h *Holder) MayDeal(rank int, generation string) error {
	_, p, err := h.at(rank)
	if err != nil {
		return err
	}
	switch {
	case !p.Opened:
		return fmt.Errorf("redeal: %s has not opened the re-dealing of rank %d, and deals nothing in it", h.Me, rank)
	case !h.Old[generation]:
		return fmt.Errorf("redeal: %s holds no share of the sharing of %s being replaced: none is dealt", h.Me, generation)
	case p.Dealt[generation]:
		return fmt.Errorf("redeal: %s has dealt its share of %s in the re-dealing of rank %d: a share is dealt once in a re-dealing", h.Me, generation, rank)
	}
	return h.elsewhere(rank)
}

// Deal records that the holder dealt its share of a generation in the
// re-dealing of this rank. The caller has kept the dealing where a restart
// finds it.
func (h *Holder) Deal(rank int, generation string) error {
	if err := h.MayDeal(rank, generation); err != nil {
		return err
	}
	h.Seen[rank].Dealt[generation] = true
	return nil
}

// Join records that the holder holds its share of the new sharing of a
// generation in the re-dealing of this rank, checked: the caller joined
// the sub-shares of every dealer. No share is taken of a re-dealing when
// another stands for the holder.
func (h *Holder) Join(rank int, generation string) error {
	_, p, err := h.member(rank)
	if err != nil {
		return err
	}
	if err := h.elsewhere(rank); err != nil {
		return err
	}
	p.Share[generation] = true
	return nil
}

// MayAccept says whether the holder may sign its acceptance of a
// generation in the re-dealing of this rank: it holds its share of the new
// sharing, checked.
func (h *Holder) MayAccept(rank int, generation string) error {
	_, p, err := h.member(rank)
	if err != nil {
		return err
	}
	if !p.Share[generation] {
		return fmt.Errorf("redeal: %s holds no checked share of %s in the re-dealing of rank %d", h.Me, generation, rank)
	}
	return nil
}

func (p *Progress) accepted(generation string) map[ID]bool {
	if p.Accepted[generation] == nil {
		p.Accepted[generation] = map[ID]bool{}
	}
	return p.Accepted[generation]
}

// Accept records the holder's own acceptance of a generation.
func (h *Holder) Accept(rank int, generation string) error {
	if err := h.MayAccept(rank, generation); err != nil {
		return err
	}
	h.Seen[rank].accepted(generation)[h.Me] = true
	return nil
}

// by returns the holder's progress in the re-dealing of a rank, for a
// record of the machine by, which must be a member of its new set.
func (h *Holder) by(rank int, by ID) (*Progress, error) {
	a, p, err := h.at(rank)
	if err != nil {
		return nil, err
	}
	if !has(a.Members, by) {
		return nil, fmt.Errorf("redeal: %s is no member of the re-dealing of rank %d", by, rank)
	}
	return p, nil
}

// Accepted records the acceptance of a generation by another machine,
// which the caller has verified: its signature, and that it names the
// dealings and the new commitments this holder joined.
func (h *Holder) Accepted(rank int, generation string, by ID) error {
	p, err := h.by(rank, by)
	if err != nil {
		return err
	}
	p.accepted(generation)[by] = true
	return nil
}

// MayTakePart says whether the holder takes part in the re-dealing of this
// rank: it is a member of the new set, no other re-dealing stands for it,
// and the re-dealing does not leave out another holder than one whose
// openings it has accepted. What a member does in a re-dealing — offer a
// key, take its shares, accept, have it stand — it does while it takes
// part.
func (h *Holder) MayTakePart(rank int) error {
	a, _, err := h.member(rank)
	if err != nil {
		return err
	}
	// Of the re-dealings that leave different holders out it accepts the
	// openings of one side: each stands on the acceptances of all its
	// members, and this machine's go to one side only.
	if err := h.barred(rank, a); err != nil {
		return err
	}
	return h.elsewhere(rank)
}

// MayAgree says whether the holder may sign its acceptance of the openings
// of the re-dealing of this rank — the caller holds the opening of every
// one of its dealers: it takes part (MayTakePart), and, when it is the
// machine that comes in, every holder that deals in it has accepted them
// first. Of two re-dealings that would bring it into two places it follows
// the holders, and does not choose between them.
func (h *Holder) MayAgree(rank int) error {
	if err := h.MayTakePart(rank); err != nil {
		return err
	}
	a := h.Attempts[rank]
	if !has(a.Dealers, h.Me) {
		for _, d := range a.Dealers {
			if !h.Seen[rank].Agreed[d] {
				return fmt.Errorf("redeal: %s comes in by the re-dealing of rank %d, and accepts its openings after every holder that deals in it: %s has not", h.Me, rank, d)
			}
		}
	}
	return nil
}

// barred refuses the holder a part in a re-dealing that leaves out another
// holder than one whose openings it has accepted. Of the re-dealings of a
// set that leave different holders out, a machine accepts the openings of
// those that leave one out: each stands on the acceptances of all its
// members, and this machine's go to one side only. From then on it has no
// acceptance for the others, which so stand for nobody.
func (h *Holder) barred(rank int, a Attempt) error {
	if a.Leaves == "" {
		return nil
	}
	for r, p := range h.Seen {
		if o := h.Attempts[r]; r != rank && p.Agreed[h.Me] && o.Leaves != "" && o.Leaves != a.Leaves {
			return fmt.Errorf("%w: %s has accepted the openings of the re-dealing of rank %d, which leaves %s out, and this one leaves %s out: it accepts the openings of those that leave one holder out", ErrOtherSide, h.Me, r, o.Leaves, a.Leaves)
		}
	}
	return nil
}

// Agree records the holder's own acceptance of the openings.
func (h *Holder) Agree(rank int) error {
	if err := h.MayAgree(rank); err != nil {
		return err
	}
	h.Seen[rank].Agreed[h.Me] = true
	return nil
}

// Agreed records the acceptance of the openings by another machine, which
// the caller has verified: its signature, and that it names the openings
// this holder holds.
func (h *Holder) Agreed(rank int, by ID) error {
	p, err := h.by(rank, by)
	if err != nil {
		return err
	}
	p.Agreed[by] = true
	return nil
}

// Stood records another machine's signed record that the re-dealing of
// this rank stands for it, which the caller has verified.
func (h *Holder) Stood(rank int, by ID) error {
	p, err := h.by(rank, by)
	if err != nil {
		return err
	}
	p.Stands[by] = true
	return nil
}

// later returns the ranks of the re-dealings after this one in the order
// that the holder has opened, in the order of their ranks. One that has
// this one's place in the order is not after it.
func (h *Holder) later(rank int) []int {
	var out []int
	for r, p := range h.Seen {
		// One it can accept the openings of no more stands for nobody, and
		// holds nothing back.
		if h.Attempts[r].Order > h.Attempts[rank].Order && p.Opened && h.barred(r, h.Attempts[r]) == nil {
			out = append(out, r)
		}
	}
	sort.Ints(out)
	return out
}

// MayStand says whether the re-dealing of this rank may come to stand for
// the holder.
func (h *Holder) MayStand(rank int) error {
	a, p, err := h.member(rank)
	if err != nil {
		return err
	}
	if at, standing := h.Standing(); standing {
		return fmt.Errorf("redeal: the re-dealing of rank %d stands for %s already", at, h.Me)
	}
	for _, m := range a.Members {
		if !p.Agreed[m] {
			return fmt.Errorf("redeal: the re-dealing of rank %d has no acceptance of its openings by %s: it stands only on the acceptances of all its members", rank, m)
		}
	}
	// It has opened a later re-dealing. That one may come to stand for the
	// others that deal in it, so this one stands for the holder only behind
	// one of them: a dealer of the later one for which this one stands, and
	// which so takes no part in the later one any more.
	for _, r := range h.later(rank) {
		behind := false
		for _, d := range h.Attempts[r].Dealers {
			if d != h.Me && p.Stands[d] {
				behind = true
				break
			}
		}
		if !behind {
			return fmt.Errorf("redeal: %s has opened the re-dealing of rank %d, and holds no record of another of its dealers that the one of rank %d stands for it", h.Me, r, rank)
		}
	}
	return nil
}

// Stand has the re-dealing of this rank stand for the holder. The caller
// has put the act on its record first.
func (h *Holder) Stand(rank int) error {
	if err := h.MayStand(rank); err != nil {
		return err
	}
	h.Seen[rank].Stands[h.Me] = true
	return nil
}

// MayPutInForce says whether the holder may put a generation in force in
// the re-dealing of this rank: the re-dealing stands for it, it holds its
// share of the generation's new sharing, and it holds the acceptances of
// all members for that generation.
func (h *Holder) MayPutInForce(rank int, generation string) error {
	a, p, err := h.member(rank)
	if err != nil {
		return err
	}
	switch {
	case !p.Stands[h.Me]:
		return fmt.Errorf("redeal: the re-dealing of rank %d does not stand for %s: nothing of it is put in force", rank, h.Me)
	case p.InForce[generation]:
		return fmt.Errorf("redeal: %s has put %s in force in the re-dealing of rank %d already", h.Me, generation, rank)
	case !p.Share[generation]:
		return fmt.Errorf("redeal: %s holds no checked share of %s in the re-dealing of rank %d", h.Me, generation, rank)
	}
	for _, m := range a.Members {
		if !p.Accepted[generation][m] {
			return fmt.Errorf("redeal: no acceptance of %s by %s in the re-dealing of rank %d: its shares come in force only on the acceptances of all members", generation, m, rank)
		}
	}
	return nil
}

// PutInForce puts a generation in force for the holder in the re-dealing
// of this rank: its share of the generation's sharing being replaced is
// destroyed, and so are its shares of that generation in every other
// re-dealing. It returns the ranks of those, in order, for the caller to
// destroy what opens them; the caller has put the act on its record first.
func (h *Holder) PutInForce(rank int, generation string) (destroyed []int, err error) {
	if err := h.MayPutInForce(rank, generation); err != nil {
		return nil, err
	}
	h.Seen[rank].InForce[generation] = true
	delete(h.Old, generation)
	for r, p := range h.Seen {
		if r != rank && p.Share[generation] {
			delete(p.Share, generation)
			destroyed = append(destroyed, r)
		}
	}
	sort.Ints(destroyed)
	return destroyed, nil
}

// Gives returns what the holder gives a standby of a generation at a
// failover: whether its share of the sharing being replaced, and the ranks
// of the re-dealings whose shares of the generation it holds, in order.
// Each share is given under the commitments of its own sharing, and the
// standby combines shares of one.
func (h *Holder) Gives(generation string) (old bool, ranks []int) {
	for r, p := range h.Seen {
		if p.Share[generation] {
			ranks = append(ranks, r)
		}
	}
	sort.Ints(ranks)
	return h.Old[generation], ranks
}
