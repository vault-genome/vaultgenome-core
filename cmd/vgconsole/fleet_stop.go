// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The operator's stop lists of a fleet, as this computer knows them. A list
// in force is replaced as a whole by the next: what the next one leaves out,
// it withdraws. So a list is signed here over the newest this computer has
// seen, and carries what that one revokes and removes. The operator may sign
// lists elsewhere too — on another computer, or with acpctl —, and a list may
// have reached a machine that does not answer now: when one turns up that
// was not known when the newest was signed, or was signed without knowing of
// a stop, a list is signed over both (learn).

const (
	// keptLists is how many of the lists signed here are kept, the newest
	// ones: a machine that was away for long may still tell of an old one.
	keptLists = 256
	// maxUnseen is how far past the newest list known the number is believed
	// that a primary says it stands under. It may have a list of a custodian
	// that does not answer now, and takes only one of a higher number; and a
	// server that lies about its number has no more than a few lists signed
	// for it.
	maxUnseen = 16
)

// signedList is a stop list the operator signed, as it was read, and as it
// goes over the wire and into a file.
type signedList struct {
	revocation.List
	raw []byte
}

// MarshalJSON writes the bytes the list was signed in, as they are.
func (l signedList) MarshalJSON() ([]byte, error) { return json.Marshal(l.raw) }

func (l signedList) is(o revocation.List) bool {
	return l.Serial == o.Serial && bytes.Equal(l.Digest(), o.Digest())
}

// carries says whether the list revokes and removes all that o does.
func (l signedList) carries(o revocation.List) bool {
	for provider, measurements := range o.RevokedMeasurements {
		for _, m := range measurements {
			if !slices.Contains(l.RevokedMeasurements[provider], m) {
				return false
			}
		}
	}
	for _, r := range o.RemovedCustodians {
		if !slices.Contains(l.RemovedCustodians, r) {
			return false
		}
	}
	return true
}

// stopLists are the lists this computer knows of.
type stopLists struct {
	// Seen is the newest list a machine told of that was not signed here.
	Seen *signedList `json:"seen,omitempty"`
	// Signed are the lists signed here, in their order, and Taken the number
	// of the newest of them that a machine is known to have held: nobody
	// elsewhere can have known of one after it.
	Signed []signedList `json:"signed,omitempty"`
	Taken  uint64       `json:"taken,omitempty"`
	// Arrived is the number of the newest list that enough custodians are
	// known to have held, and to have had on their record, for it to be in
	// force: one after it is on its way.
	Arrived uint64 `json:"arrived,omitempty"`
	// pressed is the number of the newest list that was known when a person
	// last pressed here.
	pressed uint64
}

// readStopLists reads the lists a file of this computer has, and holds each
// to the operator's key.
func readStopLists(raw []byte, operator crypto.SuitePublicKey, keyID string) (stopLists, error) {
	var file struct {
		Seen    []byte   `json:"seen"`
		Signed  [][]byte `json:"signed"`
		Taken   uint64   `json:"taken"`
		Arrived uint64   `json:"arrived"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return stopLists{}, err
	}
	s := stopLists{Taken: file.Taken, Arrived: file.Arrived}
	for i, raw := range append(file.Signed, file.Seen) {
		if len(raw) == 0 {
			continue
		}
		l, err := revocation.Parse(raw, operator, keyID)
		if err != nil {
			return stopLists{}, err
		}
		if i < len(file.Signed) {
			s.Signed = append(s.Signed, signedList{List: l, raw: raw})
		} else {
			s.Seen = &signedList{List: l, raw: raw}
		}
	}
	s.press()
	return s, nil
}

// newest is the operator's newest list; nil while none is known.
func (s *stopLists) newest() *signedList {
	if mine := s.mine(); mine != nil && (s.Seen == nil || mine.Serial > s.Seen.Serial) {
		return mine
	}
	return s.Seen
}

// mine is the newest list signed here.
func (s *stopLists) mine() *signedList {
	if len(s.Signed) == 0 {
		return nil
	}
	return &s.Signed[len(s.Signed)-1]
}

// last is the number of the newest list that is known; 0 while none is.
func (s *stopLists) last() uint64 {
	if newest := s.newest(); newest != nil {
		return newest.Serial
	}
	return 0
}

// press begins what a person asks for here.
func (s *stopLists) press() { s.pressed = s.last() }

// unseen says that the primary stands under a list of that number and no
// machine told of it.
func (s *stopLists) unseen(under uint64) bool {
	known := s.pressed
	if s.Seen != nil {
		known = max(known, s.Seen.Serial)
	}
	return under > s.last() && under-known <= maxUnseen
}

// says says whether the operator's last word is that: a stop, or none.
func (s *stopLists) says(stop bool, under uint64) bool {
	newest := s.newest()
	return !s.unseen(under) && stop == (newest != nil && newest.StopAll)
}

// next is the list that follows all that are known, and the one the primary
// stands under: it stops everything, or lifts the stop, and what the newest
// list that was seen revokes and removes it carries as it is. By the clocks
// of the operator's computers it is later than every list it follows,
// whatever those clocks say: a list that is not later than another was
// signed without knowing of it.
func (s *stopLists) next(stop bool, under uint64, keyID string, now time.Time) revocation.List {
	l := revocation.List{Serial: s.last() + 1, IssuedAt: now.UTC().Truncate(time.Second), StopAll: stop, SigningKeyID: keyID}
	if s.unseen(under) {
		l.Serial = under + 1
	}
	for _, known := range []*signedList{s.Seen, s.mine()} {
		if known != nil && !l.IssuedAt.After(known.IssuedAt) {
			l.IssuedAt = known.IssuedAt.Add(time.Second)
		}
	}
	if s.Seen != nil {
		l.RevokedMeasurements, l.RemovedCustodians = s.Seen.RevokedMeasurements, s.Seen.RemovedCustodians
	}
	return l
}

// signed takes a list that was signed here.
func (s *stopLists) signed(l signedList) {
	s.Signed = append(s.Signed, l)
	s.Signed = slices.Clone(s.Signed[max(0, len(s.Signed)-keptLists):])
}

// learn takes a list a machine holds. news says that something here changed by
// it. again says that a list has to be signed over it and the newest one:
// one that stops everything where stop is true.
func (s *stopLists) learn(l signedList) (again, stop, news bool) {
	mine, newest := s.mine(), s.newest()
	for _, own := range s.Signed {
		if own.is(l.List) {
			news = s.Taken < l.Serial
			s.Taken = max(s.Taken, l.Serial)
			return false, false, news
		}
	}
	switch {
	case s.Seen != nil && l.Serial <= s.Seen.Serial:
		return false, false, false // one from before, which the newest followed
	case len(s.Signed) == keptLists && l.Serial < s.Signed[0].Serial:
		return false, false, false // it may be one signed here, too long ago to tell
	}
	s.Seen = &l
	switch {
	case newest == nil:
	case l.Serial > newest.Serial:
		// The operator's later word, signed elsewhere — or by somebody who
		// did not know of the stop: no machine had it yet, or it was signed
		// after.
		stop = newest.StopAll && !l.StopAll
		again = stop && (newest == mine && s.Taken < mine.Serial || !l.IssuedAt.After(newest.IssuedAt))
	default:
		// Two lists, neither signed knowing of the other: the later one says
		// whether the fleet is stopped, and where neither is later it is. The
		// one of the higher number is in force; of one number each machine
		// keeps the one it had first, which is as well where both say the
		// same.
		switch mine.IssuedAt.Compare(l.IssuedAt) {
		case 1:
			stop = mine.StopAll
		case -1:
			stop = l.StopAll
		default:
			stop = mine.StopAll || l.StopAll
		}
		again = stop != mine.StopAll || !mine.carries(l.List) ||
			l.Serial == mine.Serial && (l.StopAll != mine.StopAll || !l.carries(mine.List))
	}
	return again, stop, true
}

// signList signs a list under this person's key.
func (a *App) signList(l revocation.List) (signedList, error) {
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, a.seed)
	if err != nil {
		return signedList{}, err
	}
	defer key.Zeroize()
	signed, err := revocation.Sign(l, key)
	if err != nil {
		return signedList{}, err
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return signedList{}, err
	}
	return signedList{List: signed, raw: raw}, nil
}
