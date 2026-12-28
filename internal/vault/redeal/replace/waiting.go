// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// Waiting is what of a re-dealing this machine takes part in keeps
// generations it holds from coming in force for it (ADR 0042, decision 8).
// While one waits the machine holds its share of it by the sharing the
// re-dealing replaces, and the share of the machine replaced opens that
// generation with it. A member that answers and takes no part holds a
// re-dealing back for as long as it does; the operator's stop list removes
// it.
type Waiting struct {
	// Stood is when the re-dealing came to stand for this machine, by its
	// own record of that: zero while it does not.
	Stood time.Time
	// While the re-dealing does not stand for this machine: the places of
	// the dealers whose opening it has not taken — its own, when it has not
	// opened it —, and of the members whose acceptance of the openings it
	// has not seen, its own among them while it has not signed it.
	Openings, Agreements []uint32
	// Generations are those of the genome keys given that the re-dealing
	// deals anew and has not put in force for this machine, in the order a
	// statement names generations (statement.Order).
	Generations []Awaited
}

// Awaited is one generation a re-dealing has not put in force for this
// machine, and what holds it back: while the machine holds no share of its
// new sharing, the places of the dealers whose dealing of it the machine
// has not taken — its own, when it has not dealt it —; once it holds one,
// the places of the members whose acceptance of it the machine has not
// seen, its own among them while it has not signed it.
type Awaited struct {
	KeyID       string
	Generation  uint64
	Dealings    []uint32
	Acceptances []uint32
}

// Waiting says what of this re-dealing keeps the generations of keyIDs —
// those this machine holds, as it deals them (Deal) — from coming in force
// for it. A generation the sentinel dealt to the set this re-dealing deals
// to is none it deals anew (replaces.go), and waits for nothing here.
func (m Member) Waiting(keyIDs []string) (Waiting, error) {
	h, parts, rank, err := m.family()
	if err != nil {
		return Waiting{}, err
	}
	p, seen := parts[rank], h.Seen[rank]
	var w Waiting
	if own, ok := p.forced[m.Place][p.agreed]; ok && seen.Stands[redeal.ID(m.me())] {
		w.Stood = own.f.At
	}
	// What each dealer's dealings this machine keeps deal: its opening, and
	// generations; its own among them.
	said, err := m.Kept.Said(kept.Dealing)
	if err != nil {
		return Waiting{}, err
	}
	opened, dealt := map[uint32]bool{}, map[uint32]map[string]bool{}
	for _, s := range said {
		d, err := statement.ReadDealing(s.Raw)
		if err != nil || d.Place != s.Place || d.Redealing.ID() != m.Redealing.ID() {
			continue
		}
		if len(d.Generations) == 0 {
			opened[s.Place] = true
		}
		if dealt[s.Place] == nil {
			dealt[s.Place] = map[string]bool{}
		}
		for _, g := range d.Generations {
			dealt[s.Place][g.KeyID] = true
		}
	}
	if w.Stood.IsZero() {
		for _, d := range m.Redealing.Dealers() {
			if !opened[d.Place] {
				w.Openings = append(w.Openings, d.Place)
			}
		}
		for _, s := range m.Redealing.To {
			if !seen.Agreed[redeal.ID(s.ID)] {
				w.Agreements = append(w.Agreements, s.Place)
			}
		}
	}
	for _, keyID := range keyIDs {
		if seen.InForce[keyID] || slices.ContainsFunc(w.Generations, func(a Awaited) bool { return a.KeyID == keyID }) {
			continue
		}
		if m.Sharing != nil {
			if s, held := m.Sharing(keyID); held && s.dealtTo(m.Redealing) {
				continue
			}
		}
		n, ok := bundle.GenerationOf(keyID)
		if !ok {
			return Waiting{}, fmt.Errorf("replace: %q names no genome key", keyID)
		}
		a := Awaited{KeyID: keyID, Generation: n}
		if seen.Share[keyID] {
			for _, s := range m.Redealing.To {
				if !seen.Accepted[keyID][redeal.ID(s.ID)] {
					a.Acceptances = append(a.Acceptances, s.Place)
				}
			}
		} else {
			for _, d := range m.Redealing.Dealers() {
				if !dealt[d.Place][keyID] {
					a.Dealings = append(a.Dealings, d.Place)
				}
			}
		}
		w.Generations = append(w.Generations, a)
	}
	slices.SortFunc(w.Generations, func(a, b Awaited) int { return statement.Order(a.KeyID, b.KeyID) })
	return w, nil
}
