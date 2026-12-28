// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// HeldSharing is one sharing of a generation that a custodian holds a
// checked share of: its name and commitments, as an opening names it, and
// the re-dealing that made it — none for what the sentinel dealt. Serial
// and Stood are where that re-dealing comes in the order of what the
// machine holds: the serial of the policy it was made under, and the place
// on the machine's log of its record that it stands for the machine, 1 for
// the first event — none for what the sentinel dealt, which is before every
// one. Every keeper of the machine reads the one log, and gives one sharing
// one place.
type HeldSharing struct {
	statement.Holding
	Redealing string
	Serial    uint64
	Stood     int
}

// before orders two sharings of one generation, the older first: what the
// sentinel dealt, then by where their re-dealings stand.
func (s HeldSharing) before(o HeldSharing) int {
	return cmp.Or(cmp.Compare(boolInt(s.Redealing != ""), boolInt(o.Redealing != "")), cmp.Compare(s.Serial, o.Serial), cmp.Compare(s.Stood, o.Stood))
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// HeldGeneration is what a custodian holds of one generation: the sharings
// it holds a checked share of, oldest first (Keeper.Sharings).
type HeldGeneration struct {
	KeyID      string
	Generation uint64
	Sharings   []HeldSharing
}

// MergeHeld is what one machine holds, from what each of its keepers holds
// (Keeper.Sharings): the keeper whose word the machine answers with, and
// the keepers of the chains it tends closed beside it — after a failover,
// the primary's; under a policy after the one a chain was dealt under, that
// chain's. The machine holds every share of every generation (ADR 0042,
// decision 8), and its opening names them as one machine's: each keeper
// holds what its policy takes of the machine's log, and only the keeper of
// a generation's chain holds the record of what the sentinel dealt of it.
// The generations are in the order an opening's reader holds them to
// (statement.Order) — oldest first by their numbers, and two genome keys of
// one number by the keys' IDs —, and of each the sharings any
// keeper holds a checked share of, each once, the oldest first: what the
// sentinel dealt, then by where their re-dealings stand (HeldSharing).
//
// Keepers that hold a generation by two sharings of the sentinel's, or give
// one sharing two places, are an error that names the generation: an
// opening is made once, under the machine's signature, and is not made of
// what the machine cannot say exactly.
func MergeHeld(of ...[]HeldGeneration) ([]HeldGeneration, error) {
	byKey := map[string]*HeldGeneration{}
	for _, held := range of {
		for _, g := range held {
			m := byKey[g.KeyID]
			if m == nil {
				m = &HeldGeneration{KeyID: g.KeyID, Generation: g.Generation}
				byKey[g.KeyID] = m
			}
			if m.Generation != g.Generation {
				return nil, fmt.Errorf("failover: %s is held as generation %d and as generation %d", g.KeyID, m.Generation, g.Generation)
			}
			for _, s := range g.Sharings {
				i := slices.IndexFunc(m.Sharings, func(o HeldSharing) bool { return o.Sharing == s.Sharing })
				switch {
				case i >= 0 && (m.Sharings[i].Redealing != s.Redealing || m.Sharings[i].Serial != s.Serial || m.Sharings[i].Stood != s.Stood):
					return nil, fmt.Errorf("failover: the keepers of this machine give the sharing %.12s of %s two places in what it holds", s.Sharing, g.KeyID)
				case i >= 0:
					continue
				case s.Redealing == "" && slices.ContainsFunc(m.Sharings, func(o HeldSharing) bool { return o.Redealing == "" }):
					return nil, fmt.Errorf("failover: %s is held by two sharings the sentinel dealt", g.KeyID)
				}
				m.Sharings = append(m.Sharings, s)
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(byKey), statement.Order)
	out := make([]HeldGeneration, 0, len(keys))
	for _, key := range keys {
		m := byKey[key]
		slices.SortStableFunc(m.Sharings, HeldSharing.before)
		out = append(out, *m)
	}
	return out, nil
}

// OpeningOf is what an opening names of what a machine holds (MergeHeld;
// ADR 0042, decision 8): of each generation of which it holds a share of a
// sharing that a re-dealing made, every sharing it holds a checked share
// of — the one in force for it, the ones it has joined in the re-dealings
// that stand for it and that are not in force yet, what the sentinel dealt
// among them when it holds that too —, in order, the newest
// statement.MaxHeld of them. A generation it holds by what the sentinel
// dealt and by nothing else is not named: that sharing is one for every
// reader. held is in the order MergeHeld gives, which is the order an
// opening names generations in (statement.Order): by their numbers, and
// two genome keys of one number — the generations of two chains, after a
// failover — by the keys' IDs, each named as any other is.
func OpeningOf(held []HeldGeneration) []statement.Holding {
	var out []statement.Holding
	for _, g := range held {
		if !slices.ContainsFunc(g.Sharings, func(s HeldSharing) bool { return s.Redealing != "" }) {
			continue
		}
		of := g.Sharings
		if len(of) > statement.MaxHeld {
			of = of[len(of)-statement.MaxHeld:]
		}
		for _, s := range of {
			out = append(out, s.Holding)
		}
	}
	return out
}
