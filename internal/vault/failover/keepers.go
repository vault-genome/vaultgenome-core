// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"slices"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// Keepers are the keepers of one machine: first the keeper of the chain
// whose word the machine answers with, then those of the chains it tends
// closed beside it — after this policy's failover, of the primary's chain;
// of a chain dealt under a policy before this one; under a fleet, of the
// turns before (ADR 0044, decision 8). They read one log, the machine's,
// and what they hold the machine holds once: its rounds deal it, its
// opening names it, and a re-dealing asks it of whichever keeper holds it
// (Replacing).
type Keepers []*Keeper

// errNoKeeper is what a machine with no keeper says of a share it is asked
// for: it holds none.
var errNoKeeper = errors.New("failover: this machine has no keeper, and holds no share")

// Tend is a pass of every keeper, one after the other. The keepers read
// one log: when a pass has put something on it — a share taken, a fault, a
// destruction — the others are told (Keeper.Changed), and each reads the
// log on before its own pass does anything else. What one took with a key
// the others count that key by, and a keeper that finds the log read short
// when it is to destroy decides again a pass later (tendEach).
func (ks Keepers) Tend(ctx context.Context) error { return tendEach(ctx, ks) }

// Changed tells every keeper that something was put on the machine's log
// beside it (Keeper.Changed).
func (ks Keepers) Changed() {
	for _, k := range ks {
		k.Changed()
	}
}

// Held is what a round deals: the genome keys every keeper holds, each
// once — the first keeper's, then the next's —, as many as one opening
// names (roundOf). A keeper names no more than a word does (Keeper.Held);
// two can, and an opening of more is refused by every reader.
func (ks Keepers) Held() ([]string, error) {
	var lists [][]string
	for _, k := range ks {
		ids, err := k.Held()
		if err != nil {
			return nil, err
		}
		lists = append(lists, ids)
	}
	return roundOf(lists), nil
}

// Holdings is what the machine's opening names: what every keeper holds,
// as one machine holds it (openingOfAll).
func (ks Keepers) Holdings() ([]statement.Holding, error) { return openingOfAll(ks) }

// ShareOf is the machine's share of a generation in one of its sharings,
// from whichever keeper holds it. A machine with no keeper — one of the
// reserve that no re-dealing has asked in yet — holds none (errNoKeeper).
func (ks Keepers) ShareOf(keyID, sharing string) (keyshare.Share, error) {
	if len(ks) == 0 {
		return keyshare.Share{}, errNoKeeper
	}
	var errs []error
	for _, k := range ks {
		sh, err := k.ShareOf(keyID, sharing)
		if err == nil {
			return sh, nil
		}
		errs = append(errs, err)
	}
	return keyshare.Share{}, errors.Join(errs...)
}

// Sealed is what the sentinel's record of a generation says of its
// sharing, from whichever keeper holds the record.
func (ks Keepers) Sealed(keyID string) (replace.Sealed, bool) {
	for _, k := range ks {
		if s, ok := k.Sealed(keyID); ok {
			return s, true
		}
	}
	return replace.Sealed{}, false
}

// ChainOf is the chain a genome key's generation is of, as the keepers
// have it from the machine's log (chainAmong).
func (ks Keepers) ChainOf(keyID string) replace.Chain { return chainAmong(keyID, ks) }

// passer is a keeper as the keepers of a machine pass (Keeper).
type passer interface {
	Tend(ctx context.Context) error
	Recorded() uint64
	Changed()
}

// tendEach is a pass of each keeper, in their order, each told of what a
// pass before it — of another keeper's, in this round or one before — put
// on the log they share (Keepers.Tend). A pass that fails is a pass still:
// the others are told of what it put on the log before it failed, each
// passes, and the error is the round's.
func tendEach[K passer](ctx context.Context, keepers []K) error {
	var errs []error
	for i, k := range keepers {
		was := k.Recorded()
		errs = append(errs, k.Tend(ctx))
		if k.Recorded() == was {
			continue
		}
		for j, other := range keepers {
			if j != i {
				other.Changed()
			}
		}
	}
	return errors.Join(errs...)
}

// roundOf is what a round deals of what the keepers hold, each list in the
// order of its generations: every key once, all of the first list and of
// each next the newest that fit in one opening (statement.MaxGenerations).
func roundOf(lists [][]string) []string {
	var out []string
	room := statement.MaxGenerations
	for _, ids := range lists {
		var fresh []string
		for _, id := range ids {
			if !slices.Contains(out, id) && !slices.Contains(fresh, id) {
				fresh = append(fresh, id)
			}
		}
		fresh = fresh[max(0, len(fresh)-room):]
		room -= len(fresh)
		out = append(out, fresh...)
	}
	return out
}

// sharer is a keeper as what it holds goes into its machine's opening
// (Keeper.Sharings).
type sharer interface {
	Sharings() ([]HeldGeneration, error)
}

// openingOfAll is what the opening of a machine names of what its keepers
// hold together: the generations in order, and of each every sharing the
// machine holds a checked share of, in one order (MergeHeld) — not one
// keeper's list after another's —, by the rule an opening is made by
// (OpeningOf; ADR 0042, decision 8). What a keeper cannot say is the
// opening's error: it is made once, and not of less than the machine holds.
func openingOfAll[K sharer](keepers []K) ([]statement.Holding, error) {
	var of [][]HeldGeneration
	// As many generations as one opening names, as a round deals them
	// (roundOf): every one of the first keeper, and of the next the newest
	// that fit. A generation a keeper before holds too costs no room: its
	// sharings are merged into those of the one before.
	room, taken := statement.MaxGenerations, map[string]bool{}
	for _, k := range keepers {
		held, err := k.Sharings()
		if err != nil {
			return nil, err
		}
		var fresh, again []HeldGeneration
		for _, g := range held {
			if taken[g.KeyID] {
				again = append(again, g)
			} else {
				fresh = append(fresh, g)
			}
		}
		fresh = fresh[max(0, len(fresh)-room):]
		room -= len(fresh)
		for _, g := range fresh {
			taken[g.KeyID] = true
		}
		of = append(of, append(again, fresh...))
	}
	held, err := MergeHeld(of...)
	if err != nil {
		return nil, err
	}
	return OpeningOf(held), nil
}

// chained is a keeper as it says which chain a generation is of
// (Keeper.ChainOf).
type chained interface {
	ChainOf(keyID string) replace.Chain
}

// chainAmong is the chain a genome key's generation is of, by the ID of
// its sentinel and, under a fleet, its turn, as the machine's own log has
// it: what its dealings name for a generation, and its records of a
// re-dealing (replace.Member.Chain), and what the policy's count then goes
// by (Keeper). The record of the share it took of the generation names the
// sentinel that dealt it, and its records of the re-dealings since name
// the chain again. Every keeper reads the one log, each as far as its last
// pass: the first that has the generation says. None when the log says
// nothing of it — of a generation the machine comes to hold by a
// re-dealing its dealers say (replace.Member), and no record under a
// sentinel's key read now does.
func chainAmong[K chained](keyID string, keepers []K) replace.Chain {
	for _, k := range keepers {
		if c := k.ChainOf(keyID); c.Named() {
			return c
		}
	}
	return replace.Chain{}
}
