// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// Under a policy after the one a chain was dealt under, the custodian tends
// that chain closed, from its own copy of it, beside the chain it tends
// (ADR 0042, decision 8, under the operator's next policy), and what its
// keys open there is known from that copy (Keeper.Opens). The keeper of the
// chain it tends counts by it (KeeperConfig.Before). A key that opens there
// only a generation the policy no longer keeps goes on the standby's word,
// the generations it opens named in its record — as the shares a
// re-dealing made of that generation go, on the same word; one that opens a
// generation the policy keeps stays, and goes later with its generation
// named. Without that knowledge both keys stay as keys this keeper's copy
// and log say nothing of: as if each had been dealt the last generation
// before the copy begins. What a key opens is all that anything says it
// opens: a key this keeper's own copy shows to open a generation the policy
// keeps stays, whatever the chain before shows it to open there.
func TestKeeper_TheCountGoesByWhatAKeyOpensInTheChainBefore(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	c1 := q.custodians[0]
	c1.outbox = t.TempDir()
	ks := q.keepers(clock)
	k := ks[0]
	only := []*Keeper{k, nil, nil}
	var gen0, gen1 sentinel.SealRecord
	pass := func() {
		t.Helper()
		copyOutbox(t, q.outbox, c1.outbox)
		// The shares of generations 0 and 1 never reach this keeper's copy:
		// once their records are gone too, nothing it has says what the keys
		// they were dealt to open — as of the keys of a chain before its own.
		for _, rec := range []sentinel.SealRecord{gen0, gen1} {
			if rec.Custody != nil {
				must(t, os.Remove(filepath.Join(c1.outbox, rec.Custody.Shares)))
			}
		}
		tend(t, k)
	}
	pass()
	q.sentinel(context.Background())
	gen0 = q.next(only, 1, "weights v1")
	q.holder.set(func(h *holder) {
		h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen0), true }
	})
	pass()
	gen1 = q.next(only, 2, "weights v2")
	pass()
	gen2 := q.next(only, 3, "weights v3")
	pass()
	gen3 := q.next(only, 4, "weights v4")
	pass()
	for _, rec := range []sentinel.SealRecord{gen0, gen1} {
		must(t, os.Remove(filepath.Join(c1.outbox, sentinel.RecordName(rec.Generation))))
	}
	store := q.store(c1)
	held := func(rec sentinel.SealRecord) bool {
		key, ok := store.Lookup(rec.Custody.Custodians[0].EscrowKey)
		return ok && key.Held()
	}
	tag0, tag1 := gen0.Custody.Custodians[0].EscrowKey, gen1.Custody.Custodians[0].EscrowKey
	before := len(destructions(t, c1))
	q.holder.set(func(h *holder) {
		h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen2), true }
	})

	// Without what the chain before shows: with the standby at generation 2,
	// both keys stay.
	tend(t, q.keeper(1, clock))
	if d := destructions(t, c1); len(d) != before || !held(gen0) || !held(gen1) {
		t.Fatalf("with nothing known of what the two keys open: %d destructions more %+v; held %v %v", len(d)-before, d, held(gen0), held(gen1))
	}

	// With it: generation 0's key goes, on the standby's word, generation 0
	// named; generation 1's stays.
	tag2 := gen2.Custody.Custodians[0].EscrowKey
	opened := map[string]map[ids.KeyID]uint64{tag0: {ids.KeyID(gen0.KeyID): 0}, tag1: {ids.KeyID(gen1.KeyID): 1}, tag2: {ids.KeyID(gen0.KeyID): 0}}
	knowing := func() *Keeper {
		t.Helper()
		cfg := q.keeperConfig(1, clock)
		cfg.Before = func() map[string]map[ids.KeyID]uint64 {
			out := map[string]map[ids.KeyID]uint64{}
			for tag, of := range opened {
				out[tag] = maps.Clone(of)
			}
			return out
		}
		kb, err := NewKeeper(cfg)
		must(t, err)
		return kb
	}
	tend(t, knowing())
	d := destructions(t, c1)
	if len(d) != before+1 || held(gen0) || !held(gen1) {
		t.Fatalf("with what the chain before shows, the standby at generation 2: %d destructions more %+v; held %v %v", len(d)-before, d, held(gen0), held(gen1))
	}
	if got := d[len(d)-1]; got.EscrowKey != tag0 || !equalGenerations(got.Generations, 0) || len(got.KeyIDs) != 1 || got.KeyIDs[0] != ids.KeyID(gen0.KeyID) ||
		got.Standby == nil || got.Standby.Generation != gen2.Generation || got.Replaced != nil {
		t.Fatalf("the record of generation 0's key: %+v, on %+v", got, got.Standby)
	}

	// The standby holds generation 3: generation 1's key goes, generation 1
	// named.
	q.holder.set(func(h *holder) {
		h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen3), true }
	})
	tend(t, knowing())
	d = destructions(t, c1)
	if len(d) != before+2 || held(gen1) || !held(gen2) || !held(gen3) {
		t.Fatalf("the standby at generation 3: %d destructions more %+v; held %v %v %v", len(d)-before, d, held(gen1), held(gen2), held(gen3))
	}
	if got := d[len(d)-1]; got.EscrowKey != tag1 || !equalGenerations(got.Generations, 1) || got.Standby == nil || got.Standby.Generation != gen3.Generation {
		t.Fatalf("the record of generation 1's key: %+v, on %+v", got, got.Standby)
	}
}

// What a keeper's copy of the outbox shows a key to open it tells the
// keeper of a later chain only where it shows the key's run there whole
// (Keeper.Opens; whole): a copy that lost the record of the generation a
// key's run began with says nothing of that key, nor of a key whose run
// began after it — what it lost may have dealt to either.
func TestKeeper_ItsCopyTellsWhatAKeyOpensOnlyOfARunItShowsWhole(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	c1 := q.custodians[0]
	c1.outbox = t.TempDir()
	ks := q.keepers(clock)
	only := []*Keeper{ks[0], nil, nil}
	q.sentinel(context.Background())
	gen0 := q.next(only, 1, "weights v1")
	copyOutbox(t, q.outbox, c1.outbox)
	tend(t, ks[0])
	gen1 := q.next(only, 2, "weights v2")
	copyOutbox(t, q.outbox, c1.outbox)
	tend(t, ks[0])
	tag0, tag1 := gen0.Custody.Custodians[0].EscrowKey, gen1.Custody.Custodians[0].EscrowKey

	// The chain is closed with its copy whole: both keys' runs are over, and
	// shown from where they began.
	closed := q.closedOf(1, clock, nil)
	tend(t, closed)
	want := map[string]map[ids.KeyID]uint64{tag0: {ids.KeyID(gen0.KeyID): 0}, tag1: {ids.KeyID(gen1.KeyID): 1}}
	if got := closed.Opens(); !maps.EqualFunc(got, want, maps.Equal) {
		t.Fatalf("what a closed chain's whole copy shows its keys to open: %v, want %v", got, want)
	}

	// The copy loses generation 0's record: neither run is shown whole.
	must(t, os.Remove(filepath.Join(c1.outbox, sentinel.RecordName(gen0.Generation))))
	lost := q.closedOf(1, clock, nil)
	tend(t, lost)
	if got := lost.Opens(); len(got) != 0 {
		t.Fatalf("what a closed chain's copy without its first record shows its keys to open: %v", got)
	}
}
