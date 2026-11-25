// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// A custodian that holds more generations than a word names names those
// the policy's rule has it name (sentinel.Retention.Named) — in its word,
// in what a re-dealing deals of it, and in an opening —: under a
// quarantine the anchor and the first of every later run, beside the
// newest. Its word named the newest of them alone, as many as it has room
// for, and so left out the generation a failover under the quarantine
// restores; and a re-dealing dealt all it held, so that an opening of the
// next named more than 64, which every reader refuses.
func TestKeeper_HoldingMoreThanAWordNamesItNamesWhatTheRuleKeeps(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.resign(func(p *Policy) { p.QuarantineSeconds = 3600 })
	var leap atomic.Int64
	q.primaryClock = func() time.Time { return time.Now().Add(time.Duration(leap.Load())) }
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks[0])
	q.sentinel(context.Background())
	only := []*Keeper{ks[0], nil, nil}
	const before, after = 10, sentinel.MaxWordHeld
	var chain []sentinel.SealRecord
	for i := 1; i <= before+after; i++ {
		// The first ten are sealed two minutes apart by the primary's clock,
		// each in a run of its own; the rest two hours on: past the cutoff
		// of its last word.
		leap.Store(int64(time.Duration(i-1) * 2 * time.Minute))
		if i > before {
			leap.Store(int64(2 * time.Hour))
		}
		chain = append(chain, q.next(only, i, fmt.Sprintf("weights v%d", i)))
		tend(t, ks[0])
	}
	held, err := ks[0].Held()
	must(t, err)
	w := wordOf(t, ks[0].Word())
	got := heldGenerations(w)
	// The rule, counted from the records as the keeper counts them.
	r := q.pol.Retention()
	last, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
	must(t, err)
	cutoff := last.At.Add(-r.Quarantine)
	want := r.Named(chain, cutoff, 0, false)
	// The anchor is the newest of the ten sealed before the leap, the first
	// of its run; the nine before it are not named.
	anchor, ok := r.Anchor(chain, cutoff)
	if !ok || anchor != before-1 || !slices.Contains(want, anchor) || slices.Contains(want, 0) || len(want) > sentinel.MaxWordHeld {
		t.Fatalf("the rule names %v; anchor %d %v", want, anchor, ok)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the word names %v; the rule %v", got, want)
	}
	var dealt []uint64
	for _, keyID := range held {
		n, _ := bundle.GenerationOf(keyID)
		dealt = append(dealt, n)
	}
	if !slices.Equal(dealt, want) {
		t.Fatalf("a re-dealing deals %v; the rule names %v", dealt, want)
	}
	sharings, err := ks[0].Sharings()
	must(t, err)
	if len(sharings) != len(want) {
		t.Fatalf("an opening is made of %d generations; the rule names %d", len(sharings), len(want))
	}
	// The standby said it holds a generation whole: that one and the
	// Retain − 1 before it are named too (a white-box look at what a pass
	// leaves: the keeper asks the standby only when it has a key to
	// destroy).
	said := uint64(before + 30)
	ks[0].wholeSaid = &said
	held, err = ks[0].Held()
	must(t, err)
	var withWhole []uint64
	for _, keyID := range held {
		n, _ := bundle.GenerationOf(keyID)
		withWhole = append(withWhole, n)
	}
	if !slices.Contains(withWhole, said) || !slices.Contains(withWhole, said-1) || len(withWhole) > sentinel.MaxWordHeld {
		t.Fatalf("with the standby at %d the keeper names %v", said, withWhole)
	}
	// A failover under the quarantine restores the anchor, which is named;
	// its key is kept, and so is every key from it on — that of the newest
	// sealed by the cutoff too.
	store := q.store(q.custodians[0])
	for g := anchor; g <= before-1; g++ {
		if key, _ := store.Lookup(chain[g].Custody.Custodians[0].EscrowKey); !key.Held() {
			t.Fatalf("the key of generation %d, from the anchor %d on, is not kept", g, anchor)
		}
	}
}

// The policy's rule: its retain_generations under custodians and its
// quarantine; a policy of one authority names no custodians, and its rule
// counts no retain.
func TestPolicyRetention(t *testing.T) {
	p := Policy{QuarantineSeconds: 60, Custody: &Custody{RetainGenerations: 5}}
	if r := p.Retention(); r.Retain != 5 || r.Quarantine != time.Minute {
		t.Fatalf("the rule of a policy of custodians: %+v", r)
	}
	func() {
		defer func() {
			if v := recover(); v != nil {
				t.Fatalf("the rule of a policy of one authority: %v", v)
			}
		}()
		if r := (Policy{QuarantineSeconds: 60}).Retention(); r.Retain != 0 || r.Quarantine != time.Minute {
			t.Fatalf("the rule of a policy of one authority: %+v", r)
		}
	}()
}
