// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// A custodian records a fault, and refuses a generation, only on what it
// found against what it was dealt. What it could not find out — the maker
// of a chip that did not answer, a shares file of its copy or a key of its
// own that it could not read — is no word on the dealing.

// unanswering is a verifier whose chip maker does not answer while down.
type unanswering struct {
	tee.Verifier
	down *atomic.Bool
}

func (u unanswering) Verify(e tee.Evidence, n tee.Nonce) (tee.Measurement, error) {
	if u.down.Load() {
		return unreachable{}.Verify(e, n)
	}
	return u.Verifier.Verify(e, n)
}

// Unwrap has what a report claims be read as the verifier under it reads
// it (tee.ClaimerOf): no chip's maker is asked for that.
func (u unanswering) Unwrap() tee.Verifier { return u.Verifier }

// unreadable has a file be one its owner cannot read, until back gives it
// its mode again; the test's end gives it back as well.
func unreadable(t *testing.T, path string) (back func()) {
	t.Helper()
	info, err := os.Stat(path)
	must(t, err)
	must(t, os.Chmod(path, 0))
	t.Cleanup(func() { _ = os.Chmod(path, info.Mode().Perm()) })
	return func() { must(t, os.Chmod(path, info.Mode().Perm())) }
}

// notRoot skips what needs a file its owner cannot read: root reads it.
func notRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads a file its owner may not")
	}
}

// keyFileOf is the file of a custodian's key of the store, by the tag the
// sentinel dealt to: the escrow key of the policy, or a key of the store's
// own directory.
func (q *quorum) keyFileOf(c *custodian, tag string) string {
	q.t.Helper()
	dir := c.dirs[escrow.KeyTag(c.escrow.PublicKey())]
	key, ok := q.store(c).Lookup(tag)
	if !ok {
		q.t.Fatalf("%s's store has no key %s", c.kid, tag)
	}
	if key.Seq == 0 {
		return filepath.Join(dir, "escrow.key")
	}
	return filepath.Join(dir, "share-keys", fmt.Sprintf("key-%06d.json", key.Seq))
}

// A keeper records no fault on what it could not find out. The maker of the
// chip of custodian two, whose word is beside that custodian's share, does
// not answer; then a shares file of the keeper's copy of the outbox cannot
// be read; then the key of its own its share was dealt to cannot be read.
// Each time nothing is recorded and its word says nothing of the
// generation; the keeper says why when the reason changes, not at every
// pass; and once it can, it holds the share.
func TestKeeper_WhatItCouldNotFindOutIsNoFault(t *testing.T) {
	notRoot(t)
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	q.sentinel(context.Background())
	q.next(nil, 1, "weights v1")
	tend(t, ks...)

	// Custodian one's keeper holds custodian two's word to a chip whose maker
	// may not answer.
	c1 := q.custodians[0]
	var said bytes.Buffer
	var down atomic.Bool
	cfg := q.keeperConfig(1, clock)
	cfg.Log = slog.New(slog.NewTextHandler(&said, nil))
	verifiers := maps.Clone(cfg.Verifiers)
	verifiers[2] = unanswering{Verifier: cfg.Verifiers[2], down: &down}
	cfg.Verifiers = verifiers
	k1, err := NewKeeper(cfg)
	must(t, err)
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[0].Endpoint, k1)
	ks[0] = k1
	tend(t, ks...)
	holds := func(rec sentinel.SealRecord) bool {
		t.Helper()
		w := wordOf(t, k1.Word())
		if len(w.Faults) != 0 {
			t.Fatalf("custodian one's word reports a fault: %+v", w.Faults)
		}
		if n := kindsOf(c1)[audit_event.KindCustodyFault]; n != 0 {
			t.Fatalf("custodian one recorded %d faults", n)
		}
		for _, h := range w.Held {
			if h.KeyID == rec.KeyID {
				return true
			}
		}
		return false
	}
	saidOf := func(part string) int { return strings.Count(said.String(), part) }

	gen1 := q.next(ks, 2, "weights v2")
	if gen1.Custody.Custodians[1].EscrowKey == escrow.KeyTag(q.custodians[1].escrow.PublicKey()) {
		t.Fatal("generation 1 went to custodian two's escrow key: no word is beside its share")
	}
	down.Store(true)
	tend(t, k1)
	tend(t, k1)
	if holds(gen1) || saidOf("could not hold its share to the record") != 1 || saidOf(tee.ErrUnreachable.Error()) != 1 {
		t.Fatalf("custodian one, the maker of custodian two's chip not answering: holds generation 1 %v, said:\n%s", holds(gen1), said.String())
	}
	down.Store(false)
	tend(t, k1)
	if !holds(gen1) {
		t.Fatal("custodian one does not hold generation 1 once the maker answers")
	}

	// A shares file of its copy that it cannot read.
	gen2 := q.next(ks, 3, "weights v3")
	back := unreadable(t, filepath.Join(k1.cfg.Outbox, gen2.Custody.Shares))
	tend(t, k1)
	tend(t, k1)
	if holds(gen2) || saidOf("permission denied") != 1 {
		t.Fatalf("custodian one, its shares file unreadable: holds generation 2 %v, said:\n%s", holds(gen2), said.String())
	}
	back()
	tend(t, k1)
	if !holds(gen2) {
		t.Fatal("custodian one does not hold generation 2 once it can read the shares file")
	}

	// The key of its own its share of the next generation went to, which it
	// cannot read.
	gen3 := q.next(ks, 4, "weights v4")
	back = unreadable(t, q.keyFileOf(c1, gen3.Custody.Custodians[0].EscrowKey))
	tend(t, k1)
	tend(t, k1)
	if holds(gen3) || saidOf("permission denied") != 2 || !strings.Contains(said.String(), "sharekeys: key") {
		t.Fatalf("custodian one, its key unreadable: holds generation 3 %v, said:\n%s", holds(gen3), said.String())
	}
	back()
	tend(t, k1)
	if !holds(gen3) {
		t.Fatal("custodian one does not hold generation 3 once it can read its key")
	}
}

// A custodian in a failover refuses nothing for a key of its own that it
// cannot read: that is no word on the generation, and it records no fault.
// Once it can read the key, it vouches for the generation. A share that
// does not open with its key it finds: it refuses the generation under its
// signature and records the fault.
func TestCustodians_AKeyOfItsOwnItCannotReadIsNoWord(t *testing.T) {
	notRoot(t)
	q := newQuorum(t)
	chain := q.compromised()
	tr := NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	if tr == nil {
		t.Fatal("no trigger")
	}
	kid1 := ids.KeyID(chain[1].KeyID)
	ex, err := q.executorWith(1, func(c *Config) { c.Standby = &fakeStandby{files: map[string][]byte{}} })
	must(t, err)
	c1 := q.custodians[0]
	back := unreadable(t, q.keyFileOf(c1, chain[1].Custody.Custodians[0].EscrowKey))
	if _, err := ex.vouchKey(context.Background(), *tr, kid1); err == nil || finding(err) || !strings.Contains(err.Error(), "sharekeys: key 0") {
		t.Fatalf("a key of its own it cannot read: %v (found: %v)", err, finding(err))
	}
	if n := kindsOf(c1)[audit_event.KindCustodyFault]; n != 0 {
		t.Fatalf("custodian one recorded %d faults", n)
	}
	back()
	if _, err := ex.vouchKey(context.Background(), *tr, kid1); err != nil {
		t.Fatalf("once it can read its key: %v", err)
	}

	// Its envelope of the generation is spoiled in its copy of the outbox,
	// by whoever carries the copy: the file is another than the one the
	// record names, and nothing is found against the dealing by it. The
	// custodian asks the standby for the file its copy lacks, and this
	// standby holds none.
	path := filepath.Join(q.outbox, chain[1].Custody.Shares)
	asDealt, err := os.ReadFile(path)
	must(t, err)
	spoilShare(t, path, 1)
	if _, err := ex.vouchKey(context.Background(), *tr, kid1); err == nil || finding(err) || !strings.Contains(err.Error(), "the standby's shares of generation 1") {
		t.Fatalf("a shares file its record does not name: %v (found: %v)", err, finding(err))
	}
	if n := kindsOf(c1)[audit_event.KindCustodyFault]; n != 0 {
		t.Fatalf("custodian one recorded %d faults for a shares file its record does not name", n)
	}
	must(t, os.WriteFile(path, asDealt, 0o644))
	if _, err := ex.vouchKey(context.Background(), *tr, kid1); err != nil {
		t.Fatalf("with the file as the sentinel wrote it: %v", err)
	}

	// The same envelope, as the sentinel dealt it: its record names the file.
	dealtSpoiled(t, q.sentinelKey, nil, q.outbox, chain[1], 1)
	if _, err := ex.vouchKey(context.Background(), *tr, kid1); err == nil || !finding(err) {
		t.Fatalf("a share that does not open: %v (found: %v)", err, finding(err))
	}
	if n := kindsOf(c1)[audit_event.KindCustodyFault]; n != 1 {
		t.Fatalf("custodian one recorded %d faults for a share that does not open", n)
	}
}
