// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// A keeper given the custodian's own copy of the chains has it hold the
// chain it tends, as it reads it (KeeperConfig.CopyTo): each generation's
// record and shares, the sentinel's heartbeat, and the policy it tends the
// chain under, as the operator signed it. A pass that cannot copy says so
// once and tends the shares all the same; a later pass copies what it could
// not.
func TestKeeper_HasTheCustodiansCopyHoldTheChainItTends(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	copies, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	cfg := q.keeperConfig(1, clock)
	cfg.CopyTo = copies
	k, err := NewKeeper(cfg)
	must(t, err)
	ks[0] = k
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[0].Endpoint, k)
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	_, sid := q.pol.Sentinel()
	dir, err := copies.Outbox(sid)
	must(t, err)
	same := func(name string) bool {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return false
		}
		want, err := os.ReadFile(filepath.Join(q.outbox, name))
		must(t, err)
		return bytes.Equal(got, want)
	}
	for _, rec := range []sentinel.SealRecord{gen0, gen1} {
		if !same(sentinel.RecordName(rec.Generation)) || !same(sentinel.SharesName(rec.Generation)) {
			t.Fatalf("the copy does not hold generation %d as the sentinel sealed it", rec.Generation)
		}
	}
	// The sentinel's heartbeat, as the keeper read it last: the sentinel
	// beats on, and the outbox may hold a later one by now.
	beat := func() uint64 {
		t.Helper()
		h, _, err := sentinel.ReadHeartbeat(dir, q.sentinelKey.Public())
		if err != nil {
			t.Fatalf("the copy's heartbeat: %v", err)
		}
		return h.Seq
	}
	if seq := beat(); seq == 0 || seq != k.copySeq {
		t.Fatalf("the copy holds heartbeat %d, the keeper copied %d", seq, k.copySeq)
	}
	kept, ok, err := copies.Before(sid, q.pol.Serial+1, q.operator.Public(), q.pol.SigningKeyID)
	must(t, err)
	if !ok || !bytes.Equal(kept.Digest(), q.pol.Digest()) {
		t.Fatalf("the policy kept with the chain: %d (%v)", kept.Serial, ok)
	}

	// The copy cannot be written: the pass says so, once, and takes its share
	// all the same.
	skipAsRoot(t)
	must(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	gen2 := q.next(ks, 3, "weights v3")
	tend(t, ks...)
	tend(t, k)
	if k.copyFault == "" || same(sentinel.RecordName(gen2.Generation)) {
		t.Fatalf("a copy that cannot be written: the fault said %q", k.copyFault)
	}
	if w := wordOf(t, k.Word()); !slices.Contains(heldGenerations(w), gen2.Generation) {
		t.Fatalf("with its copy unwritable the keeper holds %v", heldGenerations(w))
	}
	must(t, os.Chmod(dir, 0o700))
	tend(t, k)
	if k.copyFault != "" || !same(sentinel.RecordName(gen2.Generation)) || !same(sentinel.SharesName(gen2.Generation)) || beat() != k.copySeq {
		t.Fatalf("once the copy can be written: the fault %q", k.copyFault)
	}
}

// What the custodian holds of a chain it tends closed it holds from its own
// copy once the outbox it read the chain from is gone — the operator copies
// no closed chain on, and may clear it: each generation's record and its
// share, what its keys open, and the key of a share a re-dealing replaced
// goes as it would have gone (ADR 0042, decision 8, under the operator's
// next policy).
func TestKeeper_AChainClosedIsTendedFromTheCustodiansCopy(t *testing.T) {
	r := newReplacing(t)
	c2 := r.custodians[1]
	c2.outbox = t.TempDir()
	copies, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	cfg := r.keeperConfig(2, r.clock)
	cfg.Redealt, cfg.CopyTo = r.kept, copies
	open, err := NewKeeper(cfg)
	must(t, err)
	r.ks[1] = open
	r.words.answer(r.endpoint(2), open)
	results := r.sentinel(t.Context())
	pass := func() {
		t.Helper()
		copyOutbox(t, r.outbox, c2.outbox)
		tend(t, r.ks...)
	}
	gen0 := r.next(r.ks, 1, "weights v1")
	pass()
	gen1 := r.next(r.ks, 2, "weights v2")
	r.words.answer(r.endpoint(2), nil)
	pass()
	tag1 := gen1.Custody.Custodians[1].EscrowKey
	_, sid := r.pol.Sentinel()
	dir, err := copies.Outbox(sid)
	must(t, err)

	// The copy of the outbox the custodian read is cleared. The keeper of the
	// chain closed — the standby went on from generation 1, by the
	// custodian's record of it —, over the custodian's own copy, holds both
	// generations.
	must(t, os.RemoveAll(c2.outbox))
	r.continuedFrom(c2, gen1)
	ccfg := r.keeperConfig(2, r.clock)
	ccfg.Redealt, ccfg.Closed, ccfg.Outbox = r.kept, true, dir
	closed, err := NewKeeper(ccfg)
	must(t, err)
	tend(t, closed)
	held, err := closed.Held()
	must(t, err)
	if len(held) != 2 || held[0] != gen0.KeyID || held[1] != gen1.KeyID {
		t.Fatalf("the closed keeper over the copy holds %v", held)
	}
	for _, rec := range []sentinel.SealRecord{gen0, gen1} {
		if s, ok := closed.Sealed(rec.KeyID); !ok || s.Commitments.ID() != rec.Custody.Commitments.ID() {
			t.Fatalf("the sentinel's record of generation %d, from the copy: %v", rec.Generation, ok)
		}
	}
	if opens := closed.Opens(); len(opens[tag1]) != 1 {
		t.Fatalf("what the copy shows the key of generation 1 to open: %v", opens)
	}

	// Generation 1 comes in force by a re-dealing: its key goes, on the copy.
	before := len(destructions(t, c2))
	r.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), r.kept)
	closed.Changed()
	tend(t, closed)
	d := destructions(t, c2)
	if r.keyHeld(2, tag1) || len(d) != before+1 || d[len(d)-1].EscrowKey != tag1 || len(d[len(d)-1].Replaced) != 1 {
		t.Fatalf("the key of generation 1, replaced, the chain closed and tended from the copy: held %v, %d destructions more", r.keyHeld(2, tag1), len(d)-before)
	}
	_ = results
}
