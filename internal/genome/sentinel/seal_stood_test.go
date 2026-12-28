// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package sentinel

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A seal whose record stood though writing it said an error — the record
// renamed into place, the directory not synced — is the generation sealed.
// The sentinel is left as the error leaves it: going on from the
// generation before. At its next seal it finds its own record of the next
// generation there, with its genome whole, and takes it; nothing of that
// generation is written again. Before this was built the bundle and the
// key's file of the generation were written over by those of another seal
// of it, and the record that stood named files that were no more: the
// newest genome of the chain did not check out, and the sentinel did not
// start again in its outbox.
func TestASealWhoseRecordStoodIsTakenAsSealed(t *testing.T) {
	r := newRig(t)
	s := r.sentinel()
	r.tickFor(s, 3*time.Second)
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v2")
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	if len(chain) != 2 {
		t.Fatalf("a chain of %d", len(chain))
	}
	bundle, key := filepath.Join(r.outbox, chain[1].Bundle), filepath.Join(r.outbox, chain[1].Escrow)
	sealedBundle, sealedKey := mustRead(t, bundle), mustRead(t, key)
	// What a seal leaves when its record's writing said an error.
	s.last, s.sealedFP = &chain[0], ""
	r.clock.advance(time.Second)
	if _, _, err := s.tick(); err != nil {
		t.Fatalf("the tick after a seal whose record stood: %v", err)
	}
	if !bytes.Equal(mustRead(t, bundle), sealedBundle) || !bytes.Equal(mustRead(t, key), sealedKey) {
		t.Fatal("the bundle or the key's file of a generation whose record stood was written again")
	}
	if _, _, err := CheckGenome(r.outbox, chain[1]); err != nil {
		t.Fatalf("the newest genome does not check out: %v", err)
	}
	if s.last == nil || s.last.Generation != 1 || r.heartbeat().Last.Generation != 1 {
		t.Fatalf("the sentinel goes on from %+v; its heartbeat names %+v", s.last, r.heartbeat().Last)
	}
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v3")
	r.tickFor(s, 3*time.Second)
	if chain = r.chain(); len(chain) != 3 || chain[2].ParentBundleSHA256 != chain[1].BundleSHA256 {
		t.Fatalf("the next generation: a chain of %d", len(chain))
	}
	if _, err := New(r.config()); err != nil {
		t.Fatalf("started again in its outbox: %v", err)
	}
}

// So under custodians: the dealing of a generation whose record stood is
// the sentinel's, and the words that name it are read by it.
func TestASealWhoseRecordStoodIsTakenAsSealedUnderCustodians(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	s, err := New(cfg)
	must(t, err)
	r.sealNext(s, "weights v2")
	gen1 := r.sealNext(s, "weights v3")
	chain := r.chain()
	shares := filepath.Join(r.outbox, SharesName(gen1.Generation))
	dealt := mustRead(t, shares)
	s.last, s.sealedFP = &chain[0], ""
	delete(s.custody.dealt, gen1.Generation)
	r.clock.advance(time.Second)
	if _, _, err := s.tick(); err != nil {
		t.Fatalf("the tick after a seal whose record stood: %v", err)
	}
	if !bytes.Equal(mustRead(t, shares), dealt) {
		t.Fatal("the shares of a generation whose record stood were dealt again")
	}
	if d, ok := s.custody.dealt[gen1.Generation]; !ok || d.keyID != gen1.KeyID || d.sharing != gen1.Custody.Commitments.ID() {
		t.Fatalf("the dealing of generation %d is not the sentinel's: %+v, %v", gen1.Generation, d, ok)
	}
}

// A file the sentinel did not write, where its next record goes, stops it.
// It writes nothing over the file, nothing of the generation and no more
// heartbeats: to whoever counts them it is silent from its last word, as a
// sentinel is that does not start in such an outbox. Before this was built
// the record's writing failed at every tick and the heartbeats went on: an
// authority saw a primary alive that sealed nothing more.
func TestAFileWhereTheNextRecordGoesStopsTheSentinel(t *testing.T) {
	for name, c := range map[string]struct {
		plant func(r *rig, gen0 SealRecord) []byte
		why   string
	}{
		"a file that is no record": {func(*rig, SealRecord) []byte { return []byte(`{"put":"here by another hand"}`) }, "sentinel: "},
		"another sentinel's record of generation 1": {func(r *rig, gen0 SealRecord) []byte {
			other := newRig(t)
			return signed(t, other, recordOf(other, 1, gen0.BundleSHA256))
		}, "the pinned sentinel is"},
		"this sentinel's record of generation 0, under the name of 1": {func(r *rig, _ SealRecord) []byte {
			return mustRead(t, filepath.Join(r.outbox, RecordName(0)))
		}, "it is the record of generation 0"},
		"this sentinel's record of generation 1 that does not follow generation 0": {func(r *rig, _ SealRecord) []byte {
			return signed(t, r, recordOf(r, 1, strings.Repeat("c", 64)))
		}, "it does not follow the generation the sentinel goes on from"},
		"this sentinel's record of generation 1 whose genome is not there": {func(r *rig, gen0 SealRecord) []byte {
			return signed(t, r, recordOf(r, 1, gen0.BundleSHA256))
		}, BundleName(1)},
	} {
		plant := c.plant
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			s := r.sentinel()
			r.tickFor(s, 3*time.Second)
			gen0 := r.chain()[0]
			planted := plant(r, gen0)
			at := filepath.Join(r.outbox, RecordName(1))
			must(t, os.WriteFile(at, planted, 0o644))
			write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v2")
			// Ticks until the state has settled; the one that would seal it
			// stops the sentinel, and writes no heartbeat.
			var stopped error
			before := r.heartbeat().Seq
			for i := 0; i < 5 && stopped == nil; i++ {
				before = r.heartbeat().Seq
				r.clock.advance(time.Second)
				_, _, stopped = s.tick()
			}
			if stopped == nil || !strings.Contains(stopped.Error(), "stands in") || !strings.Contains(stopped.Error(), "is not that record of its own") {
				t.Fatalf("a file where the next record goes: the sentinel goes on (%v)", stopped)
			}
			// It says why the file is not its record.
			if !strings.Contains(stopped.Error(), c.why) {
				t.Fatalf("the sentinel stops for another reason than %q: %v", c.why, stopped)
			}
			after := r.heartbeat().Seq
			if after != before {
				t.Fatalf("the tick that stopped the sentinel wrote a heartbeat: %d after %d", after, before)
			}
			r.clock.advance(time.Second)
			if _, _, err := s.tick(); err == nil || r.heartbeat().Seq != after {
				t.Fatalf("a tick after the stop: %v, heartbeat %d after %d", err, r.heartbeat().Seq, after)
			}
			if !bytes.Equal(mustRead(t, at), planted) {
				t.Fatal("the sentinel wrote over the file it did not write")
			}
			for _, f := range []string{BundleName(1), EscrowName(1)} {
				if _, err := os.Stat(filepath.Join(r.outbox, f)); !os.IsNotExist(err) {
					t.Fatalf("%s was written: %v", f, err)
				}
			}
			// Run ends on it too.
			if _, err := s.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "is not that record of its own") {
				t.Fatalf("a run of a sentinel that stopped: %v", err)
			}
		})
	}
}

// recordOf is a record of generation gen by the sentinel of the rig, after
// the bundle parent, of a genome that is not in the outbox.
func recordOf(r *rig, gen uint64, parent string) SealRecord {
	return SealRecord{Sentinel: KeyID(r.pub), Generation: gen, Bundle: BundleName(gen), BundleSHA256: strings.Repeat("a", 64), BundleBytes: 1,
		KeyID: "genome-aaaaaaaaaaaa-g1-bbbbbbbbbbbb", Escrow: EscrowName(gen), EscrowKey: "k", PayloadSHA256: "sha256:" + strings.Repeat("a", 64),
		ParentBundleSHA256: parent, SealedAt: r.clock.now()}
}

func signed(t *testing.T, r *rig, rec SealRecord) []byte {
	t.Helper()
	rec, err := SignRecord(rec, r.key)
	must(t, err)
	raw, err := encode(rec)
	must(t, err)
	return raw
}

// One sentinel runs in an outbox at a time. A second, started while the
// first runs, waits for it a while and does not run: two would write over
// each other's records. One started while the one before it still holds
// the outbox, and lets go of it within the wait, runs.
func TestOneSentinelRunsInAnOutbox(t *testing.T) {
	wait := outboxLockWait
	outboxLockWait = 200 * time.Millisecond
	defer func() { outboxLockWait = wait }()
	r := newRig(t)
	cfg := r.config()
	cfg.Interval, cfg.Clock = 5*time.Millisecond, time.Now
	first, err := New(cfg)
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := first.Run(ctx); done <- err }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if h, _, err := ReadHeartbeat(r.outbox, r.pub); err == nil && h.Seq >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first sentinel wrote no second heartbeat")
		}
		time.Sleep(5 * time.Millisecond)
	}
	second, err := New(cfg)
	must(t, err)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	began := time.Now()
	if _, err := second.Run(ctx2); err == nil || !strings.Contains(err.Error(), "another sentinel runs in") {
		t.Fatalf("a second sentinel in the outbox of one that runs: %v", err)
	}
	if took := time.Since(began); took < outboxLockWait || took > time.Second {
		t.Fatalf("the second sentinel was refused after %s; it waits %s", took, outboxLockWait)
	}
	cancel()
	must(t, <-done)

	// The outbox held by the one before, let go of within the wait.
	release, err := lockOutbox(r.outbox, 0)
	must(t, err)
	go func() { time.Sleep(50 * time.Millisecond); release() }()
	third, err := New(cfg)
	must(t, err)
	ctx3, cancel3 := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel3()
	if _, err := third.Run(ctx3); err != nil {
		t.Fatalf("a sentinel started while the one before it let go of the outbox: %v", err)
	}
}
