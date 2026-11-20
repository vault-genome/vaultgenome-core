// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A custodian decides on the records and its share, without the bundle:
// the shares of a generation are held to its record where the bundle is
// not, and where a file is missing or is another sharing's the answer is
// the one CheckGenomeShares gives.
func TestCheckSharesNeedsNoBundle(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(s, 3*time.Second)
	rec := r.chain()[0]

	withBundle, err := CheckShares(r.outbox, rec)
	must(t, err)
	must(t, os.Remove(filepath.Join(r.outbox, rec.Bundle)))
	if _, _, err := CheckGenomeShares(r.outbox, rec); err == nil {
		t.Fatal("the bundle is gone and the whole check passed")
	}
	doc, err := CheckShares(r.outbox, rec)
	must(t, err)
	if doc.Sharing != withBundle.Sharing || doc.Sharing != rec.Custody.Commitments.ID() || len(doc.Shares) != 3 {
		t.Fatalf("shares %+v", doc)
	}

	one := rec
	one.Custody = nil
	if _, err := CheckShares(r.outbox, one); err == nil || !strings.Contains(err.Error(), "escrowed to one authority") {
		t.Fatalf("a record of one authority's escrow: %v", err)
	}
	must(t, os.Remove(filepath.Join(r.outbox, SharesName(0))))
	if _, err := CheckShares(r.outbox, rec); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no shares file: %v", err)
	}
}

// The outbox's records and shares files are what one holder of a copy
// gives another; a bundle, or any other path, is not among them.
func TestPublicFilesOfAnOutbox(t *testing.T) {
	for name, want := range map[string]bool{
		"gen-000000.seal.json": true, "gen-000123.genome.shares": true, "gen-1234567.seal.json": true,
		HeartbeatFile: true, CompromiseFile: true,
		"gen-000000.genome": false, "gen-000000.genome.escrow": false, "gen-00.seal.json": false,
		"../gen-000000.seal.json": false, "a/gen-000000.seal.json": false, "gen-000000.seal.json.tmp": false,
		".heartbeat.json.tmp": false, "": false, "heartbeat.json\x00": false,
	} {
		if got := IsPublicFile(name); got != want {
			t.Errorf("IsPublicFile(%q) = %v", name, got)
		}
	}

	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(s, 3*time.Second)
	record, err := ReadPublicFile(r.outbox, RecordName(0))
	must(t, err)
	shares, err := ReadPublicFile(r.outbox, SharesName(0))
	must(t, err)
	heartbeat, err := ReadPublicFile(r.outbox, HeartbeatFile)
	must(t, err)
	if _, err := ReadPublicFile(r.outbox, BundleName(0)); err == nil || !strings.Contains(err.Error(), "is not a record or a shares file") {
		t.Fatalf("a bundle was read as a public file: %v", err)
	}
	if _, err := ReadPublicFile(r.outbox, RecordName(7)); !errors.Is(err, ErrAbsent) {
		t.Fatalf("a record that is not there: %v", err)
	}

	// Another holder adopts them into a copy of its own, and its readers
	// find there what the first holder's found.
	copyDir := t.TempDir()
	must(t, AdoptPublicFile(copyDir, RecordName(0), record))
	must(t, AdoptPublicFile(copyDir, SharesName(0), shares))
	must(t, AdoptPublicFile(copyDir, HeartbeatFile, heartbeat))
	chain, rejected, err := ReadChain(copyDir, r.key.Public())
	must(t, err)
	if len(chain) != 1 || len(rejected) != 0 {
		t.Fatalf("chain %d, rejected %v", len(chain), rejected)
	}
	if _, err := CheckShares(copyDir, chain[0]); err != nil {
		t.Fatalf("the adopted shares: %v", err)
	}
	if h, _, err := ReadHeartbeat(copyDir, r.key.Public()); err != nil || h.Last == nil || h.Last.Generation != 0 {
		t.Fatalf("the adopted heartbeat: %+v, %v", h, err)
	}

	// The same bytes again are no change; other bytes under the name of a
	// record or of a shares file are refused, and a heartbeat is replaced.
	must(t, AdoptPublicFile(copyDir, RecordName(0), record))
	if err := AdoptPublicFile(copyDir, RecordName(0), append([]byte(" "), record...)); err == nil || !strings.Contains(err.Error(), "already holds another gen-000000.seal.json") {
		t.Fatalf("another record under the name of one that is there: %v", err)
	}
	if err := AdoptPublicFile(copyDir, SharesName(0), []byte("{}")); err == nil || !strings.Contains(err.Error(), "already holds another") {
		t.Fatalf("other shares under the name of those that are there: %v", err)
	}
	must(t, AdoptPublicFile(copyDir, HeartbeatFile, append(heartbeat, '\n')))
	for name, raw := range map[string][]byte{BundleName(0): record, RecordName(1): nil, RecordName(2): make([]byte, maxRecordBytes+1)} {
		if err := AdoptPublicFile(copyDir, name, raw); err == nil {
			t.Errorf("adopted %s of %d bytes", name, len(raw))
		}
	}
	// A name that cannot be read as a file is an error, not an absence.
	must(t, os.Mkdir(filepath.Join(copyDir, RecordName(3)), 0o755))
	if err := AdoptPublicFile(copyDir, RecordName(3), record); err == nil || errors.Is(err, ErrAbsent) {
		t.Fatalf("a directory under a record's name: %v", err)
	}
}

// Shares that came from another holder are held to their record before
// they are in an outbox, as those in it are.
func TestCheckSharesBytes(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(s, 3*time.Second)
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v2")
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	raw0, err := os.ReadFile(filepath.Join(r.outbox, SharesName(0)))
	must(t, err)
	raw1, err := os.ReadFile(filepath.Join(r.outbox, SharesName(1)))
	must(t, err)
	if doc, err := CheckSharesBytes(chain[1], raw1); err != nil || doc.KeyID != chain[1].KeyID {
		t.Fatalf("a generation's own shares: %+v, %v", doc, err)
	}
	if _, err := CheckSharesBytes(chain[1], raw0); err == nil || !strings.Contains(err.Error(), "holds shares of key "+chain[0].KeyID) {
		t.Fatalf("another generation's shares: %v", err)
	}
	if _, err := CheckSharesBytes(chain[1], []byte("{")); err == nil {
		t.Fatal("bytes that are no shares passed")
	}
	one := chain[1]
	one.Custody = nil
	if _, err := CheckSharesBytes(one, raw1); err == nil || !strings.Contains(err.Error(), "escrowed to one authority") {
		t.Fatalf("shares for a record of one authority's escrow: %v", err)
	}
}

// A reader of an outbox keeps the last heartbeat it counted in a place of
// its own (KeepHeartbeat): as the sentinel signed it, in the place of the
// one kept before, with nothing left half written beside it. What is
// there is read back as an outbox's heartbeat is, and held to the
// sentinel's key the same.
func TestKeepHeartbeat(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(s, 3*time.Second)
	first, err := ReadPublicFile(r.outbox, HeartbeatFile)
	must(t, err)
	r.tickFor(s, time.Second)
	second, err := ReadPublicFile(r.outbox, HeartbeatFile)
	must(t, err)
	a, err := ParseHeartbeat(first, r.key.Public())
	must(t, err)
	b, err := ParseHeartbeat(second, r.key.Public())
	must(t, err)
	if b.Seq <= a.Seq {
		t.Fatalf("heartbeats %d and %d: the second is to be later", a.Seq, b.Seq)
	}

	place := t.TempDir()
	if _, _, err := ReadHeartbeat(place, r.key.Public()); !errors.Is(err, ErrAbsent) {
		t.Fatalf("a place where nothing was kept: %v", err)
	}
	for _, raw := range [][]byte{first, second} {
		must(t, KeepHeartbeat(place, raw))
		h, got, err := ReadHeartbeat(place, r.key.Public())
		want, _ := ParseHeartbeat(raw, r.key.Public())
		if err != nil || h.Seq != want.Seq || string(got) != string(raw) {
			t.Fatalf("kept heartbeat %d and read back %d (%v)", want.Seq, h.Seq, err)
		}
	}
	names, err := os.ReadDir(place)
	must(t, err)
	if len(names) != 1 || names[0].Name() != HeartbeatFile {
		t.Fatalf("the place holds %v, want the heartbeat alone", names)
	}

	// Nothing is written that no reader would read.
	for _, raw := range [][]byte{nil, {}, make([]byte, maxRecordBytes+1)} {
		if err := KeepHeartbeat(place, raw); err == nil || !strings.Contains(err.Error(), "a record is 1 to") {
			t.Fatalf("a heartbeat of %d bytes was kept: %v", len(raw), err)
		}
	}
	if h, _, err := ReadHeartbeat(place, r.key.Public()); err != nil || h.Seq != b.Seq {
		t.Fatalf("after what was refused the place holds heartbeat %d (%v), want %d", h.Seq, err, b.Seq)
	}
	// A place that is not there is an error, and nothing is made.
	gone := filepath.Join(t.TempDir(), "gone")
	if err := KeepHeartbeat(gone, second); err == nil {
		t.Fatal("a heartbeat was kept in a directory that is not there")
	}
	if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the directory was made: %v", err)
	}
}
