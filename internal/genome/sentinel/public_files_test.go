// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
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

// The outbox's records and shares files, and the lineage it keeps, are
// what one holder of a copy gives another; a bundle, or any other path, is
// not among them.
func TestPublicFilesOfAnOutbox(t *testing.T) {
	for name, want := range map[string]bool{
		"gen-000000.seal.json": true, "gen-000123.genome.shares": true, "gen-1234567.seal.json": true,
		HeartbeatFile: true, CompromiseFile: true, LineageFile(7): true, LineageFile(1234567): true,
		"custody-lineage-.json": false, "custody-lineage-7.json.tmp": false, ".custody-lineage-7.json.tmp": false, "custody-lineage-x.json": false,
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
	if _, err := ReadPublicFile(r.outbox, BundleName(0)); err == nil || !strings.Contains(err.Error(), "is not a record, a shares file or the lineage of an outbox") {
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
	// Another generation's shares are another file than the record names;
	// had the record named them, they would be found shares of another key.
	if _, err := CheckSharesBytes(chain[1], raw0); !errors.Is(err, ErrOtherShares) {
		t.Fatalf("another generation's shares: %v", err)
	}
	named := chain[1]
	custody := *named.Custody
	custody.SharesSHA256 = SharesDigest(raw0)
	named.Custody = &custody
	if _, err := CheckSharesBytes(named, raw0); err == nil || errors.Is(err, ErrOtherShares) || !strings.Contains(err.Error(), "holds shares of key "+chain[0].KeyID) {
		t.Fatalf("another generation's shares, named by the record: %v", err)
	}
	if _, err := CheckSharesBytes(chain[1], []byte("{")); !errors.Is(err, ErrOtherShares) {
		t.Fatalf("bytes that are no shares: %v", err)
	}
	// The file as the sentinel wrote it, and no byte more or less: not the
	// same document written out otherwise, indented.
	var otherwise bytes.Buffer
	must(t, json.Indent(&otherwise, raw1, "", "  "))
	if bytes.Equal(otherwise.Bytes(), raw1) {
		t.Fatal("the shares file indented is the file as it was written")
	}
	for name, other := range map[string][]byte{
		"a byte more":           append(bytes.Clone(raw1), '\n'),
		"a byte less":           raw1[:len(raw1)-1],
		"written out otherwise": otherwise.Bytes(),
	} {
		if _, err := CheckSharesBytes(chain[1], other); !errors.Is(err, ErrOtherShares) {
			t.Fatalf("the shares with %s: %v", name, err)
		}
	}
	if chain[1].Custody.SharesSHA256 != SharesDigest(raw1) || chain[0].Custody.SharesSHA256 != SharesDigest(raw0) || SharesDigest(raw0) == SharesDigest(raw1) {
		t.Fatalf("the records name their shares files by %q and %q", chain[0].Custody.SharesSHA256, chain[1].Custody.SharesSHA256)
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

// A shares file is the one its seal record names, or it is not the
// sentinel's: with an envelope another hand made in the place of the
// sentinel's — to the same key, which is public, of the same sharing — it
// is held to the record and found another file, and nothing of it is taken
// for what the sentinel dealt.
func TestCheckSharesBytes_AnEnvelopeTheSentinelDidNotMake(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	raw, err := os.ReadFile(filepath.Join(r.outbox, SharesName(0)))
	must(t, err)
	var doc escrow.Shares
	must(t, json.Unmarshal(raw, &doc))
	// The envelope of place 2 with one byte of its ciphertext changed: what
	// whoever carries the file can do without a key of anyone's.
	doc.Shares[1].Ciphertext[len(doc.Shares[1].Ciphertext)-1] ^= 1
	other, err := doc.Marshal()
	must(t, err)
	if _, err := CheckSharesBytes(chain[0], append(other, '\n')); !errors.Is(err, ErrOtherShares) {
		t.Fatalf("a shares file with an envelope the sentinel did not make is held to be the one its record names: %v", err)
	}
	if _, err := CheckSharesBytes(chain[0], raw); err != nil {
		t.Fatalf("the file as the sentinel wrote it: %v", err)
	}
}

// A shares file is held to what a shares document can be, not to what a
// record can be (finding A1-7): one over a record's bound is taken into a
// copy and read from it, one over its own bound is not; a record over a
// record's bound is not either.
func TestPublicFiles_AreHeldToTheBoundOfWhatTheyAre(t *testing.T) {
	dir := t.TempDir()
	long := bytes.Repeat([]byte{'s'}, maxRecordBytes+1)
	must(t, AdoptPublicFile(dir, SharesName(1), long))
	got, err := ReadPublicFile(dir, SharesName(1))
	must(t, err)
	if !bytes.Equal(got, long) {
		t.Fatal("the shares file read is not the one taken")
	}
	if err := AdoptPublicFile(dir, RecordName(1), long); err == nil || !strings.Contains(err.Error(), "such a file is 1 to") {
		t.Fatalf("a record over a record's bound: %v", err)
	}
	over := make([]byte, MaxPublicFileBytes(SharesName(2))+1)
	if err := AdoptPublicFile(dir, SharesName(2), over); err == nil || !strings.Contains(err.Error(), "such a file is 1 to") {
		t.Fatalf("a shares file over its bound: %v", err)
	}
	if err := ReplacePublicFile(dir, SharesName(2), over); err == nil {
		t.Fatal("a shares file over its bound put in place")
	}
	if MaxPublicFileBytes(SharesName(1)) != int64(escrow.MaxSharesBytes(keyshare.MaxShares)) || MaxPublicFileBytes(RecordName(1)) != maxRecordBytes ||
		MaxPublicFileBytes(LineageFile(7)) != MaxLineageBytes {
		t.Fatal("the bounds of the outbox's files are not what they are")
	}
	// A lineage is bounded by what a lineage may be, not by a record's.
	must(t, ReplacePublicFile(dir, LineageFile(7), long))
	if got, err := ReadPublicFile(dir, LineageFile(7)); err != nil || !bytes.Equal(got, long) {
		t.Fatalf("the lineage read is not the one put in place: %v", err)
	}
	if err := ReplacePublicFile(dir, LineageFile(7), make([]byte, MaxLineageBytes+1)); err == nil || !strings.Contains(err.Error(), "such a file is 1 to") {
		t.Fatalf("a lineage over its bound: %v", err)
	}
}
