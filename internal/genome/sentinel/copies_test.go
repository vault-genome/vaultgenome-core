// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sealedOutbox is an outbox with one generation sealed under custody: its
// record, and the bundle the record names, as the sentinel wrote it.
func sealedOutbox(t *testing.T) (*rig, SealRecord, []byte) {
	t.Helper()
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	if len(chain) != 1 {
		t.Fatalf("the chain: %+v", chain)
	}
	raw, err := os.ReadFile(filepath.Join(r.outbox, chain[0].Bundle))
	must(t, err)
	if int64(len(raw)) != chain[0].BundleBytes || len(raw) < 64 {
		t.Fatalf("the bundle is %d bytes; its record says %d", len(raw), chain[0].BundleBytes)
	}
	return r, chain[0], raw
}

// What one holder of a copy of an outbox gives another under a fleet (ADR
// 0044, decision 7): the records, the shares, the heartbeat, the compromise
// report and the bundles, by their names in the outbox — and nothing else
// that stands in it.
func TestCopyFile_WhatOneHolderGivesAnother(t *testing.T) {
	for name, want := range map[string]bool{
		"gen-000000.seal.json":       true,
		"gen-000012.genome.shares":   true,
		"gen-000012.genome":          true,
		"gen-1234567.genome":         true,
		HeartbeatFile:                true,
		CompromiseFile:               true,
		"gen-000012.genome.escrow":   false,
		"gen-12.genome":              false,
		"gen-000012.genome.copy":     false,
		".gen-000012.genome.copy":    false,
		".gen-000012.genome.partial": false,
		"arming.json":                false,
		"custodian-1.word.json":      false,
		"custody-lineage-7.json":     false,
		"../gen-000012.genome":       false,
		"gen-000012.genome/":         false,
		"x/gen-000012.genome":        false,
		"":                           false,
	} {
		if got := IsCopyFile(name); got != want {
			t.Errorf("%q is a file one holder gives another: %v, want %v", name, got, want)
		}
	}

	r, rec, bundle := sealedOutbox(t)
	given := func(f *GivenFile) []byte {
		t.Helper()
		var b bytes.Buffer
		n, err := f.WriteTo(&b)
		must(t, err)
		if n != int64(b.Len()) || f.Left() != 0 {
			t.Fatalf("%d bytes given, %d written, %d left", n, b.Len(), f.Left())
		}
		return b.Bytes()
	}
	// A file is opened as it stands, with its length.
	for _, name := range []string{rec.Bundle, RecordName(0), SharesName(0), HeartbeatFile} {
		f, err := OpenCopyFile(r.outbox, name)
		must(t, err)
		size, left := f.Size(), f.Left()
		got := given(f)
		must(t, f.Close())
		want, err := os.ReadFile(filepath.Join(r.outbox, name))
		must(t, err)
		if !bytes.Equal(got, want) || size != int64(len(want)) || left != size || size == 0 {
			t.Errorf("%s opened to be given: %d bytes given, %d said (%d left), %d in the outbox", name, len(got), size, left, len(want))
		}
	}
	// It is given from where its taker says: a byte of its own, or its
	// end; and from no byte outside it.
	f, err := OpenCopyFile(r.outbox, rec.Bundle)
	must(t, err)
	must(t, f.From(10))
	if f.Left() != int64(len(bundle))-10 {
		t.Fatalf("from its tenth byte %d bytes are left, want %d", f.Left(), len(bundle)-10)
	}
	if rest := given(f); !bytes.Equal(rest, bundle[10:]) {
		t.Errorf("the bundle given from its tenth byte: %d bytes, want %d", len(rest), len(bundle)-10)
	}
	must(t, f.From(int64(len(bundle))))
	if rest := given(f); len(rest) != 0 {
		t.Errorf("the bundle given from its end: %d bytes", len(rest))
	}
	must(t, f.From(0))
	if rest := given(f); !bytes.Equal(rest, bundle) {
		t.Errorf("the bundle given again from its first byte: %d bytes", len(rest))
	}
	for _, at := range []int64{-1, int64(len(bundle)) + 1} {
		if err := f.From(at); err == nil || !strings.Contains(err.Error(), "it is not given from byte") {
			t.Errorf("given from byte %d: %v", at, err)
		}
	}
	must(t, f.Close())
	// A file that grows shorter while it is given gives what it has, and
	// says that it gave fewer bytes than it was.
	shrinking := t.TempDir()
	must(t, os.WriteFile(filepath.Join(shrinking, rec.Bundle), bundle, 0o600))
	f, err = OpenCopyFile(shrinking, rec.Bundle)
	must(t, err)
	must(t, os.Truncate(filepath.Join(shrinking, rec.Bundle), 100))
	var short bytes.Buffer
	if n, err := f.WriteTo(&short); err == nil || n != 100 || short.Len() != 100 {
		t.Errorf("a file cut short while it was given: %d bytes, %v", n, err)
	}
	must(t, f.Close())
	// What the outbox does not hold, and what is no such file.
	if _, err := OpenCopyFile(r.outbox, CompromiseFile); !errors.Is(err, ErrAbsent) {
		t.Errorf("a file the outbox does not hold: %v", err)
	}
	if _, err := OpenCopyFile(r.outbox, BundleName(7)); !errors.Is(err, ErrAbsent) {
		t.Errorf("a bundle the outbox does not hold: %v", err)
	}
	must(t, os.WriteFile(filepath.Join(r.outbox, "arming.json"), []byte("{}"), 0o600))
	for _, name := range []string{"arming.json", "../" + filepath.Base(r.outbox) + "/" + rec.Bundle, partName(rec), EscrowName(0)} {
		if _, err := OpenCopyFile(r.outbox, name); err == nil || !strings.Contains(err.Error(), "is not a file of an outbox that one holder gives another") {
			t.Errorf("%q opened to be given: %v", name, err)
		}
	}
	// A name of such a file under which something else stands.
	must(t, os.Mkdir(filepath.Join(r.outbox, BundleName(8)), 0o700))
	if _, err := OpenCopyFile(r.outbox, BundleName(8)); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("a directory under a bundle's name: %v", err)
	}
	must(t, os.Symlink(filepath.Join(r.outbox, rec.Bundle), filepath.Join(r.outbox, BundleName(9))))
	if _, err := OpenCopyFile(r.outbox, BundleName(9)); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("a link under a bundle's name: %v", err)
	}
}

// A bundle is taken into a copy of an outbox under the record that names
// it: it stands there under its name only when all of it came and it is
// what the record describes, by its SHA-256, its size and its header. A
// taking that stopped is gone on with from where it stopped; what came
// whole and is not the record's bundle is removed.
func TestTakeBundle_IsKeptOnlyAsItsRecordDescribesIt(t *testing.T) {
	r, rec, bundle := sealedOutbox(t)
	half := len(bundle) / 2
	part := func(dir string) string { return filepath.Join(dir, partName(rec)) }
	holds := func(dir string) bool {
		_, err := checkBundle(dir, rec)
		return err == nil
	}

	// All of it, in two pieces.
	copyDir := t.TempDir()
	if BundleStands(copyDir, rec) {
		t.Fatal("a bundle stands in an empty copy")
	}
	p, err := TakeBundle(copyDir, rec)
	must(t, err)
	if p.Have() != 0 {
		t.Fatalf("a taking that begins has %d bytes", p.Have())
	}
	for _, piece := range [][]byte{bundle[:half], bundle[half:]} {
		if n, err := p.ReadFrom(bytes.NewReader(piece)); err != nil || n != int64(len(piece)) {
			t.Fatalf("taking a piece: %d, %v", n, err)
		}
	}
	if p.Have() != int64(len(bundle)) || holds(copyDir) || BundleStands(copyDir, rec) {
		t.Fatalf("before it is kept: %d bytes came; the copy holds the bundle: %v", p.Have(), holds(copyDir))
	}
	must(t, p.Keep())
	got, err := os.ReadFile(filepath.Join(copyDir, rec.Bundle))
	must(t, err)
	if !bytes.Equal(got, bundle) || !holds(copyDir) || !BundleStands(copyDir, rec) {
		t.Fatalf("the bundle as it was kept: %d bytes, held %v", len(got), holds(copyDir))
	}
	if _, err := os.Lstat(part(copyDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("what came of the bundle is still beside it: %v", err)
	}
	if _, err := TakeBundle(copyDir, rec); !errors.Is(err, ErrBundleHeld) {
		t.Errorf("taking a bundle the copy holds: %v", err)
	}

	// A taking that stopped is gone on with; one that is short is not kept.
	copyDir = t.TempDir()
	p, err = TakeBundle(copyDir, rec)
	must(t, err)
	_, err = p.ReadFrom(bytes.NewReader(bundle[:half]))
	must(t, err)
	must(t, p.Close())
	p, err = TakeBundle(copyDir, rec)
	must(t, err)
	if p.Have() != int64(half) {
		t.Fatalf("a taking gone on with has %d bytes, want %d", p.Have(), half)
	}
	if err := p.Keep(); err == nil || !strings.Contains(err.Error(), "of the") || holds(copyDir) || BundleStands(copyDir, rec) {
		t.Fatalf("a bundle half of which came: %v; held %v", err, holds(copyDir))
	}
	p, err = TakeBundle(copyDir, rec)
	must(t, err)
	if p.Have() != int64(half) {
		t.Fatalf("after a keeping that was short the taking has %d bytes, want %d", p.Have(), half)
	}
	_, err = p.ReadFrom(bytes.NewReader(bundle[half:]))
	must(t, err)
	must(t, p.Keep())
	if !holds(copyDir) {
		t.Fatal("the bundle taken in two takings is not held")
	}
	// No more is taken than the record says the bundle is: of what comes a
	// byte longer, the bundle's bytes are taken and the rest is an error.
	copyDir = t.TempDir()
	p, err = TakeBundle(copyDir, rec)
	must(t, err)
	if n, err := p.ReadFrom(bytes.NewReader(append(append([]byte(nil), bundle...), 0))); err == nil || n != int64(len(bundle)) || !strings.Contains(err.Error(), "comes longer than") || p.Have() != int64(len(bundle)) {
		t.Fatalf("a bundle that comes a byte longer: %d, %v; %d bytes had", n, err, p.Have())
	}
	must(t, p.Close())
	if info, err := os.Lstat(part(copyDir)); err != nil || info.Size() != int64(len(bundle)) {
		t.Fatalf("what came of a bundle that comes a byte longer: %v", err)
	}
	// A reader that fails gives what it gave, and its error.
	copyDir = t.TempDir()
	p, err = TakeBundle(copyDir, rec)
	must(t, err)
	if n, err := p.ReadFrom(io.MultiReader(bytes.NewReader(bundle[:half]), failing{})); err == nil || !strings.Contains(err.Error(), "the line fell") || n != int64(half) || p.Have() != int64(half) {
		t.Fatalf("a bundle whose source failed half way: %d, %v; %d bytes had", n, err, p.Have())
	}
	must(t, p.Close())
	// A taking that stopped when all had come is gone on with at its end.
	copyDir = t.TempDir()
	p, err = TakeBundle(copyDir, rec)
	must(t, err)
	_, err = p.ReadFrom(bytes.NewReader(bundle))
	must(t, err)
	must(t, p.Close())
	p, err = TakeBundle(copyDir, rec)
	must(t, err)
	if p.Have() != int64(len(bundle)) {
		t.Fatalf("a taking that stopped at its end has %d bytes, want %d", p.Have(), len(bundle))
	}
	must(t, p.Keep())
	if !holds(copyDir) {
		t.Fatal("the bundle kept by the taking after the one it came in is not held")
	}
	// The bundle's own bytes under a record that describes another
	// header: the digest is the record's, and the bundle is not its.
	other := rec
	other.PayloadSHA256 = strings.Repeat("0", 64)
	copyDir = t.TempDir()
	p, err = TakeBundle(copyDir, other)
	must(t, err)
	_, err = p.ReadFrom(bytes.NewReader(bundle))
	must(t, err)
	if err := p.Keep(); err == nil || !strings.Contains(err.Error(), "header is not the one its record describes") || BundleStands(copyDir, rec) {
		t.Fatalf("a bundle whose header is not the record's: %v", err)
	}
	if _, err := os.Lstat(part(copyDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("what came of it stays beside the outbox's files: %v", err)
	}

	// What came whole and is not the record's bundle.
	for name, wrong := range map[string][]byte{
		"a byte of its body changed":   func() []byte { b := append([]byte(nil), bundle...); b[len(b)-1] ^= 1; return b }(),
		"a byte of its header changed": func() []byte { b := append([]byte(nil), bundle...); b[12] ^= 1; return b }(),
		"what is no bundle":            bytes.Repeat([]byte{0x2a}, len(bundle)),
	} {
		copyDir = t.TempDir()
		p, err = TakeBundle(copyDir, rec)
		must(t, err)
		_, err = p.ReadFrom(bytes.NewReader(wrong))
		must(t, err)
		if err := p.Keep(); err == nil || holds(copyDir) || BundleStands(copyDir, rec) {
			t.Errorf("%s: kept: %v", name, err)
		}
		if _, err := os.Lstat(part(copyDir)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: what came stays beside the outbox's files: %v", name, err)
		}
		if p, err = TakeBundle(copyDir, rec); err != nil || p.Have() != 0 {
			t.Errorf("%s: the next taking begins with %d bytes, %v", name, p.Have(), err)
		}
		must(t, p.Close())
	}

	// What stands in the copy before the taking: more than the bundle is,
	// under the name of what came; and under the bundle's name, a file
	// that is not the bundle the record describes.
	copyDir = t.TempDir()
	must(t, os.WriteFile(part(copyDir), bytes.Repeat([]byte{1}, len(bundle)+1), 0o600))
	must(t, os.WriteFile(filepath.Join(copyDir, rec.Bundle), bytes.Repeat([]byte{2}, len(bundle)), 0o600))
	if holds(copyDir) || !BundleStands(copyDir, rec) {
		t.Fatal("a file of the bundle's size under its name: held by its record, or not standing")
	}
	p, err = TakeBundle(copyDir, rec)
	must(t, err)
	if p.Have() != 0 {
		t.Fatalf("a taking over more bytes than the bundle is begins with %d", p.Have())
	}
	_, err = p.ReadFrom(bytes.NewReader(bundle))
	must(t, err)
	must(t, p.Keep())
	if got, err := os.ReadFile(filepath.Join(copyDir, rec.Bundle)); err != nil || !bytes.Equal(got, bundle) || !holds(copyDir) {
		t.Fatalf("the bundle in the place of a file that was not it: %v, held %v", err, holds(copyDir))
	}

	// What stands under the bundle's name and is not looked at as it: a
	// file of another size, a directory.
	copyDir = t.TempDir()
	must(t, os.WriteFile(filepath.Join(copyDir, rec.Bundle), bundle[:half], 0o600))
	if BundleStands(copyDir, rec) {
		t.Error("half a bundle under its name stands for it")
	}
	copyDir = t.TempDir()
	must(t, os.Mkdir(filepath.Join(copyDir, rec.Bundle), 0o700))
	if BundleStands(copyDir, rec) {
		t.Error("a directory under a bundle's name stands for it")
	}
	// A link is as long as the path it names: one that is as long as a
	// bundle stands for no bundle.
	short := rec
	short.BundleBytes = 100
	copyDir = t.TempDir()
	must(t, os.Symlink(strings.Repeat("a", 100), filepath.Join(copyDir, rec.Bundle)))
	if info, err := os.Lstat(filepath.Join(copyDir, rec.Bundle)); err != nil || info.Size() != short.BundleBytes {
		t.Fatalf("the link is %d bytes long, %v; the bundle is said to be %d", info.Size(), err, short.BundleBytes)
	}
	if BundleStands(copyDir, short) {
		t.Error("a link as long as the bundle stands for it")
	}

	// A record that names no bundle of an outbox names none to take.
	for name, change := range map[string]func(*SealRecord){
		"a path":         func(r *SealRecord) { r.Bundle = "../" + r.Bundle },
		"another name":   func(r *SealRecord) { r.Bundle = "weights.bin" },
		"no size":        func(r *SealRecord) { r.BundleBytes = 0 },
		"a size below 0": func(r *SealRecord) { r.BundleBytes = -1 },
	} {
		bad := rec
		change(&bad)
		dir := t.TempDir()
		if _, err := TakeBundle(dir, bad); err == nil || !strings.Contains(err.Error(), "names no bundle to take") {
			t.Errorf("a record that names %s: %v", name, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("a record that names %s leaves %d files in the copy", name, len(entries))
		}
	}
	if bad := rec; true {
		bad.Bundle = "../" + rec.Bundle
		if BundleStands(filepath.Join(r.outbox, "x"), bad) {
			t.Error("a bundle named by a path stands")
		}
	}
	// The outbox the bundle was sealed in holds it: there is nothing to
	// take into it.
	if _, err := TakeBundle(r.outbox, rec); !errors.Is(err, ErrBundleHeld) {
		t.Errorf("taking a bundle into the outbox it was sealed in: %v", err)
	}
}

// failing is a source that fails.
type failing struct{}

func (failing) Read([]byte) (int, error) { return 0, errors.New("the line fell") }
