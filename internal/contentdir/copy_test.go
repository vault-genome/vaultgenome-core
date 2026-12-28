// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package contentdir

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// tree is a directory of a few files, one of them in a subdirectory and
// one of several megabytes, beside a symlink no capture takes.
func tree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	big := bytes.Repeat([]byte("weights "), 512<<10) // 4 MiB
	for name, body := range map[string][]byte{
		"adapter.safetensors":   big,
		"genome.json":           []byte(`{"step":7}`),
		"tokenizer/vocab.json":  []byte(`{"a":1}`),
		"tokenizer/merges.txt":  []byte("a b\n"),
		"checkpoints/empty.bin": nil,
	} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "genome.json"), filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A copy puts the tree in a directory of its own as a capture of it
// describes it, streamed: the snapshot is the capture's, every file is
// there with its bytes, and a capture of the copy is the same payload — a
// bundle sealed of either carries one digest. What a capture does not
// take, the copy does not have.
func TestCopy_PutsTheTreeAsACaptureDescribesIt(t *testing.T) {
	src := tree(t)
	dst := filepath.Join(t.TempDir(), "model")
	snap, err := Copy(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	want, _, err := CapturePayload(src)
	if err != nil {
		t.Fatal(err)
	}
	if snap.PayloadSHA256 != want.PayloadSHA256 || snap.TotalBytes != want.TotalBytes || len(snap.Components) != len(want.Components) {
		t.Fatalf("the copy's snapshot %+v; a capture of the tree %+v", snap, want)
	}
	for _, c := range want.Components {
		a, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(c.Path)))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(c.Path)))
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("%s in the copy: %v", c.Path, err)
		}
	}
	again, _, err := CapturePayload(dst)
	if err != nil || again.PayloadSHA256 != want.PayloadSHA256 {
		t.Fatalf("a capture of the copy is %s, of the tree %s: %v", again.PayloadSHA256, want.PayloadSHA256, err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "link.json")); !os.IsNotExist(err) {
		t.Fatalf("the copy has what a capture does not take: %v", err)
	}
}

// A copy goes into a directory that is not there; a tree that is not there,
// or holds no file, is no copy.
func TestCopy_RefusesWhatIsThereAndWhatIsNot(t *testing.T) {
	src := tree(t)
	there := t.TempDir()
	if err := os.WriteFile(filepath.Join(there, "kept"), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dst := range map[string]string{"a directory": there, "a file": file} {
		if _, err := Copy(src, dst); err == nil || !strings.Contains(err.Error(), "it is there already") {
			t.Errorf("a copy over %s: %v", name, err)
		}
	}
	if kept, err := os.ReadFile(filepath.Join(there, "kept")); err != nil || string(kept) != "kept" {
		t.Fatalf("what was there: %q, %v", kept, err)
	}
	if entries, err := os.ReadDir(there); err != nil || len(entries) != 1 {
		t.Fatalf("a copy refused wrote into the directory: %v, %v", entries, err)
	}
	long := filepath.Join(t.TempDir(), strings.Repeat("a", 300)) // a name too long to be looked for
	if _, err := Copy(src, long); err == nil || !strings.Contains(err.Error(), "cannot be told: lstat ") {
		t.Errorf("a copy to where it cannot look: %v", err)
	}
	empty := t.TempDir()
	for name, from := range map[string]string{"no tree": filepath.Join(t.TempDir(), "absent"), "an empty tree": empty} {
		if _, err := Copy(from, filepath.Join(t.TempDir(), "model")); err == nil {
			t.Errorf("a copy of %s", name)
		}
	}
	// A destination it cannot write to: the capture ends with it.
	if os.Getuid() != 0 {
		locked := t.TempDir()
		if err := os.Chmod(locked, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		if _, err := Copy(src, filepath.Join(locked, "model")); err == nil {
			t.Fatal("a copy into a directory it cannot write")
		}
	}
}

// Source is a directory as a sentinel watches it: its kind is a
// directory's, its reference the directory, its fingerprint Fingerprint's,
// and what it captures the payload a seal of it carries, with the
// snapshot that describes it.
func TestSource_IsTheDirectoryAsTheSentinelWatchesIt(t *testing.T) {
	var _ sentinel.Source = Source{}
	dir := tree(t)
	src := Source{Dir: dir}
	if src.Kind() != bundle.ContentDir || src.Ref() != dir {
		t.Fatalf("kind %q, ref %q", src.Kind(), src.Ref())
	}
	fp, err := src.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := Fingerprint(dir); fp != want {
		t.Fatalf("fingerprint %s, want %s", fp, want)
	}
	var payload bytes.Buffer
	raw, n, err := src.Capture()(&payload)
	if err != nil {
		t.Fatal(err)
	}
	want, wantPayload, err := CapturePayload(dir)
	if err != nil {
		t.Fatal(err)
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.PayloadSHA256 != want.PayloadSHA256 || snap.SourceDir != want.SourceDir || len(snap.Components) != len(want.Components) ||
		n != int64(len(wantPayload)) || !bytes.Equal(payload.Bytes(), wantPayload) {
		t.Fatalf("the capture: %+v (%d bytes); want %+v (%d bytes)", snap, n, want, len(wantPayload))
	}
	if _, _, err := (Source{Dir: filepath.Join(dir, "absent")}).Capture()(&payload); err == nil {
		t.Fatal("a capture of a directory that is not there")
	}
}
