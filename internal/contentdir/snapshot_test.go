// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package contentdir

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeTree creates files (relative path → contents) under a new dir.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

var sample = map[string]string{
	"adapter_config.json":         `{"r":8,"alpha":16}`,
	"adapters.safetensors":        strings.Repeat("\x00\x01\x02weights", 512),
	"tokenizer/tokenizer.json":    `{"vocab":{}}`,
	"tokenizer/special/eos.txt":   "</s>",
	"checkpoints/step-100/opt.pt": strings.Repeat("o", 3000),
}

// The payload must not depend on where the directory lives, when its
// files were written, or their permission bits — only on content and
// relative paths — so the sealed address is reproducible across hosts.
func TestCapture_DeterministicAcrossPathsClocksAndModes(t *testing.T) {
	a := writeTree(t, sample)
	b := writeTree(t, sample)
	past := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := filepath.WalkDir(b, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if err := os.Chmod(p, 0o755); err != nil {
			return err
		}
		return os.Chtimes(p, past, past)
	}); err != nil {
		t.Fatal(err)
	}

	snapA, payloadA, err := CapturePayload(a)
	if err != nil {
		t.Fatal(err)
	}
	snapB, payloadB, err := CapturePayload(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payloadA, payloadB) || snapA.PayloadSHA256 != snapB.PayloadSHA256 {
		t.Fatalf("same content, different payload: %s vs %s", snapA.PayloadSHA256, snapB.PayloadSHA256)
	}
	_, again, err := CapturePayload(a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payloadA, again) {
		t.Fatal("capturing the same directory twice produced different payloads")
	}
	sum := sha256.Sum256(payloadA)
	if snapA.PayloadSHA256 != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("PayloadSHA256 %s does not hash the returned payload", snapA.PayloadSHA256)
	}
}

func TestCapture_ComponentsAreSortedWithCorrectDigests(t *testing.T) {
	src := writeTree(t, sample)
	snap, _, err := CapturePayload(src)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for i, c := range snap.Components {
		if i > 0 && snap.Components[i-1].Path >= c.Path {
			t.Fatalf("components not strictly sorted at %d: %q then %q", i, snap.Components[i-1].Path, c.Path)
		}
		body, ok := sample[c.Path]
		if !ok {
			t.Fatalf("unexpected component %q", c.Path)
		}
		sum := sha256.Sum256([]byte(body))
		if c.Digest != "sha256:"+hex.EncodeToString(sum[:]) || c.Size != int64(len(body)) {
			t.Fatalf("component %s: digest %s size %d do not match its content", c.Path, c.Digest, c.Size)
		}
		total += c.Size
	}
	if len(snap.Components) != len(sample) || snap.TotalBytes != total {
		t.Fatalf("got %d components / %d bytes, want %d / %d", len(snap.Components), snap.TotalBytes, len(sample), total)
	}
	if snap.SourceDir != src {
		abs, _ := filepath.Abs(src)
		if snap.SourceDir != abs {
			t.Fatalf("SourceDir %q, want %q", snap.SourceDir, abs)
		}
	}
}

// Only regular files are captured: a symlink in the source — which could
// point anywhere on the host — is not followed and not recorded.
func TestCapture_IgnoresSymlinks(t *testing.T) {
	src := writeTree(t, map[string]string{"model.bin": "weights"})
	secret := writeTree(t, map[string]string{"secret.txt": "host secret"})
	if err := os.Symlink(filepath.Join(secret, "secret.txt"), filepath.Join(src, "link-to-file")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(secret, filepath.Join(src, "link-to-dir")); err != nil {
		t.Fatal(err)
	}
	snap, payload, err := CapturePayload(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Components) != 1 || snap.Components[0].Path != "model.bin" {
		t.Fatalf("components %+v, want only model.bin", snap.Components)
	}
	if bytes.Contains(payload, []byte("host secret")) {
		t.Fatal("payload contains data reached through a symlink")
	}
}

func TestCapture_RejectsUnusableSources(t *testing.T) {
	file := filepath.Join(writeTree(t, map[string]string{"f": "x"}), "f")
	for name, src := range map[string]string{
		"empty directory": t.TempDir(),
		"regular file":    file,
		"missing path":    filepath.Join(t.TempDir(), "nope"),
	} {
		_, _, err := CapturePayload(src)
		if err == nil {
			t.Errorf("CapturePayload(%s) = nil error, want refusal", name)
		}
		if errors.Is(err, ErrNoFiles) != (name == "empty directory") {
			t.Errorf("CapturePayload(%s): that there is no file in it is said, or is not, by %v", name, err)
		}
		if _, n, err := Capture(src, io.Discard); n != 0 || err == nil {
			t.Errorf("Capture(%s): %d bytes, %v", name, n, err)
		}
	}
}
