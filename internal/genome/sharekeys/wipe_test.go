// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sharekeys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// errStopped is the machine stopping: a destruction that meets it goes no
// further.
var errStopped = errors.New("the machine stopped here")

// stopAt runs act with every destruction in it stopped at its n-th step,
// counted from 0 across them all — with n < 0, not stopped —, and returns
// the steps it saw: the file each was of, and the step.
func stopAt(n int, act func()) []string {
	var steps []string
	wipeStep = func(path, step string) error {
		steps = append(steps, filepath.Base(path)+" "+step)
		if len(steps)-1 == n {
			return errStopped
		}
		return nil
	}
	defer func() { wipeStep = nil }()
	act()
	return steps
}

// secretOf is a run of the sealed private half in a file of a secret, as
// the file holds it: no record of the store holds it, nor any other file.
func secretOf(t *testing.T, raw []byte) []byte {
	t.Helper()
	var f struct {
		Sealed string `json:"sealed"`
	}
	must(t, json.Unmarshal(raw, &f))
	if len(f.Sealed) < 64 {
		t.Fatalf("a sealed secret of %d characters", len(f.Sealed))
	}
	mid := len(f.Sealed) / 2
	return []byte(f.Sealed[mid-24 : mid+24])
}

// holding names the files of the directories that hold secret.
func holding(t *testing.T, secret []byte, dirs ...string) []string {
	t.Helper()
	var out []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		must(t, err)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			must(t, err)
			if bytes.Contains(raw, secret) {
				out = append(out, e.Name())
			}
		}
	}
	return out
}

// A destruction stopped at any of its steps is finished when the store is
// next opened: the key gives nothing, none of its private half is left in
// any file, and the standing key's place holds its record. The steps are
// those a destruction that is not stopped takes. And a file moved out of
// its name to be destroyed, whatever it holds, is finished at the next
// open — in the keys' directory, and beside the standing key (finding
// A9-6).
func TestADestructionStoppedAtAnyStepIsFinished(t *testing.T) {
	at := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)
	for _, which := range []string{"key 1", "the standing key"} {
		t.Run(which, func(t *testing.T) {
			setUp := func() (*host, *Store, Key, string) {
				h := newHost(t)
				s := h.open()
				k1, err := s.Make(h.suite)
				must(t, err)
				if which == "key 1" {
					return h, s, k1, filepath.Join(h.dir, keyFile(k1.Seq))
				}
				return h, s, s.Standing(), h.standing
			}
			_, s, k, _ := setUp()
			steps := stopAt(-1, func() { must(t, s.Destroy(k.Tag, at)) })
			if len(steps) == 0 {
				t.Fatal("a destruction that took no step")
			}
			t.Logf("the steps of a destruction: %q", steps)
			for n, step := range steps {
				h, s, k, path := setUp()
				raw, err := os.ReadFile(path)
				must(t, err)
				secret := secretOf(t, raw)
				stopAt(n, func() {
					if err := s.Destroy(k.Tag, at); !errors.Is(err, errStopped) {
						t.Fatalf("stopped at %s: %v", step, err)
					}
				})
				if _, err := s.Private(k.Tag); !errors.Is(err, ErrDestroyed) {
					t.Fatalf("stopped at %s, the key: %v", step, err)
				}
				again, err := Open(h.dir, h.sealing, h.standing)
				if err != nil {
					t.Fatalf("stopped at %s, the next start: %v", step, err)
				}
				if _, err := again.Private(k.Tag); !errors.Is(err, ErrDestroyed) {
					t.Fatalf("stopped at %s, the key after the start: %v", step, err)
				}
				if left := holding(t, secret, h.dir, filepath.Dir(h.standing)); len(left) > 0 {
					t.Fatalf("stopped at %s: its private half is left in %v after the start", step, left)
				}
				if k.Seq == 0 {
					if raw, err := os.ReadFile(h.standing); err != nil || !IsDestroyed(raw) {
						t.Fatalf("stopped at %s, the standing key's place after the start: %v", step, err)
					}
				}
			}
		})
	}

	h := newHost(t)
	s := h.open()
	k1, err := s.Make(h.suite)
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(h.dir, keyFile(k1.Seq)))
	must(t, err)
	standing, err := os.ReadFile(h.standing)
	must(t, err)
	must(t, os.WriteFile(moved(filepath.Join(h.dir, keyFile(9))), raw, 0o600))
	must(t, os.WriteFile(moved(filepath.Join(h.dir, "anything")), []byte("{}"), 0o600))
	must(t, os.WriteFile(moved(h.standing), standing, 0o600))
	again := h.open()
	if left := holding(t, secretOf(t, raw), h.dir); len(left) != 1 || left[0] != keyFile(k1.Seq) {
		t.Fatalf("key 1's private half after a start: in %v", left)
	}
	if left := holding(t, secretOf(t, standing), filepath.Dir(h.standing)); len(left) != 1 || left[0] != filepath.Base(h.standing) {
		t.Fatalf("the standing key's private half after a start: in %v", left)
	}
	if _, err := os.Lstat(moved(filepath.Join(h.dir, "anything"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file moved to be destroyed is left after a start: %v", err)
	}
	h.opens(again, k1)
	h.opens(again, again.Standing())
}

// While the directory cannot be synced — the record of a destruction may
// then not outlive a crash —, a destruction overwrites none of the key's
// bytes: they would be gone with their record, and the next start would
// meet what it cannot read. The key gives nothing from the record on
// (finding A1-4); the next start finishes the destruction (finding A9-6).
func TestNothingOfAKeyIsOverwrittenBeforeItsRecordIsOnTheDisk(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a directory the mode says no one may")
	}
	at := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)
	for _, which := range []string{"key 1", "the standing key"} {
		t.Run(which, func(t *testing.T) {
			h := newHost(t)
			s := h.open()
			k, err := s.Make(h.suite)
			must(t, err)
			path, dir := filepath.Join(h.dir, keyFile(k.Seq)), h.dir
			if which == "the standing key" {
				k, path, dir = s.Standing(), h.standing, filepath.Dir(h.standing)
			}
			raw, err := os.ReadFile(path)
			must(t, err)
			secret := secretOf(t, raw)
			must(t, os.Chmod(dir, 0o300))
			err = s.Destroy(k.Tag, at)
			must(t, os.Chmod(dir, 0o700))
			refused(t, err, fmt.Sprintf("destroy key %d", k.Seq))
			if _, err := s.Private(k.Tag); !errors.Is(err, ErrDestroyed) {
				t.Fatalf("its record in its place: %v", err)
			}
			left := holding(t, secret, h.dir, filepath.Dir(h.standing))
			if len(left) != 1 {
				t.Fatalf("its directory not synced: its private half is in %v — a destruction overwrote it before its record was on the disk", left)
			}
			if kept, err := os.ReadFile(filepath.Join(dir, left[0])); err != nil || !bytes.Equal(kept, raw) {
				t.Fatalf("its directory not synced: its file is not as it was: %v", err)
			}
			again := h.open()
			if _, err := again.Private(k.Tag); !errors.Is(err, ErrDestroyed) {
				t.Fatalf("after the start: %v", err)
			}
			if left := holding(t, secret, h.dir, filepath.Dir(h.standing)); len(left) > 0 {
				t.Fatalf("after the start: its private half is in %v", left)
			}
		})
	}
}

// A destruction overwrites a key's bytes; it does not only unlink them.
// Another name of the file finds zeros: the standing key's record is not
// renamed over its file, and a file moved onto a file of the same name
// that was moved to be destroyed before would leave that one's bytes the
// same way (finding A9-6).
func TestADestructionOverwritesTheKeysBytes(t *testing.T) {
	at := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)
	zeros := func(path string) bool {
		raw, err := os.ReadFile(path)
		must(t, err)
		return len(raw) > 0 && bytes.Count(raw, []byte{0}) == len(raw)
	}
	h := newHost(t)
	s := h.open()
	k1, err := s.Make(h.suite)
	must(t, err)
	other := filepath.Join(h.dir, "..", "another-name-of-the-standing-key")
	must(t, os.Link(h.standing, other))
	must(t, s.Destroy(s.Standing().Tag, at))
	if !zeros(other) {
		t.Fatal("the standing key's bytes are left under another name of its file: nothing overwrote them")
	}

	keyPath := filepath.Join(h.dir, keyFile(k1.Seq))
	raw, err := os.ReadFile(keyPath)
	must(t, err)
	must(t, os.WriteFile(moved(keyPath), raw, 0o600))
	before := filepath.Join(h.dir, "..", "another-name-of-a-file-moved-before")
	must(t, os.Link(moved(keyPath), before))
	must(t, s.Destroy(k1.Tag, at))
	if !zeros(before) {
		t.Fatal("a file moved to be destroyed before is unlinked with its bytes left")
	}
}
