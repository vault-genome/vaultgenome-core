// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package contentdir

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safetar"
)

// Source is a directory as a sentinel watches and seals it (the
// sentinel.Source of a content directory): its state is Capture's payload,
// its fingerprint Fingerprint's, its kind bundle.ContentDir. acpctl's
// sentinel and a fleet server's hand watch a directory through it alike.
type Source struct {
	Dir string
}

// Kind is the bundle's content kind: a directory.
func (s Source) Kind() string { return bundle.ContentDir }

// Ref is the directory.
func (s Source) Ref() string { return s.Dir }

// Fingerprint moves whenever the directory's content may have moved, and
// is cheap: a sentinel asks for it every tick.
func (s Source) Fingerprint() (string, error) { return Fingerprint(s.Dir) }

// Capture writes the directory's payload and gives its snapshot, as a
// bundle's envelope carries it.
func (s Source) Capture() bundle.Capture {
	return func(w io.Writer) (json.RawMessage, int64, error) {
		snap, n, err := Capture(s.Dir, w)
		if err != nil {
			return nil, 0, err
		}
		raw, err := json.Marshal(snap)
		return raw, n, err
	}
}

// Copy puts the content of srcDir in dstDir, which it makes and which must
// not be there: the payload a seal of srcDir would capture (Capture),
// extracted as a restore extracts one — confined to dstDir (safetar) —,
// streamed in bounded memory. The snapshot it returns describes exactly
// what was written; its PayloadSHA256 is the one a bundle sealed of srcDir
// carries. On an error dstDir may hold part of the content: the caller
// removes it.
func Copy(srcDir, dstDir string) (Snapshot, error) {
	switch _, err := os.Lstat(dstDir); {
	case err == nil:
		return Snapshot{}, fmt.Errorf("contentdir: copy to %s: it is there already", dstDir)
	case !errors.Is(err, fs.ErrNotExist):
		return Snapshot{}, fmt.Errorf("contentdir: copy: whether something is there already cannot be told: %w", err)
	}
	pr, pw := io.Pipe()
	var snap Snapshot
	captured := make(chan error, 1)
	go func() {
		var err error
		snap, _, err = Capture(srcDir, pw)
		_ = pw.CloseWithError(err)
		captured <- err
	}()
	_, err := safetar.ExtractReader(pr, dstDir)
	// The extraction has ended: whatever the capture writes from here on —
	// after an extraction that stopped, or after the tar's end — fails
	// with it, so that the capture ends and a copy of less than it wrote is
	// no copy.
	_ = pr.CloseWithError(err)
	if cerr := <-captured; err == nil {
		err = cerr
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("contentdir: copy to %s: %w", dstDir, err)
	}
	return snap, nil
}
