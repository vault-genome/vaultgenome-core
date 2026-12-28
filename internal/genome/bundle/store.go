// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package bundle

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Errors of Store, for a caller that answers over a protocol.
var (
	ErrStoreTooLarge  = errors.New("bundle: larger than the bound")
	ErrStoreEmpty     = errors.New("bundle: empty")
	ErrStoreNotBundle = errors.New("bundle: not a v3 genome bundle")
	ErrStoreKeyTaken  = errors.New("bundle: another bundle for the same key is already stored")
	// ErrStoreCut is of who sends the bundle, and no fault of where it was to go.
	ErrStoreCut = errors.New("bundle: it did not arrive whole")
)

// arriving is a bundle on its way, with what cut it off before its end:
// whatever io.Copy takes for more than the end.
type arriving struct {
	io.Reader
	cut error
}

func (a *arriving) Read(p []byte) (int, error) {
	n, err := a.Reader.Read(p)
	if err != io.EOF {
		a.cut = err
	}
	return n, err
}

// KeyTakenError is ErrStoreKeyTaken with the key and the bundle already
// stored for it.
type KeyTakenError struct {
	KeyID    string
	Existing string // the stored bundle's file name
}

func (e *KeyTakenError) Error() string {
	return fmt.Sprintf("%v: key %s, %s", ErrStoreKeyTaken, e.KeyID, e.Existing)
}

// Is makes errors.Is(err, ErrStoreKeyTaken) hold.
func (e *KeyTakenError) Is(target error) bool { return target == ErrStoreKeyTaken }

// Stored is what Store did with a sealed bundle.
type Stored struct {
	Path        string
	KeyID       string
	SHA256      string // hex, of the bundle's bytes
	Bytes       int64
	AlreadyHere bool // the same bytes were stored before; nothing new written
}

// Store takes a sealed bundle from r into dir (ADR 0036): the way a bundle
// reaches a destination that has no disk anyone else can write, such as a
// Nitro enclave. A sealed bundle is ciphertext without its key; storing it
// exports nothing. At most max bytes are read; they are staged beside the
// other bundles under a name a scan for *.genome ignores, refused unless
// the header is a v3 bundle's, and stored as <sha256>.genome by a rename,
// so no reader ever sees a half-written bundle. A second bundle for a key
// that already has one is refused: one key, one bundle, so a receipt's
// digest names the only candidate. The same bytes again are AlreadyHere.
// Store is Stage and then Commit; callers serialise the Commits of one
// directory, and Stage needs no such order.
func Store(dir string, r io.Reader, max int64) (Stored, error) {
	staged, err := Stage(dir, r, max)
	if err != nil {
		return Stored{}, err
	}
	return staged.Commit()
}

// Staged is a bundle read and staged beside the bundles of a directory,
// its header a v3 bundle's: what Commit stores, or removes.
type Staged struct {
	dir, path string
	out       Stored
}

// Stage reads a sealed bundle from r, at most max bytes, into a file
// beside the bundles of dir that a scan for *.genome ignores, and holds
// its header to a v3 bundle's. Reading it takes as long as r takes; it
// orders nothing and needs no lock, so one upload that comes slowly keeps
// no other from being stored (finding A8-6). What fails leaves nothing
// staged.
func Stage(dir string, r io.Reader, max int64) (Staged, error) {
	if max <= 0 {
		return Staged{}, fmt.Errorf("bundle: store bound %d must be positive", max)
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return Staged{}, fmt.Errorf("bundle: stage: %w", err)
	}
	staged, kept := tmp.Name(), false
	defer func() {
		if !kept {
			_ = os.Remove(staged)
		}
	}()
	h, from := sha256.New(), &arriving{Reader: io.LimitReader(r, max+1)}
	n, err := io.Copy(io.MultiWriter(tmp, h), from)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	switch {
	case from.cut != nil:
		return Staged{}, fmt.Errorf("%w: %w", ErrStoreCut, from.cut)
	case err != nil:
		return Staged{}, fmt.Errorf("bundle: receive: %w", err)
	case n > max:
		return Staged{}, fmt.Errorf("%w: more than %d bytes", ErrStoreTooLarge, max)
	case n == 0:
		return Staged{}, ErrStoreEmpty
	}
	kid, err := storedKeyID(staged)
	switch {
	case err != nil:
		return Staged{}, fmt.Errorf("bundle: stage: %w", err)
	case kid == "":
		return Staged{}, ErrStoreNotBundle
	}
	out := Stored{KeyID: kid, SHA256: hex.EncodeToString(h.Sum(nil)), Bytes: n}
	out.Path = filepath.Join(dir, out.SHA256+".genome")
	kept = true
	return Staged{dir: dir, path: staged, out: out}, nil
}

// Commit stores what was staged as <sha256>.genome: once for its bytes —
// the same bytes again are AlreadyHere —, and refused while another bundle
// of its key is stored, or one that cannot be read, which may be of its key.
// Callers serialise the Commits of one directory:
// the look for another bundle of the key and the rename are one step. The
// staged file is gone after Commit, stored or not.
func (s Staged) Commit() (Stored, error) {
	stored := false
	defer func() {
		if !stored {
			_ = os.Remove(s.path)
		}
	}()
	out := s.out
	if _, err := os.Stat(out.Path); err == nil {
		out.AlreadyHere = true
		return out, nil
	}
	kept, err := os.ReadDir(s.dir)
	if err != nil {
		return Stored{}, fmt.Errorf("bundle: store: %w", err)
	}
	switch existing, err := ofTheKey(s.dir, kept, out.KeyID); {
	case err != nil:
		return Stored{}, err
	case existing != "":
		return Stored{}, &KeyTakenError{KeyID: out.KeyID, Existing: existing}
	}
	if err := os.Rename(s.path, out.Path); err != nil {
		return Stored{}, fmt.Errorf("bundle: store: %w", err)
	}
	stored = true
	return out, nil
}

// ofTheKey is the name of the bundle of that key among what dir was listed to
// hold, or "". One that cannot be read may be of it: that is an error.
func ofTheKey(dir string, kept []os.DirEntry, keyID string) (string, error) {
	for _, e := range kept {
		if !strings.HasSuffix(e.Name(), ".genome") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		info, err := os.Stat(path)
		if err == nil && !info.Mode().IsRegular() {
			continue
		}
		kid := ""
		if err == nil {
			kid, err = storedKeyID(path)
		}
		switch {
		case errors.Is(err, fs.ErrNotExist) && e.Type()&fs.ModeSymlink == 0:
			// It has gone since: no link that leads nowhere.
		case err != nil:
			return "", fmt.Errorf("bundle: one that is stored cannot be read, and may be of the same key: %w", err)
		case kid == keyID:
			return e.Name(), nil
		}
	}
	return "", nil
}

// storedKeyID is the key ID a v3 bundle's header names, or "" for what is no
// such bundle. Of what cannot be read nobody knows what it is: that is an
// error.
func storedKeyID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	br, err := NewReader(bufio.NewReader(f))
	var failed *fs.PathError
	switch {
	case errors.As(err, &failed):
		return "", err
	case err != nil:
		return "", nil
	}
	return br.Header.KeyID, nil
}
