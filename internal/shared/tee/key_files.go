// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// KeyFile is one of a daemon's key files: the setting that names it, under
// which it is sealed, its path, and the length of the bare key in bytes, or 0
// where any will do (a PEM key, a token).
type KeyFile struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Len  int    `json:"-"`
}

// KeyFileSeal seals key files to one host, or to one image, and says of a
// sealed file whether it is that one's, under the name given.
type KeyFileSeal struct {
	Seal  func(plain []byte, name string) ([]byte, error)
	Holds func(sealed []byte, name string) error
}

// SealOfHost is the seal of the host whose sealer it is: a sealed file is held
// to it by being opened.
func SealOfHost(sealer Sealer, kind SealerKind, provider Provider, measurement Measurement) KeyFileSeal {
	return KeyFileSeal{
		Seal: func(plain []byte, name string) ([]byte, error) {
			return SealSecretWith(plain, sealer, kind, provider, measurement, name)
		},
		Holds: func(sealed []byte, name string) error {
			plain, err := OpenSecretWith(sealed, sealer, kind, provider, name)
			zeroize(plain)
			return err
		},
	}
}

// SealKeyFiles seals a daemon's key files where they lie, so that the daemon
// reads them by the same paths and no bare key is left on the disk (ADR 0023).
// It returns those it sealed and those it found sealed. Where a path is a link,
// the file it leads to is sealed. All files are looked at before the first is
// sealed: none is, when one is missing, is not what its setting wants, or is
// named by two settings. A sealed file opens for one setting alone, and the
// other's key would be gone. The paths are read under root where it is given:
// an enclave's files, staged outside it. Each is written by replace, whole or
// not at all (durable.Replace).
func SealKeyFiles(files []KeyFile, root string, s KeyFileSeal, replace func(path string, data []byte, mode fs.FileMode) error) (sealed, already []KeyFile, err error) {
	type bare struct {
		KeyFile
		path string // as it is read here
		at   string // the file itself, links followed
		key  []byte
	}
	var todo []bare
	defer func() {
		for _, b := range todo {
			zeroize(b.key)
		}
	}()
	names := map[string]string{}
	for _, f := range files {
		path := filepath.Join(root, f.Path)
		at, raw, err := readKeyFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("read %s (%q): %w", f.Name, path, err)
		}
		if other, taken := names[at]; taken {
			zeroize(raw)
			return nil, nil, fmt.Errorf("%s and %s name one file (%q), and a sealed file opens for one setting alone: give each a copy of its own", other, f.Name, path)
		}
		names[at] = f.Name
		if IsSealedSecret(raw) {
			if err := s.Holds(raw, f.Name); err != nil {
				return nil, nil, fmt.Errorf("%s (%q) is sealed already, and does not serve here: %w", f.Name, path, err)
			}
			already = append(already, f)
			continue
		}
		todo = append(todo, bare{f, path, at, raw})
		switch {
		case len(raw) == 0:
			return nil, nil, fmt.Errorf("%s (%q) is empty", f.Name, path)
		case f.Len > 0 && len(raw) != f.Len:
			return nil, nil, fmt.Errorf("%s (%q) must be exactly %d bytes (got %d)", f.Name, path, f.Len, len(raw))
		}
	}
	sealed = []KeyFile{}
	for _, b := range todo {
		out, err := s.Seal(b.key, b.Name)
		if err == nil {
			err = s.Holds(out, b.Name) // before the bare key is gone
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", b.Name, err)
		}
		if err := replace(b.at, out, 0o600); err != nil {
			return nil, nil, fmt.Errorf("write %s (%q): %w", b.Name, b.path, err)
		}
		sealed = append(sealed, b.KeyFile)
	}
	return sealed, already, nil
}

// readKeyFile returns where the file at path itself lies, links followed, and
// what it holds.
func readKeyFile(path string) (at string, raw []byte, err error) {
	at, err = filepath.Abs(path)
	if err != nil {
		return "", nil, err
	}
	at, err = filepath.EvalSymlinks(at)
	if err != nil {
		return "", nil, err
	}
	raw, err = os.ReadFile(at)
	return at, raw, err
}
