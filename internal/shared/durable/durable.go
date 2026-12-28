// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package durable has a file on the disk whole or not at all, so that a power
// cut leaves its name as it was or as it is to be: the keys the daemons seal
// to their chip, the people a console lets in, the operator's signed stop
// list, a sealed model that another server sent, what a person's console
// keeps on their computer. Who may import it is pinned by a test (doctrine
// invariant 07): it writes what it is given.
package durable

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// Unsynced is that a file has its name, and that the disk did not say that it
// keeps it: whoever opens the name has the new file, and a power cut may bring
// back what was there before. Why is what went wrong.
type Unsynced struct{ Why error }

func (e *Unsynced) Error() string {
	return "the file is in its place, and a power cut may undo that: " + e.Why.Error()
}
func (e *Unsynced) Unwrap() error { return e.Why }

// Replace puts data in the file at path, with that mode, whole or not at
// all. Once it has returned nil the file is on the disk, not in the
// operating system's memory alone, and so is its name. Where it returns an
// error that is no Unsynced, the name has what it had.
func Replace(path string, data []byte, mode fs.FileMode) (err error) {
	const temporary = ".replace-*"
	defer func() { err = shared_errors.Unnumbered(err, temporary) }()
	f, err := os.CreateTemp(filepath.Dir(path), temporary)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name()) // nothing has that name any more once Keep gave it the other
	}()
	_, err = f.Write(data)
	if err := errors.Join(err, f.Chmod(mode)); err != nil {
		return err
	}
	return Keep(f, path)
}

// Keep closes f, a file written whole under a temporary name, and gives it
// the name path, in the same directory. It is on the disk before it has the
// name, and the name is once Keep has returned nil. With Unsynced the name is
// the new file's all the same; with any other error it has what it had, and what
// is left under the temporary name is the caller's to remove.
func Keep(f *os.File, path string) error {
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return &Unsynced{err}
	}
	return nil
}

// syncDir has a rename in dir on the disk. Windows flushes no directory: a
// rename there is in the file system's own journal.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
