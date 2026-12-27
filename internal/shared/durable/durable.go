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
)

// Replace puts data in the file at path, with that mode, whole or not at
// all. Once it has returned nil the file is on the disk, not in the
// operating system's memory alone, and so is its name.
func Replace(path string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".replace-*")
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
// name, and the name is once Keep has returned nil. Where it returns an error
// the name may be the new file's all the same, for as long as there is no
// power cut; what is left under the temporary name is the caller's to remove.
func Keep(f *os.File, path string) error {
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	return errors.Join(os.Rename(f.Name(), path), syncDir(filepath.Dir(path)))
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
