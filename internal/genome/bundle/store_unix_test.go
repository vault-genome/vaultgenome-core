// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package bundle

import (
	"bytes"
	"io/fs"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// What was staged and does not open again is not told as no bundle: whoever
// sent a good one would look for a fault in it.
func TestStage_WhatDoesNotOpenAgainIsNotCalledNoBundle(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files whatever their mode")
	}
	blob, _, err := SealBytes(Header{ContentKind: ContentDir, ContentRef: "store-test"}, []byte("a sealed payload"))
	require.NoError(t, err)
	dir := t.TempDir()
	was := syscall.Umask(0o777) // of the whole process: this test runs beside no other
	defer syscall.Umask(was)
	_, err = Stage(dir, bytes.NewReader(blob), 1<<20)
	require.ErrorIs(t, err, fs.ErrPermission)
	require.NotErrorIs(t, err, ErrStoreNotBundle)
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, left)
}
