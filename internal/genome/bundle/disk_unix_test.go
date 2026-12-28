// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package bundle

import (
	"bytes"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// What the disk does not take is no fault of whoever sends it, and nothing of
// it stays.
func TestStage_WhatTheDiskDoesNotTake(t *testing.T) {
	dir := t.TempDir()
	blob, _, err := SealBytes(Header{ContentKind: ContentDir, ContentRef: "store-test"}, []byte("a sealed payload"))
	require.NoError(t, err)
	var was syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &was))
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 8, Max: was.Max}))
	_, err = Stage(dir, bytes.NewReader(blob), 1<<20)
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &was))
	require.ErrorIs(t, err, syscall.EFBIG)
	require.NotErrorIs(t, err, ErrStoreCut)
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, left)
}
