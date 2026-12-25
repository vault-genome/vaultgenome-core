// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

// A chip AMD is slow to answer for holds up no other: the certificate of
// another is given, from memory or from AMD, while the first is still asked
// for. Whoever asks for that one meanwhile waits for the one answer.
func TestVCEKCache_ASlowChipHoldsUpNoOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			cache    vcekCache
			asked    atomic.Int32
			waiting  sync.WaitGroup
			answered = make(chan struct{})
			got      [3][]byte
		)
		ask := func(i int) {
			waiting.Go(func() {
				der, err := cache.certificate("slow", func() ([]byte, error) {
					asked.Add(1)
					<-answered
					return []byte("slow"), nil
				})
				if err == nil {
					got[i] = der
				}
			})
			synctest.Wait() // it waits for the answer
		}
		ask(0)
		for range 2 {
			der, err := cache.certificate("quick", func() ([]byte, error) { return []byte("quick"), nil })
			require.NoError(t, err)
			require.Equal(t, []byte("quick"), der)
		}
		ask(1)
		ask(2)
		require.EqualValues(t, 1, asked.Load())
		close(answered)
		waiting.Wait()
		require.Equal(t, [3][]byte{[]byte("slow"), []byte("slow"), []byte("slow")}, got)
	})
}

// A certificate AMD did not give is asked for again, and one it gave is not:
// this run has it in memory, and the next one in the directory.
func TestVCEKCache_WhatIsKept(t *testing.T) {
	dir := t.TempDir()
	cache := vcekCache{dir: dir}
	silent := func() ([]byte, error) { return nil, errors.New("AMD does not answer") }
	gives := func() ([]byte, error) { return []byte("der"), nil }

	_, err := cache.certificate("chip-7", silent)
	require.ErrorContains(t, err, "AMD does not answer")
	require.NoFileExists(t, filepath.Join(dir, "chip-7.der"))
	der, err := cache.certificate("chip-7", gives)
	require.NoError(t, err)
	require.Equal(t, []byte("der"), der)
	require.NoError(t, os.Remove(filepath.Join(dir, "chip-7.der")))
	_, err = cache.certificate("chip-7", silent)
	require.NoError(t, err, "in memory")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "chip-8.der"), []byte("kept"), 0o600))
	next := vcekCache{dir: dir}
	der, err = next.certificate("chip-8", silent)
	require.NoError(t, err)
	require.Equal(t, []byte("kept"), der)
	_, err = next.certificate("chip-7", silent)
	require.ErrorContains(t, err, "AMD does not answer")

	// A file with nothing in it is no certificate.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "chip-9.der"), nil, 0o600))
	der, err = next.certificate("chip-9", gives)
	require.NoError(t, err)
	require.Equal(t, []byte("der"), der)

	// A directory that cannot be written costs the next run a question.
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	nowhere := vcekCache{dir: filepath.Join(file, "under")}
	_, err = nowhere.certificate("chip-7", gives)
	require.NoError(t, err)
}
