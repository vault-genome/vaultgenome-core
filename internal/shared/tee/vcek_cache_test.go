// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// cachedDay is the day the cache's tests are played on, and cachedUntil the end
// of the certificates in them.
var (
	cachedDay   = time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	cachedUntil = cachedDay.Add(24 * time.Hour)
)

// asVCEK takes any bytes but none for a certificate.
func asVCEK(der []byte) (*x509.Certificate, error) {
	if len(der) == 0 {
		return nil, errors.New("no certificate")
	}
	return &x509.Certificate{Raw: der, NotAfter: cachedUntil}, nil
}

func gives(der string) func() ([]byte, error) {
	return func() ([]byte, error) { return []byte(der), nil }
}

func silentAMD() ([]byte, error) { return nil, fmt.Errorf("AMD does not answer: %w", ErrUnreachable) }

func milanKey(file string) vcekKey { return vcekKey{"Milan", file} }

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
			got      [3]string
		)
		ask := func(i int) {
			waiting.Go(func() {
				cert, err := cache.certificate(milanKey("slow"), cachedDay, func() ([]byte, error) {
					asked.Add(1)
					<-answered
					return []byte("slow"), nil
				}, asVCEK)
				if err == nil {
					got[i] = string(cert.Raw)
				}
			})
			synctest.Wait() // it waits for the answer
		}
		ask(0)
		for range 2 {
			cert, err := cache.certificate(milanKey("quick"), cachedDay, gives("quick"), asVCEK)
			require.NoError(t, err)
			require.Equal(t, "quick", string(cert.Raw))
			cache.keep(milanKey("quick"), cert)
		}
		ask(1)
		ask(2)
		require.EqualValues(t, 1, asked.Load())
		close(answered)
		waiting.Wait()
		require.Equal(t, [3]string{"slow", "slow", "slow"}, got)
	})
}

// A certificate is kept once a report has verified under it, and not for being
// given: this run has it in memory, and the next one in the directory.
func TestVCEKCache_WhatIsKept(t *testing.T) {
	dir := t.TempDir()
	key, file := milanKey("chip-7"), filepath.Join(dir, "chip-7.der")
	cache := vcekCache{dir: dir}

	_, err := cache.certificate(key, cachedDay, silentAMD, asVCEK)
	require.ErrorContains(t, err, "fetch VCEK: AMD does not answer")
	require.ErrorIs(t, err, ErrUnreachable)
	cert, err := cache.certificate(key, cachedDay, gives("der"), asVCEK)
	require.NoError(t, err)
	require.Equal(t, "der", string(cert.Raw))
	require.NoFileExists(t, file)
	_, err = cache.certificate(key, cachedDay, silentAMD, asVCEK)
	require.ErrorIs(t, err, ErrUnreachable, "no report has verified under it")

	cache.keep(key, cert)
	require.NoError(t, os.Remove(file))
	again, err := cache.certificate(key, cachedDay, silentAMD, asVCEK)
	require.NoError(t, err, "in memory")
	require.Same(t, cert, again)
	cache.keep(key, again)
	require.NoFileExists(t, file, "what is kept is not written at every report")

	next := vcekCache{dir: dir}
	cert, err = next.certificate(key, cachedDay, gives("der"), asVCEK)
	require.NoError(t, err)
	next.keep(key, cert)
	third := vcekCache{dir: dir}
	cert, err = third.certificate(key, cachedDay, silentAMD, asVCEK)
	require.NoError(t, err, "in the directory")
	require.Equal(t, "der", string(cert.Raw))
	written, err := os.Stat(file)
	require.NoError(t, err)
	third.keep(key, cert)
	same, err := os.Stat(file)
	require.NoError(t, err)
	require.True(t, os.SameFile(written, same), "what came from the directory is not written to it")

	// A directory that cannot be written costs the next run a question.
	notDir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notDir, nil, 0o600))
	nowhere := vcekCache{dir: filepath.Join(notDir, "under")}
	cert, err = nowhere.certificate(key, cachedDay, gives("der"), asVCEK)
	require.NoError(t, err)
	nowhere.keep(key, cert)
	_, err = nowhere.certificate(key, cachedDay, silentAMD, asVCEK)
	require.NoError(t, err)
}

// What does not hold is given to nobody. In the directory it stands in no one's
// way: the certificate is asked for anew and takes its place; and where AMD does
// not answer either, both are said.
func TestVCEKCache_WhatDoesNotHold(t *testing.T) {
	dir := t.TempDir()
	key, file := milanKey("chip-7"), filepath.Join(dir, "chip-7.der")
	holds := func(der []byte) (*x509.Certificate, error) {
		if string(der) != "der" {
			return nil, fmt.Errorf("%q is no certificate", der)
		}
		return asVCEK(der)
	}
	cache := vcekCache{dir: dir}
	_, err := cache.certificate(key, cachedDay, gives("a page that asks to sign in"), holds)
	require.EqualError(t, err, `"a page that asks to sign in" is no certificate`)

	_, err = cache.certificate(key, cachedDay, silentAMD, holds)
	require.EqualError(t, err, fmt.Sprintf("fetch VCEK: AMD does not answer: %v", ErrUnreachable), "of one that is not there nothing is said")

	require.NoError(t, os.Mkdir(file, 0o700)) // there, and not to be read
	_, err = cache.certificate(key, cachedDay, silentAMD, holds)
	require.ErrorIs(t, err, ErrUnreachable)
	require.EqualError(t, err, fmt.Sprintf("fetch VCEK: AMD does not answer: %v; and the one in %s is not taken: read %[2]s: is a directory", ErrUnreachable, file))
	require.NoError(t, os.Remove(file))
	for _, bad := range []string{"", "de"} {
		require.NoError(t, os.WriteFile(file, []byte(bad), 0o600))
		_, err = cache.certificate(key, cachedDay, silentAMD, holds)
		require.ErrorIs(t, err, ErrUnreachable)
		require.EqualError(t, err, fmt.Sprintf("fetch VCEK: AMD does not answer: %v; and the one in %s is not taken: %q is no certificate", ErrUnreachable, file, bad))
		next := vcekCache{dir: dir}
		cert, err := next.certificate(key, cachedDay, gives("der"), holds)
		require.NoError(t, err)
		next.keep(key, cert)
		kept, err := os.ReadFile(file)
		require.NoError(t, err)
		require.Equal(t, "der", string(kept))
	}
}

// A certificate whose time has run out is asked for anew, by a daemon that has
// it in memory too.
func TestVCEKCache_OneWhoseTimeHasRunOutIsAskedForAnew(t *testing.T) {
	var cache vcekCache
	key := milanKey("chip-7")
	cert, err := cache.certificate(key, cachedDay, gives("first"), asVCEK)
	require.NoError(t, err)
	cache.keep(key, cert)
	_, err = cache.certificate(key, cachedUntil, silentAMD, asVCEK)
	require.NoError(t, err, "to the last second of its validity")
	cert, err = cache.certificate(key, cachedUntil.Add(time.Second), gives("second"), asVCEK)
	require.NoError(t, err)
	require.Equal(t, "second", string(cert.Raw))
}

// A report says of itself what product its chip is, and nobody has verified it:
// one that says another product than the chip's asks for itself alone.
func TestVCEKCache_AReportThatSaysAnotherProductAsksForItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache vcekCache
		answered := make(chan struct{})
		forged := make(chan error)
		go func() {
			_, err := cache.certificate(vcekKey{"Genoa", "chip-7"}, cachedDay, func() ([]byte, error) { <-answered; return nil, errors.New("no such chip") }, asVCEK)
			forged <- err
		}()
		synctest.Wait()
		cert, err := cache.certificate(milanKey("chip-7"), cachedDay, gives("der"), asVCEK)
		require.NoError(t, err)
		require.Equal(t, "der", string(cert.Raw))
		close(answered)
		require.ErrorContains(t, <-forged, "no such chip")
	})
}
