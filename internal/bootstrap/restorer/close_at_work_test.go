// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// closes has the restore of kid closed, as the server of a fleet does.
func (f *fixture) closes(kid string, at time.Time, why string, failed bool) {
	f.t.Helper()
	done, err := f.r.CloseRing(kid, at, why, failed)
	require.NoError(f.t, err)
	require.True(f.t, done)
}

// gone says that nothing lies in RestoreDir under any of those names.
func (f *fixture) gone(names ...string) {
	f.t.Helper()
	for _, name := range names {
		_, err := os.Lstat(filepath.Join(f.restores, name))
		require.ErrorIs(f.t, err, fs.ErrNotExist, name)
	}
}

// besides is a TEE that does something else first, the next time it quotes.
type besides struct {
	tee.Producer
	first func()
}

func (b *besides) Quote(nonce tee.Nonce) (tee.Evidence, error) {
	if first := b.first; first != nil {
		b.first = nil
		first()
	}
	return b.Producer.Quote(nonce)
}

// atLine is a log that does something else as soon as it is told that line.
type atLine struct {
	slog.Handler
	line string
	does func()
}

func (a atLine) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == a.line {
		a.does()
	}
	return a.Handler.Handle(ctx, r)
}

// A restore that is under way is not closed from under its restorer: not while the
// bundle is opened, nor at its gate, nor while the receipt is signed, which lies on
// the disk before the restorer counts the restore as over. That is no error, and
// nothing goes; it is closed once it is over.
func TestRestorer_ARestoreUnderWayIsNotClosed(t *testing.T) {
	for name, at := range map[string]func(c *Config, then func()){
		"as it begins": func(c *Config, then func()) {
			c.Logger = slog.New(atLine{c.Logger.Handler(), "genome restore started", then})
		},
		"at its gate": func(c *Config, then func()) {
			c.Logger = slog.New(atLine{c.Logger.Handler(), "genome gate started", then})
		},
		"while its receipt is signed": func(c *Config, then func()) { c.TEE = &besides{Producer: c.TEE, first: then} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
			var kid string
			asked := 0
			f.r = f.serverOf(clock, func() (bool, error) { return false, nil }, func(c *Config) {
				c.Gate, c.RequireGate = exactDoor(t), receipt.GateExact
				at(c, func() {
					asked++
					done, err := f.r.CloseRing(kid, clock.Now(), "the move did not go on", false)
					require.NoError(t, err)
					require.False(t, done)
					_, kept, err := Ends(f.restores, kid)
					require.NoError(t, err)
					require.True(t, kept, "the end of its decision went")
				})
			})
			kid, _ = f.deliverInRing(2, clock.Now().Add(time.Minute))
			f.r.work(context.Background())
			require.Equal(t, 1, asked)
			require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
			f.closes(kid, clock.Now(), "the move did not go on", false)
			require.Empty(t, f.r.Records())
			f.gone(kid, kid+receiptSuffix, kid+endsSuffix)
		})
	}
}

// Once the receipt of a restore stands its server may close it, whatever its
// restorer has still to do for it. The key is not erased then: one of that name
// there is one that came since, and it is restored.
func TestRestorer_ARestoreClosedAsSoonAsItIsSignedFor(t *testing.T) {
	for name, tc := range map[string]struct{ failed, again bool }{
		"its move did not go on":                       {false, false},
		"its move did not go on, and the key is back":  {false, true},
		"its server cannot go on":                      {true, false},
		"its server cannot go on, and the key is back": {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
			var kid string
			var dek []byte
			asked := 0
			f.r = f.serverOf(clock, func() (bool, error) { return false, nil }, func(c *Config) {
				c.LateReleases = func(ids.KeyID) []receipt.Release {
					// Asked before the receipt is signed, and once it stands.
					if asked++; asked == 2 {
						f.closes(kid, clock.Now(), "the model's disk is full", tc.failed)
						if tc.again {
							f.keys.EraseSealing(ids.KeyID(kid)) // the receiver's
							f.redeliver(kid, dek, 2, clock.Now().Add(time.Hour))
						}
					}
					return nil
				}
			})
			kid, dek = f.deliverInRing(2, clock.Now().Add(15*time.Minute))
			f.r.work(context.Background())
			require.Equal(t, 2, asked)
			f.gone(kid, kid+receiptSuffix)
			switch {
			case tc.again:
				require.Equal(t, StateWaiting, f.record(kid).State)
				f.r.work(context.Background())
				require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
			case tc.failed:
				require.Equal(t, "the model's disk is full", f.saidFailed(kid))
			default:
				require.Empty(t, f.r.Records())
			}
		})
	}
}

// A receipt is signed again for a release that came late, or its restore is closed,
// the one after the other: no receipt is written beside a tree that is gone, and
// nobody is given one for a restore that they were told failed. A release that comes
// after that has none to be named in.
func TestRestorer_AReceiptIsNotSignedAgainWhileItsRestoreIsClosed(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	signs := &besides{Producer: f.tee}
	var late []receipt.Release
	f.r = f.serverOf(clock, func() (bool, error) { return false, nil }, func(c *Config) {
		c.TEE = signs
		c.LateReleases = func(ids.KeyID) []receipt.Release { return late }
	})
	kid, _ := f.deliverInRing(2, clock.Now().Add(15*time.Minute))
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)

	const why = "the model's disk is full"
	closed := make(chan error, 1)
	signs.first = func() {
		go func() {
			done, err := f.r.CloseRing(kid, clock.Now(), why, true)
			if err == nil && !done {
				err = errors.New("the restore is not closed")
			}
			closed <- err
		}()
		select {
		case err := <-closed:
			t.Errorf("the restore was closed while its receipt was being signed again: %v", err)
			closed <- err
		case <-time.After(50 * time.Millisecond):
		}
	}
	late = []receipt.Release{{Index: 2, Custodian: "custodian-2", DecisionID: "dec-2", RequestID: "req-2", TokenID: "tok-2"}}
	f.r.LateCame(ids.KeyID(kid))
	require.Nil(t, signs.first, "the receipt was not signed again")
	require.NoError(t, <-closed)
	for range 2 {
		f.gone(kid, kid+receiptSuffix)
		require.Equal(t, why, f.saidFailed(kid))
		f.r.LateCame(ids.KeyID(kid))
	}
}

// A restorer that has ended changes nothing any more. The server of a fleet that
// left the turn closes a restore there by itself, and a release that comes late to
// the receiver of that turn, which is asked still, brings no receipt back. One that
// is signed again as the restorer ends is on the disk before it has.
func TestRestorer_OnceItHasEndedNoReceiptIsSignedAgain(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	signs := &besides{Producer: f.tee}
	late := []receipt.Release{{Index: 2, Custodian: "custodian-2", DecisionID: "dec-2", RequestID: "req-2", TokenID: "tok-2"}}
	var came atomic.Bool
	f.r = f.serverOf(clock, func() (bool, error) { return false, nil }, func(c *Config) {
		c.TEE = signs
		c.LateReleases = func(ids.KeyID) []receipt.Release {
			if came.Load() {
				return late
			}
			return nil
		}
	})
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { f.r.Run(ctx); close(ended) }()
	kid, _ := f.deliverInRing(2, clock.Now().Add(15*time.Minute))
	require.Eventually(t, func() bool { return f.record(kid).State == StateRestored }, 10*time.Second, 5*time.Millisecond)

	came.Store(true)
	asked := false
	signs.first = func() {
		asked = true
		stop()
		select {
		case <-ended:
			t.Error("it ended while a receipt was being signed again")
		case <-time.After(50 * time.Millisecond):
		}
	}
	f.r.LateCame(ids.KeyID(kid))
	require.True(t, asked)
	<-ended
	_, rc, err := receipt.Load(filepath.Join(f.restores, kid+receiptSuffix))
	require.NoError(t, err)
	require.Equal(t, late, rc.Custody.Late)

	require.NoError(t, CloseRing(f.restores, kid, clock.Now(), "the move did not go on"))
	f.r.LateCame(ids.KeyID(kid))
	f.gone(kid, kid+receiptSuffix, kid+endsSuffix)
}

// A restore is closed once its receipt is. The end of its decision, where the disk
// does not let that go then, keeps nobody from being told, and the key from being
// let go of; it goes with what was cut short.
func TestRestorer_AnEndThatCannotBeRemovedLeavesNoRestoreOpen(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	until := clock.Now().Add(15 * time.Minute)
	let := f.lettingGo(clock, nil)
	kid, _ := f.deliverInRing(2, until)
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)

	system := remove
	t.Cleanup(func() { remove = system })
	remove = func(name string) error { return &fs.PathError{Op: "remove", Path: name, Err: syscall.EIO} }
	f.closes(kid, clock.Now(), "the model's disk is full", true)
	require.Equal(t, "the model's disk is full", f.saidFailed(kid))
	require.Equal(t, []letGo{{ids.KeyID(kid), until}}, *let)
	f.gone(kid, kid+receiptSuffix)
	_, kept, err := Ends(f.restores, kid)
	require.NoError(t, err)
	require.True(t, kept)
	remove = system
	require.NoError(t, Sweep(f.restores, slog.New(slog.DiscardHandler)))
	f.gone(kid + endsSuffix)
}

// A key that waits no more when the restore loop comes to it is not restored: its
// server closed what an earlier restore of it had left, and let go of it, since the
// loop looked who waits, or does so at this moment.
func TestRestorer_AKeyThatWaitsNoMoreIsNotRestored(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	signs := &besides{Producer: f.tee}
	f.lettingGo(clock, func(c *Config) { c.TEE = signs })
	kid, dek := f.deliverInRing(2, clock.Now().Add(15*time.Minute))
	at := filepath.Join(f.bundles, kid+".genome")
	f.r.work(context.Background())
	left, err := os.ReadFile(filepath.Join(f.restores, kid+receiptSuffix))
	require.NoError(t, err)
	f.closes(kid, clock.Now(), "the first", true)
	f.r.restoreOne(kid, at)
	require.Equal(t, "the first", f.saidFailed(kid))
	f.gone(kid)

	// The disk did not let the receipt go, and the key is back.
	f.redeliver(kid, dek, 2, clock.Now().Add(time.Hour))
	require.Equal(t, StateWaiting, f.record(kid).State)
	require.NoError(t, os.WriteFile(filepath.Join(f.restores, kid+receiptSuffix), left, 0o600))
	begun := make(chan struct{})
	signs.first = func() {
		go func() { f.r.restoreOne(kid, at); close(begun) }()
		select {
		case <-begun:
			t.Error("a restore began while what was left of the one before was being closed")
		case <-time.After(50 * time.Millisecond):
		}
	}
	f.closes(kid, clock.Now(), "the second", true)
	<-begun
	require.Equal(t, "the second", f.saidFailed(kid))
	f.gone(kid, kid+receiptSuffix)

	f.r.forget(kid)
	require.NoError(t, f.r.unkept(kid))
	require.False(t, f.r.inTheRing(kid))
	f.r.restoreOne(kid, at)
	require.Empty(t, f.r.Records())
	f.gone(kid)

	// And what is not to be closed is not let go of: there is nothing of it here.
	done, err := f.r.CloseRing(kid, clock.Now(), "the third", true)
	require.ErrorContains(t, err, "the restore of key "+kid+" keeps no end of its decision")
	require.False(t, done)
}
