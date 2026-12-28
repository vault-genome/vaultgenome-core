// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/store"
	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/observability/metrics"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// The audit log in segments (ADR 0027): a trigger closes the live file
// into the archive directory, the closing is the first event of the
// fresh file, the count and the links continue, and a start finishes
// what a crash interrupted.

// segmentedAuditConfig is a config whose log closes segments by count
// and by age (0 turns a trigger off).
func segmentedAuditConfig(t *testing.T, events, maxAgeSeconds int) Config {
	t.Helper()
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "audit.seed")
	require.NoError(t, os.WriteFile(seedPath, bytes.Repeat([]byte{0x42}, crypto.Ed25519SeedSize), 0o600))
	cfg := DefaultConfig()
	cfg.Audit.LogPath = filepath.Join(dir, "returnpath.db")
	cfg.Audit.SegmentEvents = events
	cfg.Audit.SegmentMaxAgeSeconds = maxAgeSeconds
	cfg.Keys.AuditSigning = SigningKeyConfig{KeyID: "audit-test-1", SeedPath: seedPath}
	return cfg
}

func openSegmentedAudit(t *testing.T, cfg Config, clock shared_time.Clock) (*returnPathAudit, *metrics.Registry) {
	t.Helper()
	registry := metrics.NewRegistry()
	a, err := openReturnPathAudit(cfg, clock, registry, nil)
	require.NoError(t, err)
	require.NotNil(t, a)
	t.Cleanup(func() { _ = a.Close() })
	return a, registry
}

func refuse(t *testing.T, a *returnPathAudit, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		require.NoError(t, a.TrustRefused("tls", "10.0.0.9:4", tee.Provider("simulated"), errors.New("no certificate")))
	}
}

func archivesOf(t *testing.T, cfg Config) []store.Archive {
	t.Helper()
	archives, err := store.ListArchives(cfg.Audit.LogPath, cfg.Audit.ArchiveDirectory())
	require.NoError(t, err)
	return archives
}

// closingRecord reads the AUDIT_SEGMENT_CLOSED event at idx and checks
// it against the archive it names.
func closingRecord(t *testing.T, a *returnPathAudit, idx int) store.ClosedSegment {
	t.Helper()
	evt, ok := audittest.EventAt(t, a.persistent, idx)
	require.True(t, ok, "event #%d", idx)
	require.Equal(t, audit_event.KindAuditSegmentClosed, evt.Kind)
	var closed store.ClosedSegment
	require.NoError(t, json.Unmarshal(evt.Payload, &closed))
	require.Equal(t, store.SegmentClosedSchema, closed.Schema)
	require.Equal(t, closed.TipHex, hex.EncodeToString(evt.PrevHash), "the closing record links to the archive's tip")
	path := filepath.Join(a.cfg.ArchiveDirectory(), closed.Segment)
	sum, size, err := store.HashFile(path)
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(sum), closed.SHA256Hex, "the archive hashes to what the record says")
	require.Equal(t, size, closed.Bytes)
	closed.Path = path
	return closed
}

func TestReturnPathAudit_ClosesASegmentByCount(t *testing.T) {
	cfg := segmentedAuditConfig(t, 5, 0)
	a, registry := openSegmentedAudit(t, cfg, shared_time.NewSystemClock())
	_, err := os.Stat(cfg.Audit.ArchiveDirectory())
	require.NoError(t, err, "the archive directory is proved at start")

	refuse(t, a, 4)
	require.Empty(t, archivesOf(t, cfg))
	require.Equal(t, 4, a.Len())

	// The fifth event fills the segment: it closes, and the fresh file
	// opens with the record of it.
	refuse(t, a, 1)
	archives := archivesOf(t, cfg)
	require.Len(t, archives, 1)
	require.Equal(t, "returnpath.0000000000-0000000004.db", archives[0].Name)
	require.Equal(t, 6, a.Len(), "five events and the closing record")
	require.Equal(t, 5, a.Base())
	closed := closingRecord(t, a, 5)
	require.Equal(t, 0, closed.FirstIndex)
	require.Equal(t, 4, closed.LastIndex)
	require.Equal(t, a.segmentsClosed.Value(), uint64(1))
	require.Equal(t, uint64(1), a.events.Value(metrics.Label{Name: "kind", Value: string(audit_event.KindAuditSegmentClosed)}))
	require.Equal(t, uint64(5), a.events.Value(metrics.Label{Name: "kind", Value: string(audit_event.KindTrustEvaluated)}))
	require.Equal(t, float64(1), a.segmentEvents.Value())
	var out bytes.Buffer
	require.NoError(t, registry.WriteMetricsTo(&out))
	require.Contains(t, out.String(), "sagvd_audit_segments_closed_total 1")

	// The live segment verifies; the archive verifies on its own from
	// genesis, read-only, and reads back whole.
	require.NoError(t, a.persistent.Verify(a.keys))
	ro, err := store.OpenReadOnly(closed.Path)
	require.NoError(t, err)
	ca, err := chain.OpenPersistentChain(ro, a.keys)
	require.NoError(t, err)
	require.Equal(t, 5, ca.Len())
	require.Equal(t, closed.TipHex, hex.EncodeToString(ca.Tip()))
	require.NoError(t, ro.Close())

	// The next segment fills with its record and four more; the archive
	// after it is named by the log's indices.
	refuse(t, a, 4)
	require.Len(t, archivesOf(t, cfg), 2)
	require.Equal(t, "returnpath.0000000005-0000000009.db", archivesOf(t, cfg)[1].Name)
	require.Equal(t, 11, a.Len())
	require.Equal(t, 10, a.Base())
	second := closingRecord(t, a, 10)
	require.Equal(t, 5, second.FirstIndex)
	require.Equal(t, 9, second.LastIndex)
	require.Equal(t, uint64(2), a.segmentsClosed.Value())
	tip := a.Tip()
	require.NoError(t, a.Close())

	// Reopened: the log's count and tip, nothing recorded twice, and the
	// live segment verified from the archive's tip.
	again, err := openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = again.Close() }()
	require.Equal(t, 11, again.Len())
	require.Equal(t, 10, again.Base())
	require.Equal(t, tip, again.Tip())
	require.Len(t, archivesOf(t, cfg), 2)
	refuse(t, again, 1)
	require.Equal(t, 12, again.Len())
}

func TestReturnPathAudit_ClosesASegmentByAge(t *testing.T) {
	start := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	clock := shared_time.NewFakeClock(start)
	cfg := segmentedAuditConfig(t, 0, 3600)
	a, _ := openSegmentedAudit(t, cfg, clock)

	refuse(t, a, 2)
	clock.Step(59 * time.Minute)
	refuse(t, a, 1)
	require.Empty(t, archivesOf(t, cfg), "under an hour: open")

	// An hour after its first event, the segment closes at the next
	// event.
	clock.Step(time.Minute)
	refuse(t, a, 1)
	archives := archivesOf(t, cfg)
	require.Len(t, archives, 1)
	require.Equal(t, "returnpath.0000000000-0000000003.db", archives[0].Name)
	require.Equal(t, 5, a.Len())
	require.Equal(t, 4, a.Base())
	closing := closingRecord(t, a, 4)
	require.Equal(t, 3, closing.LastIndex)

	// The fresh segment measures from its closing record.
	clock.Step(30 * time.Minute)
	refuse(t, a, 1)
	require.Len(t, archivesOf(t, cfg), 1)
	clock.Step(31 * time.Minute)
	refuse(t, a, 1)
	require.Len(t, archivesOf(t, cfg), 2)
	require.Equal(t, "returnpath.0000000004-0000000006.db", archivesOf(t, cfg)[1].Name)
	require.Equal(t, 8, a.Len())
	require.Equal(t, 7, a.Base())
}

func TestReturnPathAudit_RecordsAClosingACrashLeftUnrecorded(t *testing.T) {
	cfg := segmentedAuditConfig(t, 3, 0)
	a, _ := openSegmentedAudit(t, cfg, shared_time.NewSystemClock())
	refuse(t, a, 3)
	require.Equal(t, 4, a.Len())
	closed := closingRecord(t, a, 3)
	tip := a.Tip()
	require.NoError(t, a.Close())

	// Crashed after the move, before the fresh file: the live file is
	// absent. The start continues from the archive and records the
	// closing — the same record the crashed process would have written.
	require.NoError(t, os.Remove(cfg.Audit.LogPath))
	again, err := openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 4, again.Len())
	require.Equal(t, 3, again.Base())
	recorded := closingRecord(t, again, 3)
	require.Equal(t, closed.Segment, recorded.Segment)
	require.Equal(t, closed.SHA256Hex, recorded.SHA256Hex)
	require.NotEqual(t, tip, again.Tip(), "a new record, signed at this start")
	require.NoError(t, again.persistent.Verify(again.keys))
	require.NoError(t, again.Close())

	// Crashed after the fresh file, before the record: the live file is
	// there, empty, naming the archive. Recorded at start.
	require.NoError(t, os.Remove(cfg.Audit.LogPath))
	empty, unrecorded, err := store.OpenLive(cfg.Audit.LogPath, cfg.Audit.ArchiveDirectory())
	require.NoError(t, err)
	require.NotNil(t, unrecorded)
	require.NoError(t, empty.Close())
	third, err := openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 4, third.Len())
	closingRecord(t, third, 3)
	require.NoError(t, third.Close())

	// Started once more: nothing to record, the count stands.
	fourth, err := openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 4, fourth.Len())
	require.NoError(t, fourth.Close())

	// The archive gone before its closing was recorded: the daemon does
	// not start — a segment closed off the record is a decision off the
	// record.
	require.NoError(t, os.Remove(cfg.Audit.LogPath))
	empty, _, err = store.OpenLive(cfg.Audit.LogPath, cfg.Audit.ArchiveDirectory())
	require.NoError(t, err)
	require.NoError(t, empty.Close())
	require.NoError(t, os.Rename(closed.Path, closed.Path+".shipped"))
	_, err = openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "put it back")

	// Nor does it start where the closing cannot be put on the record now: a
	// record of no time is none.
	require.NoError(t, os.Rename(closed.Path+".shipped", closed.Path))
	_, err = openReturnPathAudit(cfg, shared_time.NewFakeClock(time.Time{}), nil, nil)
	require.ErrorContains(t, err, "sagvd: record the closing of audit segment "+closed.Segment)
}

// The operator's newest stop list outlives the segment that names it: the
// record of a segment's closing carries it into the next one, so a daemon
// that reads its live segment knows it, however many were closed since.
func TestReturnPathAudit_AClosingCarriesTheNewestStop(t *testing.T) {
	cfg := segmentedAuditConfig(t, 3, 0)
	k := newStopKept(t)
	cfg.OperatorStop = k.cfg
	clock := shared_time.NewSystemClock()
	a, _ := openSegmentedAudit(t, cfg, clock)
	require.Zero(t, a.StopOnRecord())
	stop := k.brought(t, k.sign(t, revocation.List{Serial: 4, StopAll: true}), revocation.FileDigest([]byte("the list before")))
	require.NoError(t, a.emit(audit_event.KindConsoleAction, stopAction(k.holder(), revocation.List{Serial: 4, StopAll: true}, stop)))
	require.Equal(t, stop, a.StopOnRecord())
	reopened := func(want revocation.Newest) {
		t.Helper()
		require.NoError(t, a.Close())
		a, _ = openSegmentedAudit(t, cfg, clock)
		require.Equal(t, want, a.StopOnRecord())
	}
	reopened(stop)
	for closed := 1; closed <= 3; closed++ {
		refuse(t, a, 2)
		require.Len(t, archivesOf(t, cfg), closed)
		evt, ok := audittest.EventAt(t, a, a.Base())
		require.True(t, ok)
		require.Equal(t, stop, revocation.Named(evt))
		reopened(stop)
	}

	// A closing that a crash left unrecorded is recorded with it at the next
	// start, whether its segment names the list itself or by its own first
	// record.
	require.NoError(t, a.Close())
	require.NoError(t, os.Remove(cfg.Audit.LogPath))
	a, _ = openSegmentedAudit(t, cfg, clock)
	evt, ok := audittest.EventAt(t, a, a.Base())
	require.True(t, ok)
	require.Equal(t, stop, revocation.Named(evt))
	require.Equal(t, stop, a.StopOnRecord())

	// A newer one, which nobody brought to a console: a job was decided under
	// it. Its signer is on the record by the digest of their key, and where that
	// is the key that the record has already, it is known whole as before.
	next := func(serial uint64, digest string, by revocation.Holder) revocation.Newest {
		return revocation.Newest{Serial: serial, Digest: digest, Holder: by}
	}
	fifth := next(5, "the fifth's", stop.Holder)
	require.NoError(t, a.emit(audit_event.KindTrustEvaluated, fifth.Under()))
	refuse(t, a, 1)
	require.Len(t, archivesOf(t, cfg), 4)
	require.Equal(t, fifth, a.StopOnRecord())
	reopened(fifth)
	refuse(t, a, 2)
	require.Len(t, archivesOf(t, cfg), 5)
	sixth := next(6, "the sixth's", revocation.Holder{KeySHA256: "another key's", SignsAs: "operator-2"})
	require.NoError(t, a.emit(audit_event.KindTrustEvaluated, sixth.Under()))
	require.Equal(t, sixth, a.StopOnRecord(), "in the segment that was begun while the daemon works too")
	reopened(sixth)

	// Such a closing says all that is asked of the segments before it: none of
	// them is read, and they may be kept somewhere else.
	require.NoError(t, a.Close())
	for _, closed := range archivesOf(t, cfg) {
		require.NoError(t, os.Remove(closed.Path))
	}
	var log bytes.Buffer
	a, err := openReturnPathAudit(cfg, clock, nil, slog.New(slog.NewTextHandler(&log, nil)))
	require.NoError(t, err)
	require.Equal(t, sixth, a.StopOnRecord())
	require.NotContains(t, log.String(), "a closed audit segment was")
	require.NoError(t, a.Close())
}

// v0.15.0 put a closing on the record without the newest list. The daemon
// that follows it reads the closed segments for it, back to the first that
// names one, each held to the digest in its closing. It starts whatever it
// finds of them: a segment that is another file by now, that does not read or
// that is gone is told of by its name, and nothing is taken from it.
func TestReturnPathAudit_AClosingOfTheReleaseBeforeSendsToItsSegment(t *testing.T) {
	cfg := segmentedAuditConfig(t, 0, 0)
	cfg.OperatorStop = newStopKept(t).cfg
	clock := shared_time.NewSystemClock()
	a, _ := openSegmentedAudit(t, cfg, clock)
	require.NoError(t, os.MkdirAll(cfg.Audit.ArchiveDirectory(), 0o700))
	refuse(t, a, 1)
	closeAsV0150(t, a) // it is not read: the segment after it names the first list of all
	require.NoError(t, a.emit(audit_event.KindConsoleAction, console.ActionPayload{Schema: console.ActionSchema, Action: console.ActionStopSet, Serial: 1, StopAll: true}))
	closed := closeAsV0150(t, a)
	refuse(t, a, 1)
	require.NoError(t, a.Close())

	a, _ = openSegmentedAudit(t, cfg, clock)
	require.Equal(t, revocation.Newest{Serial: 1}, a.StopOnRecord())

	// Two segments that name none were closed since.
	for range 2 {
		closeAsV0150(t, a)
		refuse(t, a, 1)
	}
	require.NoError(t, a.Close())
	var log bytes.Buffer
	started := func(cfg Config) *returnPathAudit {
		t.Helper()
		log.Reset()
		a, err := openReturnPathAudit(cfg, clock, nil, slog.New(slog.NewTextHandler(&log, nil)))
		require.NoError(t, err)
		return a
	}
	a = started(cfg)
	require.Equal(t, revocation.Newest{Serial: 1}, a.StopOnRecord())
	require.Equal(t, 3, strings.Count(log.String(), "a closed audit segment was read for the operator's stop lists"), log.String())
	require.Contains(t, log.String(), "newest_serial=1")
	require.NoError(t, a.Close())

	raw, err := os.ReadFile(closed.Path)
	require.NoError(t, err)
	another := append(raw[:len(raw)-1:len(raw)-1], raw[len(raw)-1]^1)
	for what, tc := range map[string]struct {
		changes func() error
		why     string
	}{
		"another file": {func() error { return os.WriteFile(closed.Path, another, 0o600) },
			fmt.Sprintf("it is not the segment whose closing is on the record: its SHA-256 is %x, not %x", sha256.Sum256(another), sha256.Sum256(raw))},
		"one nobody may read": {func() error { return os.Chmod(closed.Path, 0) }, "permission denied"},
		"gone":                {func() error { return os.Remove(closed.Path) }, "no such file"},
	} {
		require.NoError(t, tc.changes(), what)
		a = started(cfg)
		require.Zero(t, a.StopOnRecord(), what)
		require.Contains(t, log.String(), "one that it alone names is not known here", what)
		require.Contains(t, log.String(), tc.why, what)
		require.Contains(t, log.String(), closed.Path, what)
		refuse(t, a, 1)
		require.NoError(t, a.Close(), what)
		if err := os.Remove(closed.Path); err != nil {
			require.ErrorIs(t, err, fs.ErrNotExist)
		}
		require.NoError(t, os.WriteFile(closed.Path, raw, 0o600))
	}

	// A daemon with no operator_stop reads none of them, and does not say of
	// a segment that it closes which list was the newest: it does not know.
	// One that has a stop again reads back over that closing.
	without := cfg
	without.OperatorStop, without.Audit.SegmentEvents = OperatorStopConfig{}, 2
	a = started(without)
	require.NotContains(t, log.String(), "a closed audit segment was")
	refuse(t, a, 1)
	evt, ok := audittest.EventAt(t, a, a.Base())
	require.True(t, ok)
	require.Equal(t, audit_event.KindAuditSegmentClosed, evt.Kind)
	require.NotContains(t, string(evt.Payload), "operator_stop")
	require.NoError(t, a.Close())
	a = started(cfg)
	require.Equal(t, revocation.Newest{Serial: 1}, a.StopOnRecord())

	// A list that the live segment names was gone by after all of those.
	require.NoError(t, a.emit(audit_event.KindTrustEvaluated, map[string]any{"stop_serial": 2, "stop_sha256": "d2"}))
	require.NoError(t, a.Close())
	a = started(cfg)
	require.Contains(t, log.String(), "newest_serial=1")
	require.Equal(t, revocation.Newest{Serial: 2, Digest: "d2"}, a.StopOnRecord())
	require.NoError(t, a.Close())
}

// A closed segment that was not there at one start, or did not read, is not
// forgotten. Each closing since names it beside the newest list that is known
// without it, and the first start that finds it in its place reads it, and
// those before it back to the first that names a list, whatever the daemon
// went by meanwhile.
func TestReturnPathAudit_ASegmentThatWasNotReadIsReadLater(t *testing.T) {
	cfg := segmentedAuditConfig(t, 0, 0)
	cfg.OperatorStop = newStopKept(t).cfg
	clock := shared_time.NewSystemClock()
	a, _ := openSegmentedAudit(t, cfg, clock)
	require.NoError(t, a.emit(audit_event.KindTrustEvaluated, map[string]any{"stop_serial": 7}))
	require.NoError(t, os.MkdirAll(cfg.Audit.ArchiveDirectory(), 0o700))
	closeAsV0150(t, a)
	refuse(t, a, 1)
	silent := closeAsV0150(t, a) // it names no list, and its first record sends to the one that does
	refuse(t, a, 1)
	require.NoError(t, a.Close())

	var log bytes.Buffer
	started := func(serial uint64) {
		t.Helper()
		log.Reset()
		var err error
		a, err = openReturnPathAudit(cfg, clock, nil, slog.New(slog.NewTextHandler(&log, nil)))
		require.NoError(t, err)
		require.Equal(t, serial, a.StopOnRecord().Serial, log.String())
	}
	// closes has the daemon close its live segment, and gives the closing.
	closes := func() (said segmentClosed) {
		t.Helper()
		for n := len(archivesOf(t, cfg)); len(archivesOf(t, cfg)) == n; {
			refuse(t, a, 1)
		}
		evt, ok := audittest.EventAt(t, a, a.Base())
		require.True(t, ok)
		require.NoError(t, json.Unmarshal(evt.Payload, &said))
		return said
	}
	// tells has the console of this server tell how the stop stands.
	tells := func() console.StopState {
		t.Helper()
		withConsole := cfg
		withConsole.Console = ConsoleConfig{ListenAddress: "127.0.0.1:0", Dir: t.TempDir()}
		stop, err := daemonStop(withConsole, a, true, tls.Certificate{Certificate: [][]byte{[]byte("a certificate")}}, slog.New(slog.DiscardHandler))
		require.NoError(t, err)
		return stop.state()
	}
	cfg.Audit.SegmentEvents = 3
	require.NoError(t, os.Rename(silent.Path, silent.Path+".away"))
	for known := range uint64(3) { // the daemon goes by older lists meanwhile, which it does not know to be older
		started(known)
		says := tells()
		require.Equal(t, known, says.Serial)
		require.NotEmpty(t, says.Error)
		require.Equal(t, known == 0, says.LogUnread, "it knows of no list, and may have had one")
		require.Contains(t, log.String(), "one that it alone names is not known here until the daemon starts with that segment in its place")
		require.NoError(t, a.emit(audit_event.KindTrustEvaluated, map[string]any{"stop_serial": known + 1}))
		said := closes()
		require.NotNil(t, said.Unread)
		require.Equal(t, silent.Segment, said.Unread.Segment)
		require.Equal(t, silent.SHA256Hex, said.Unread.SHA256Hex)
		require.Equal(t, known+1, said.OperatorStop.Serial)
		require.NoError(t, a.Close())
	}
	require.NoError(t, os.Rename(silent.Path+".away", silent.Path))
	started(7)
	require.Equal(t, 2, strings.Count(log.String(), "a closed audit segment was read for"), log.String())
	require.False(t, tells().LogUnread)
	said := closes()
	require.Nil(t, said.Unread)
	require.EqualValues(t, 7, said.OperatorStop.Serial)
	require.NoError(t, a.Close())
	started(7)
	require.NotContains(t, log.String(), "a closed audit segment was")
	require.NoError(t, a.Close())
}

// The closed segments are read back to the first that names a list, and no
// further; a log that begins with no closing sends to none.
func TestReturnPathAudit_ReadsNoMoreSegmentsThanItNeeds(t *testing.T) {
	cfg := segmentedAuditConfig(t, 0, 0)
	cfg.OperatorStop = newStopKept(t).cfg
	require.NoError(t, os.MkdirAll(cfg.Audit.ArchiveDirectory(), 0o700))
	var log bytes.Buffer
	var a *returnPathAudit
	started := func(serial uint64, read int) {
		t.Helper()
		if a != nil {
			require.NoError(t, a.Close())
		}
		log.Reset()
		var err error
		a, err = openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, slog.New(slog.NewTextHandler(&log, nil)))
		require.NoError(t, err)
		require.Equal(t, serial, a.StopOnRecord().Serial)
		require.Equal(t, read, strings.Count(log.String(), "a closed audit segment was"), log.String())
	}
	started(0, 0)
	refuse(t, a, 1)
	started(0, 0)
	require.False(t, a.StopUnread())
	for serial := uint64(1); serial <= 3; serial++ {
		require.NoError(t, a.emit(audit_event.KindTrustEvaluated, map[string]any{"stop_serial": serial}))
		closeAsV0150(t, a)
		started(serial, 1)
	}
	require.NoError(t, a.Close())
}

// A segment that is the one on the record and does not read all the same is
// passed by, and nothing is taken of it. The live log is the daemon's own: one
// whose first record does not read keeps it from starting.
func TestReturnPathAudit_AClosedSegmentThatDoesNotRead(t *testing.T) {
	record := func(kind audit_event.Kind, payload string) audit_event.AuditEvent {
		return audit_event.AuditEvent{SchemaVersion: audit_event.SchemaVersionCurrent, Kind: kind, Payload: []byte(payload)}
	}
	named := record(audit_event.KindTrustEvaluated, `{"stop_serial":5}`)
	const unread = `{"segment":"x","operator_stop":"the newest"}`
	why := map[string]string{"no log at all": "invalid database", "its own first record": "cannot unmarshal string", "its last record": "unmarshal seq=2 failed"}
	for what, made := range map[string]func(t *testing.T, path string){
		"no log at all": func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(path, []byte("no log at all"), 0o600))
		},
		"its own first record": func(t *testing.T, path string) {
			s, err := store.Open(path)
			require.NoError(t, err)
			require.NoError(t, s.Append(record(audit_event.KindAuditSegmentClosed, unread)))
			require.NoError(t, s.Append(named))
			require.NoError(t, s.Close())
		},
		"its last record": func(t *testing.T, path string) {
			s, err := store.Open(path)
			require.NoError(t, err)
			require.NoError(t, s.Append(named))
			require.NoError(t, s.Close())
			db, err := bbolt.Open(path, 0o600, nil)
			require.NoError(t, err)
			require.NoError(t, db.Update(func(tx *bbolt.Tx) error {
				return tx.ForEach(func(_ []byte, b *bbolt.Bucket) error {
					return b.Put([]byte{0, 0, 0, 0, 0, 0, 0, 2}, []byte("no record"))
				})
			}))
			require.NoError(t, db.Close())
		},
	} {
		cfg := segmentedAuditConfig(t, 0, 0)
		cfg.OperatorStop = newStopKept(t).cfg
		path := filepath.Join(cfg.Audit.ArchiveDirectory(), "closed.db")
		require.NoError(t, os.MkdirAll(cfg.Audit.ArchiveDirectory(), 0o700))
		made(t, path)
		sum, _, err := store.HashFile(path)
		require.NoError(t, err)
		a, _ := openSegmentedAudit(t, cfg, shared_time.NewSystemClock())
		require.NoError(t, a.emit(audit_event.KindAuditSegmentClosed, store.ClosedSegment{Schema: store.SegmentClosedSchema, Segment: "closed.db", SHA256Hex: hex.EncodeToString(sum)}))
		require.NoError(t, a.Close())
		var log bytes.Buffer
		a, err = openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, slog.New(slog.NewTextHandler(&log, nil)))
		require.NoError(t, err, what)
		require.Zero(t, a.StopOnRecord(), what)
		require.Equal(t, 1, strings.Count(log.String(), "a closed audit segment was not read"), what)
		require.Contains(t, log.String(), path, what)
		require.Contains(t, log.String(), why[what], what)
		require.NoError(t, a.Close())
	}

	cfg := segmentedAuditConfig(t, 0, 0)
	cfg.OperatorStop = newStopKept(t).cfg
	a, _ := openSegmentedAudit(t, cfg, shared_time.NewSystemClock())
	require.NoError(t, a.emit(audit_event.KindAuditSegmentClosed, json.RawMessage(unread)))
	require.NoError(t, a.Close())
	_, err := openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, nil)
	require.ErrorContains(t, err, "sagvd: the stop lists on the Return Path audit log")
}

// closeAsV0150 closes the live segment and puts its closing on the record as
// v0.15.0 did.
func closeAsV0150(t *testing.T, a *returnPathAudit) store.ClosedSegment {
	t.Helper()
	var closed store.ClosedSegment
	rotated, err := a.persistent.Rotate(func(base, n int, tip []byte) (chain.Persister, error) {
		next, cs, err := store.Rotate(a.log, a.cfg.ArchiveDirectory(), base, n, tip)
		a.log, closed = next, cs
		return next, err
	}, func() (audit_event.AuditEvent, keys.Signer, error) {
		raw, err := json.Marshal(closed)
		return a.emitter.build(audit_event.KindAuditSegmentClosed, raw, "", "", ""), a.keys, err
	})
	require.NoError(t, err)
	require.True(t, rotated)
	return closed
}

// A segment that is due and cannot be moved stays the live one: the log goes on
// in it, says so once for as long as that is so, and closes it as soon as it can.
func TestReturnPathAudit_ASegmentThatCannotBeMovedGoesOn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into any directory")
	}
	cfg := segmentedAuditConfig(t, 3, 0)
	logs, clock := &syncBuffer{}, shared_time.NewFakeClock(time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC))
	a, err := openReturnPathAudit(cfg, clock, metrics.NewRegistry(), slog.New(slog.NewTextHandler(logs, nil)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Close() })
	const line = `level=ERROR msg="sagvd audit segment was not closed: the log goes on in it, and closes it as soon as it can"`
	for round, first := range []int{0, 7} {
		require.NoError(t, os.Chmod(cfg.Audit.ArchiveDirectory(), 0o500))
		refuse(t, a, 6-round) // the first events of a segment, and more than it is to have
		require.Equal(t, first+6, a.Len())
		require.Equal(t, round+1, strings.Count(logs.String(), line), "once for as long as it stands")
		require.Contains(t, logs.String(), "permission denied")
		require.Len(t, archivesOf(t, cfg), round)
		clock.Step(time.Hour)
		require.NoError(t, os.Chmod(cfg.Audit.ArchiveDirectory(), 0o700))
		refuse(t, a, 1)
		require.Len(t, archivesOf(t, cfg), round+1)
		require.Equal(t, first+6, closingRecord(t, a, first+7).LastIndex, "all that the log took meanwhile is in it")
	}
	require.NotContains(t, logs.String(), "refuses every append")
}

// One whose file was moved, and that is not closed all the same, leaves the log
// without a place for the next event: it refuses every one, says once what has
// to be done, and goes on once that is done.
func TestReturnPathAudit_ASegmentThatWasMovedAndNotClosedEndsTheLog(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil func(t *testing.T, cfg Config, clock *endingClock)
		why   string
	}{
		"its file does not read where it is": {func(t *testing.T, cfg Config, _ *endingClock) {
			if os.Geteuid() == 0 {
				t.Skip("root reads files whatever their mode")
			}
			require.NoError(t, os.Chmod(cfg.Audit.LogPath, 0o200))
		}, "permission denied"},
		"its closing is not on the record": {func(_ *testing.T, _ Config, clock *endingClock) { clock.left = 1 }, "its closing was not recorded"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, logs, clock := segmentedAuditConfig(t, 3, 0), &syncBuffer{}, &endingClock{Clock: shared_time.NewSystemClock(), left: 100}
			a, err := openReturnPathAudit(cfg, clock, metrics.NewRegistry(), slog.New(slog.NewTextHandler(logs, nil)))
			require.NoError(t, err)
			refuse(t, a, 2)
			tc.spoil(t, cfg, clock)
			refuse(t, a, 1) // it is on the record, and with it the segment is due
			clock.left = 100
			for range 2 {
				require.Error(t, a.TrustRefused("tls", "10.0.0.9:4", tee.Provider("simulated"), errors.New("no certificate")))
			}
			a.rotateIfDue() // a writer's whose event was on the record before all that
			require.Equal(t, 1, strings.Count(logs.String(), `level=ERROR msg="sagvd audit segment rotation failed; the log refuses every append until the daemon is started again"`))
			require.Contains(t, logs.String(), tc.why)
			require.NotContains(t, logs.String(), "the log goes on in it")
			require.NoError(t, a.Close())

			archives := archivesOf(t, cfg)
			require.Len(t, archives, 1)
			require.Contains(t, logs.String(), archives[0].Path, "which file it is")
			require.NoError(t, os.Chmod(archives[0].Path, 0o600))
			again, _ := openSegmentedAudit(t, cfg, shared_time.NewSystemClock())
			require.Equal(t, 2, closingRecord(t, again, 3).LastIndex)
			refuse(t, again, 1)
			require.Equal(t, 5, again.Len())
		})
	}
}

// endingClock is a clock that gives a time so many times more; after that, one
// that no record can hold.
type endingClock struct {
	shared_time.Clock
	left int
}

func (c *endingClock) Now() time.Time {
	if c.left--; c.left < 0 {
		return time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return c.Clock.Now()
}

func TestReturnPathAudit_RefusesAnArchiveDirItCannotMoveInto(t *testing.T) {
	cfg := segmentedAuditConfig(t, 3, 0)
	dir := filepath.Dir(cfg.Audit.LogPath)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o600))
	cfg.Audit.ArchiveDir = filepath.Join(dir, "file", "archive")
	_, err := openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "audit.archive_dir")

	// Without a trigger the directory is not needed, and not made.
	cfg.Audit.SegmentEvents = 0
	cfg.Audit.ArchiveDir = ""
	a, err := openReturnPathAudit(cfg, shared_time.NewSystemClock(), nil, nil)
	require.NoError(t, err)
	require.NoError(t, a.Close())
	_, err = os.Stat(filepath.Join(dir, "archive"))
	require.True(t, os.IsNotExist(err))
}
