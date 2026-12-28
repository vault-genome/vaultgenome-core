// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// deliverInRing has the fixture's restorer — gated, the gate passing —
// take a key assembled in a turn of the ring of policy serial 7, its
// decision ending at until; the key's bundle is put where the restorer
// looks, and the key in the keystore. It returns the key and its DEK.
func (f *fixture) deliverInRing(turn uint64, until time.Time) (string, []byte) {
	f.t.Helper()
	blob, dek, kid := f.seal(modelGenome(f.t))
	require.NoError(f.t, os.MkdirAll(f.bundles, 0o755))
	require.NoError(f.t, os.WriteFile(filepath.Join(f.bundles, kid+".genome"), blob, 0o644))
	f.redeliver(kid, dek, turn, until)
	return kid, dek
}

// redeliver puts kid's DEK in the keystore — again, once the restorer
// erased it when it signed the receipt — and delivers the key as one
// assembled in a turn of the ring of policy serial 7, its decision ending
// at until.
func (f *fixture) redeliver(kid string, dek []byte, turn uint64, until time.Time) {
	f.t.Helper()
	require.NoError(f.t, f.keys.RegisterSealing(ids.KeyID(kid), dek))
	custody := assembledFrom()
	custody.Ring = &receipt.Ring{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Turn: turn}
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: f.r.cfg.Clock.Now().UTC(), Custody: custody, Until: until})
}

// At a server of a fleet the end of the decision a key came under is kept
// beside its restore before the restore begins (crosscloud.Delivery.Until,
// ADR 0045, decision 7), stays with the restore, and goes with one that
// fails; a key of one release keeps none, and neither does a key assembled
// from shares outside a fleet's ring. An end kept beside no receipt —
// a restore that did not end before the daemon was stopped — is swept
// when it is started again.
func TestRestorer_KeepsTheEndOfTheDecisionBesideTheRestore(t *testing.T) {
	f := newFixture(t)
	f.r = f.goingOn(exactDoor(t), nil)
	until := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	kid, _ := f.deliverInRing(2, until)
	got, kept, err := Ends(f.restores, kid)
	require.NoError(t, err)
	require.True(t, kept, "the end is kept before the restore begins")
	require.True(t, until.Equal(got), "%s, want %s", got, until)
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	got, kept, err = Ends(f.restores, kid)
	require.NoError(t, err)
	require.True(t, kept && until.Equal(got), "the end stays with the restore")

	// A key of one release keeps no end.
	oneBlob, oneDEK, one := f.seal(modelGenome(t))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, one+".genome"), oneBlob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(one), oneDEK))
	f.r.Delivered(crosscloud.Delivery{DecisionID: "dec-9", RequestID: "req-9", TokenID: "tok-9", KeyIDs: []ids.KeyID{ids.KeyID(one)}, At: time.Now().UTC()})
	_, kept, err = Ends(f.restores, one)
	require.NoError(t, err)
	require.False(t, kept)
	// Nor does a key assembled from shares outside a fleet's ring: no server
	// of a fleet closes what is restored from it.
	plainBlob, plainDEK, plain := f.seal(modelGenome(t))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, plain+".genome"), plainBlob, 0o644))
	require.NoError(t, f.keys.RegisterSealing(ids.KeyID(plain), plainDEK))
	f.r.Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(plain)}, At: time.Now().UTC(), Custody: assembledFrom(), Until: until})
	_, kept, err = Ends(f.restores, plain)
	require.NoError(t, err)
	require.False(t, kept, "a key assembled outside a ring keeps no end")

	// An end beside no receipt goes when the daemon starts again; one beside
	// a receipt stays.
	require.NoError(t, WriteEnds(f.restores, "genome-key-of-no-receipt", until))
	f.r = f.goingOn(exactDoor(t), nil)
	_, kept, err = Ends(f.restores, "genome-key-of-no-receipt")
	require.NoError(t, err)
	require.False(t, kept, "an end kept beside no receipt is swept")
	_, kept, err = Ends(f.restores, kid)
	require.NoError(t, err)
	require.True(t, kept, "an end kept beside a receipt stays")

	// A restore that fails takes its end with it: nothing of the key is left.
	blob, dek, bad := f.seal(modelGenome(t))
	blob[len(blob)-3] ^= 0x01
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, bad+".genome"), blob, 0o644))
	f.redeliver(bad, dek, 2, until)
	f.r.work(context.Background())
	require.Equal(t, StateFailed, f.record(bad).State)
	_, kept, err = Ends(f.restores, bad)
	require.NoError(t, err)
	require.False(t, kept, "a restore that failed keeps no end")

	// An end that does not read is an error, and so is one that names
	// another key.
	require.NoError(t, os.WriteFile(filepath.Join(f.restores, kid+endsSuffix), []byte(`{"key_id":"another"}`), 0o600))
	_, _, err = Ends(f.restores, kid)
	require.ErrorContains(t, err, "does not read")
	require.NoError(t, WriteEnds(f.restores, "another", until))
	require.NoError(t, os.Rename(filepath.Join(f.restores, "another"+endsSuffix), filepath.Join(f.restores, kid+endsSuffix)))
	_, _, err = Ends(f.restores, kid)
	require.ErrorContains(t, err, "does not read: it names key another")
}

// A key of a ring's turn whose end of decision is not known, or cannot be
// kept beside its restore, is not restored: nothing would destroy what it
// gave if its move did not go on. Its custodians do not wait for that end: the
// TEE signs at once that the restore failed, and the turn goes to another server.
func TestRestorer_AKeyWhoseEndCannotBeKeptFailsAtOnce(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	let := f.lettingGo(clock, nil)
	fails := func(kid string, until time.Time, why string) {
		t.Helper()
		*let = nil
		f.r.work(context.Background())
		require.Equal(t, StateFailed, f.record(kid).State)
		said := f.saidFailed(kid)
		require.Contains(t, said, "the end of the decision of key "+kid+" is not kept beside its restore: ")
		require.Contains(t, said, why)
		require.NotContains(t, said, f.restores)
		require.Equal(t, []letGo{{ids.KeyID(kid), until}}, *let)
		require.Contains(t, f.logs.String(), `msg="genome restore failed" key_id=`+kid)
		require.NoDirExists(t, filepath.Join(f.restores, kid))
	}
	notKnown, _ := f.deliverInRing(3, time.Time{})
	require.NoError(t, os.Remove(filepath.Join(f.bundles, notKnown+".genome"))) // nor does it wait for a bundle first
	fails(notKnown, time.Time{}, "")
	if os.Geteuid() == 0 {
		t.Skip("root writes in a directory regardless of its mode")
	}
	shut := func(meanwhile func()) {
		t.Helper()
		require.NoError(t, os.Chmod(f.restores, 0o500))
		defer func() { require.NoError(t, os.Chmod(f.restores, 0o700)) }()
		meanwhile()
	}
	until := clock.Now().Add(15 * time.Minute)
	var kid string
	var dek []byte
	shut(func() {
		kid, dek = f.deliverInRing(3, until)
		fails(kid, until, "permission denied")
	})
	left, err := os.ReadDir(f.restores)
	require.NoError(t, err)
	require.Empty(t, left)

	// Delivered again, it is restored; and what comes while that stands, and
	// cannot have its end kept once that is closed, fails then.
	f.keys.EraseSealing(ids.KeyID(kid)) // the receiver's, when it is let go of
	f.redeliver(kid, dek, 3, until)
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	later := until.Add(time.Minute)
	f.redeliver(kid, dek, 3, later)
	require.NoError(t, CloseRing(f.restores, kid, clock.Now(), "the move did not go on"))
	shut(func() {
		f.r.forget(kid)
		fails(kid, later, "permission denied")
	})
}

// An end that does not read is told of when a server starts: of a restore that it
// did not go on from, or cannot tell. Nobody asks for the end of another.
func TestNew_AnEndThatDoesNotRead(t *testing.T) {
	f := newFixture(t)
	f.r = f.goingOn(exactDoor(t), nil)
	kid, _ := f.deliverInRing(2, time.Now().Add(time.Hour))
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	require.NoError(t, os.WriteFile(filepath.Join(f.restores, kid+endsSuffix), []byte("no end"), 0o600))
	for name, tc := range map[string]struct {
		wentOn func() (bool, error)
		told   bool
	}{
		"it went on":      {func() (bool, error) { return true, nil }, false},
		"it did not":      {func() (bool, error) { return false, nil }, true},
		"it cannot tell":  {func() (bool, error) { return true, errors.New("the outbox does not read") }, true},
		"it does not say": {nil, true},
	} {
		f.logs.Reset()
		f.r = f.serverOf(shared_time.NewSystemClock(), tc.wentOn, nil)
		require.Equal(t, tc.told, strings.Contains(f.logs.String(), `level=ERROR msg="the end of the decisions a restore here came under does not read" key_id=`+kid), name)
		require.Equal(t, StateRestored, f.record(kid).State, name)
	}
}

// A restore closed because its move did not go on (CloseRing): its tree
// goes, why is kept beside it with the end of its decision, and its
// receipt under a closed name — no hand goes on from it, and it is none of
// the ring's restores any more; its turn still counts as one a key was
// assembled in. The restorer that held it, let go of it (forget), serves
// it no more and restores the key anew when it is delivered again.
// Closing what is closed in part — the tree gone, the receipt still
// there — does the rest.
func TestCloseRing_ClosesARestoreWhoseMoveDidNotGoOn(t *testing.T) {
	f := newFixture(t)
	f.r = f.goingOn(exactDoor(t), nil)
	until := time.Now().Add(-time.Second).UTC()
	kid, dek := f.deliverInRing(4, until)
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	all, err := RingRestores(ofSerial(7), f.restores)
	require.NoError(t, err)
	require.Len(t, all, 1)
	require.Equal(t, f.restores, all[0].Dir)
	require.Equal(t, filepath.Join(f.restores, kid), all[0].Tree)

	at := time.Now().UTC()
	require.NoError(t, CloseRing(f.restores, kid, at, "the move did not go on"))
	_, err = os.Stat(filepath.Join(f.restores, kid))
	require.ErrorIs(t, err, os.ErrNotExist, "the tree restored is gone")
	_, err = os.Stat(filepath.Join(f.restores, kid+receiptSuffix))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, rc, err := receipt.Load(filepath.Join(f.restores, kid+closedReceiptSuffix))
	require.NoError(t, err, "the receipt is kept under its closed name")
	require.Equal(t, kid, rc.KeyID)
	raw, err := os.ReadFile(filepath.Join(f.restores, kid+closedSuffix))
	require.NoError(t, err)
	var closed receipt.Closed
	require.NoError(t, json.Unmarshal(raw, &closed))
	require.Equal(t, kid, closed.KeyID)
	require.Equal(t, "the move did not go on", closed.Reason)
	require.True(t, until.Equal(closed.EndsAt) && at.Equal(closed.ClosedAt), "%+v", closed)
	_, kept, err := Ends(f.restores, kid)
	require.NoError(t, err)
	require.False(t, kept)

	all, err = RingRestores(ofSerial(7), f.restores)
	require.NoError(t, err)
	require.Empty(t, all, "a restore closed is none of the ring's restores")
	_, ok, err := LatestRingRestore(ofSerial(7), f.restores)
	require.NoError(t, err)
	require.False(t, ok, "no hand goes on from a restore closed")
	last, known, err := LastRingTurn(ofSerial(7), f.restores)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, uint64(4), last, "its turn counts as one a key was assembled in")

	// Let go of, the restore is served no more, and the key delivered
	// again is restored anew.
	_, _, held := f.r.Receipt(kid)
	require.True(t, held)
	f.r.forget(kid)
	_, _, held = f.r.Receipt(kid)
	require.False(t, held)
	for _, rec := range f.r.Records() {
		require.NotEqual(t, kid, rec.KeyID)
	}
	// The key itself the receiver erased at the end of the decision.
	f.keys.EraseSealing(ids.KeyID(kid))
	f.redeliver(kid, dek, 4, until.Add(time.Hour))
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	_, err = os.Stat(filepath.Join(f.restores, kid+receiptSuffix))
	require.NoError(t, err)

	// Closed in part, and closed again: the rest is done.
	require.NoError(t, os.RemoveAll(filepath.Join(f.restores, kid)))
	require.NoError(t, CloseRing(f.restores, kid, at, "again"))
	_, err = os.Stat(filepath.Join(f.restores, kid+receiptSuffix))
	require.ErrorIs(t, err, os.ErrNotExist)
}

// A restore that keeps no end of its decision is not closed: nothing
// would say the decision ended, and nothing of it is touched.
func TestCloseRing_RefusesARestoreThatKeepsNoEnd(t *testing.T) {
	f := newFixture(t)
	f.r = f.goingOn(exactDoor(t), nil)
	kid, _ := f.deliverInRing(4, time.Now().Add(-time.Second))
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	require.NoError(t, os.Remove(filepath.Join(f.restores, kid+endsSuffix)))

	require.ErrorContains(t, CloseRing(f.restores, kid, time.Now(), "the move did not go on"), "keeps no end of its decision")
	for _, name := range []string{kid, kid + receiptSuffix} {
		_, err := os.Stat(filepath.Join(f.restores, name))
		require.NoError(t, err, "%s is kept", name)
	}
	for _, name := range []string{kid + closedSuffix, kid + closedReceiptSuffix} {
		_, err := os.Stat(filepath.Join(f.restores, name))
		require.ErrorIs(t, err, os.ErrNotExist, "%s is not written", name)
	}
}

// The receipt a directory of restores keeps of a key is found by that key's
// name, and names it: a path in the place of a key finds nothing, wherever
// it leads; one that names another key, or does not read, is an error, and
// no word on the restore.
func TestKept_IsTheReceiptOfTheKeyAsked(t *testing.T) {
	f := newFixture(t)
	f.r = f.goingOn(exactDoor(t), nil)
	kid, _ := f.deliverInRing(4, time.Now().Add(time.Hour))
	f.r.work(context.Background())
	signed, _, ok := f.r.Receipt(kid)
	require.True(t, ok)
	kept, stands, err := Kept(f.restores, kid)
	require.NoError(t, err)
	require.True(t, stands)
	require.Equal(t, signed, kept)

	other := "genome-0123456789ab-g9-0123456789ab"
	path := filepath.Join("..", filepath.Base(f.restores), kid)
	require.FileExists(t, filepath.Join(f.restores, path+receiptSuffix))
	for _, asked := range []string{other, path, ""} {
		_, stands, err = Kept(f.restores, asked)
		require.NoError(t, err, "%q", asked)
		require.False(t, stands, "%q", asked)
	}

	require.NoError(t, os.Rename(filepath.Join(f.restores, kid+receiptSuffix), filepath.Join(f.restores, other+receiptSuffix)))
	_, stands, err = Kept(f.restores, other)
	require.ErrorContains(t, err, "the receipt kept beside the restore of key "+other+" names key "+kid)
	require.False(t, stands)
	require.NoError(t, os.WriteFile(filepath.Join(f.restores, other+receiptSuffix), []byte("{"), 0o600))
	_, stands, err = Kept(f.restores, other)
	require.Error(t, err)
	require.False(t, stands)
}

// serverOf is the fixture's restorer as a server of a fleet has it: on the
// clock given, and told whether the server went on (Config.WentOn).
func (f *fixture) serverOf(clock shared_time.Clock, wentOn func() (bool, error), more func(*Config)) *Restorer {
	f.t.Helper()
	cfg := Config{BundleDir: f.bundles, RestoreDir: f.restores, Keys: f.keys, Erase: f.keys.EraseSealing, TEE: f.tee, Kind: tee.ProviderSimulated,
		Rescan: 20 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(f.logs, nil)), Clock: clock, WentOn: wentOn}
	if more != nil {
		more(&cfg)
	}
	r, err := New(cfg)
	require.NoError(f.t, err)
	return r
}

// asked is what the receipt route answers of kid.
func (f *fixture) asked(kid string) (int, noReceipt) {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.r.Routes("")["/v1/genome/receipt"](w, httptest.NewRequest(http.MethodGet, "/v1/genome/receipt?key_id="+kid, nil))
	if w.Code == http.StatusOK || w.Code == http.StatusInternalServerError {
		return w.Code, noReceipt{}
	}
	return w.Code, noReceiptOf(f.t, w.Body.Bytes())
}

// At a server of a fleet nobody is told of a restore once the decisions its
// key came under have ended, unless the server went on from it: it is about
// to be closed, and a custodian that asks under a newer decision is not to
// confirm it (ADR 0045, decision 7). A restore that failed is told of no
// longer than one that did not. Where it cannot be told whether the server
// went on, that is the answer, and no word on the restore. Started again,
// the server keeps to the end it kept beside the restore.
func TestRestorer_TellsNobodyOfARestoreOnceItsDecisionsHaveEnded(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	var went atomic.Bool
	var unread atomic.Bool
	wentOn := func() (bool, error) {
		if unread.Load() {
			return false, errors.New("the outbox does not read")
		}
		return went.Load(), nil
	}
	f.r = f.serverOf(clock, wentOn, nil)
	until := clock.Now().Add(15 * time.Minute)
	kid, _ := f.deliverInRing(2, until)
	blob, dek, bad := f.seal(modelGenome(t))
	blob[len(blob)-3] ^= 0x01
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, bad+".genome"), blob, 0o644))
	f.redeliver(bad, dek, 2, until)
	f.r.work(context.Background())
	tells := func(want int, when string) {
		t.Helper()
		status, said := f.asked(kid)
		require.Equal(t, want, status, when)
		// The restore that failed.
		statusOfBad, saidOfBad := f.asked(bad)
		switch want {
		case http.StatusOK:
			require.Equal(t, http.StatusUnprocessableEntity, statusOfBad, when)
			require.NotNil(t, saidOfBad.Failure, when)
		case http.StatusNotFound:
			require.Equal(t, http.StatusNotFound, statusOfBad, when)
			for _, no := range []noReceipt{said, saidOfBad} {
				require.Equal(t, receipt.CodeKeyNotReleased, no.Error.Code, when)
				require.Equal(t, "operational", no.Error.Category, when)
				require.Contains(t, no.Error.Message, "have ended, and it did not go on from the restore", when)
				require.Nil(t, no.Failure, when)
				require.Nil(t, no.Restore, when)
			}
		default:
			require.Equal(t, want, statusOfBad, when)
		}
	}
	clock.Step(15*time.Minute - time.Millisecond)
	tells(http.StatusOK, "before the end")
	clock.Step(time.Millisecond)
	tells(http.StatusNotFound, "at the end")
	went.Store(true)
	tells(http.StatusOK, "the server went on")
	unread.Store(true)
	tells(http.StatusInternalServerError, "it cannot be told whether the server went on")
	went.Store(false)
	unread.Store(false)
	f.r = f.serverOf(clock, wentOn, nil)
	status, _ := f.asked(kid)
	require.Equal(t, http.StatusNotFound, status, "the server started again")
	went.Store(true)
	status, _ = f.asked(kid)
	require.Equal(t, http.StatusOK, status, "the server started again, and gone on")
}

// A key assembled again at a server of a fleet — the decisions its restore
// came under have ended, and custodians released it anew — is restored
// anew: the delivery finds the earlier restore still here, waits for it to
// be closed, and is taken then, under an end and a receipt of its own. The
// earlier restore keeps its own end until it is closed, and what comes
// late for the new key is not written into its receipt.
func TestRestorer_AKeyAssembledAgainIsRestoredAnewOnceTheEarlierRestoreIsClosed(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	var came atomic.Bool // the release that came late: of the key as it is assembled again
	late := func(ids.KeyID) []receipt.Release {
		if !came.Load() {
			return nil
		}
		return []receipt.Release{{Index: 2, Custodian: "custodian-2", DecisionID: "dec-2b", RequestID: "req-2b", TokenID: "tok-2b"}}
	}
	f.r = f.serverOf(clock, func() (bool, error) { return false, nil }, func(c *Config) { c.LateReleases = late })
	first := clock.Now().Add(15 * time.Minute)
	kid, dek := f.deliverInRing(2, first)
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	before, _, ok := f.r.Receipt(kid)
	require.True(t, ok)

	clock.Step(15 * time.Minute)
	second := clock.Now().Add(15 * time.Minute)
	f.redeliver(kid, dek, 2, second)
	came.Store(true)
	f.r.LateCame(ids.KeyID(kid))
	f.r.work(context.Background())
	onDisk, _, err := receipt.Load(filepath.Join(f.restores, kid+receiptSuffix))
	require.NoError(t, err)
	require.Equal(t, before, onDisk, "nothing of the earlier restore changed")
	ends, kept, err := Ends(f.restores, kid)
	require.NoError(t, err)
	require.True(t, kept && ends.Equal(first), "the earlier restore keeps its own end: %s", ends)
	status, _ := f.asked(kid)
	require.Equal(t, http.StatusNotFound, status, "nobody is told of it")

	<-f.r.wake // the delivery's
	f.closes(kid, clock.Now(), "the move did not go on", false)
	ends, kept, err = Ends(f.restores, kid)
	require.NoError(t, err)
	require.True(t, kept && ends.Equal(second), "the end of the newer decisions: %s", ends)
	require.Equal(t, StateWaiting, f.record(kid).State)
	select {
	case <-f.r.wake:
	default:
		t.Fatal("the restore loop was not stirred")
	}
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	status, _ = f.asked(kid)
	require.Equal(t, http.StatusOK, status, "the restore done anew is told of")
	after, _, ok := f.r.Receipt(kid)
	require.True(t, ok)
	rc, _, err := receipt.Verify(after, tee.NewSimulatedVerifier(f.tee.PublicKey(), f.tee.Measurement()))
	require.NoError(t, err)
	require.True(t, rc.RestoredAt.Equal(clock.Now()), "restored anew at %s", rc.RestoredAt)
	require.Equal(t, late(""), rc.Custody.Late)
	require.Len(t, f.r.Records(), 1, "one restore of the key is here")

	// A delivery whose own decisions ended too, before the earlier restore
	// was closed, is let go: its key is gone.
	clock.Step(15 * time.Minute)
	f.redeliver(kid, dek, 2, clock.Now().Add(time.Second))
	clock.Step(time.Second)
	f.closes(kid, clock.Now(), "the move did not go on", false)
	require.Empty(t, f.r.Records())
}

// A key assembled again while the restore of its earlier decisions still
// runs: that restore ends as it would, and leaves the key in the keystore
// alone, which is no more the one it opened the genome with. Whether it
// is restored — then it is closed — or fails, the key is then restored
// under the newer decisions; of the failure nobody is told, for their
// custodians would take it for the end of their own move. One whose
// restore still waits for its bundle is taken in its place at once.
func TestRestorer_AKeyAssembledAgainWhileItsEarlierRestoreRuns(t *testing.T) {
	for _, breaks := range []bool{false, true} {
		t.Run(fmt.Sprintf("the earlier restore fails: %v", breaks), func(t *testing.T) {
			f := newFixture(t)
			clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
			opening := &opensWhenLet{keys: f.keys, came: make(chan struct{}), let: make(chan error)}
			opening.holds.Store(true)
			f.r = f.serverOf(clock, func() (bool, error) { return false, nil }, func(c *Config) { c.Keys = opening })
			kid, dek := f.deliverInRing(2, clock.Now().Add(15*time.Minute))
			done := make(chan struct{})
			go func() { f.r.work(context.Background()); close(done) }()
			<-opening.came
			clock.Step(15 * time.Minute)
			f.keys.EraseSealing(ids.KeyID(kid)) // the receiver's, at the end
			second := clock.Now().Add(15 * time.Minute)
			f.redeliver(kid, dek, 2, second)
			var with error
			if breaks {
				with = errors.New("the key went while the bundle was read")
			}
			opening.let <- with
			<-done
			if breaks {
				status, said := f.asked(kid)
				require.Equal(t, http.StatusConflict, status, "the key is on its way again")
				require.Nil(t, said.Failure)
			} else {
				f.closes(kid, clock.Now(), "the move did not go on", false)
			}
			require.Equal(t, StateWaiting, f.record(kid).State)
			ends, kept, err := Ends(f.restores, kid)
			require.NoError(t, err)
			require.True(t, kept && ends.Equal(second), "%s", ends)
			f.r.work(context.Background())
			require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
		})
	}

	t.Run("the earlier restore waits for its bundle", func(t *testing.T) {
		f := newFixture(t)
		clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
		f.r = f.serverOf(clock, func() (bool, error) { return false, nil }, nil)
		kid, dek := f.deliverInRing(2, clock.Now().Add(15*time.Minute))
		blob, err := os.ReadFile(filepath.Join(f.bundles, kid+".genome"))
		require.NoError(t, err)
		require.NoError(t, os.Remove(filepath.Join(f.bundles, kid+".genome")))
		f.r.work(context.Background())
		require.Equal(t, StateWaiting, f.record(kid).State)
		clock.Step(15 * time.Minute)
		f.keys.EraseSealing(ids.KeyID(kid))
		second := clock.Now().Add(15 * time.Minute)
		f.redeliver(kid, dek, 2, second)
		ends, kept, err := Ends(f.restores, kid)
		require.NoError(t, err)
		require.True(t, kept && ends.Equal(second), "%s", ends)
		require.NoError(t, os.WriteFile(filepath.Join(f.bundles, kid+".genome"), blob, 0o644))
		f.r.work(context.Background())
		require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
		status, _ := f.asked(kid)
		require.Equal(t, http.StatusOK, status)
	})
}

// opensWhenLet is a keystore that holds the first opening it is asked for
// once it is told to: it says that it came, and goes on with the error it
// is given, or opens.
type opensWhenLet struct {
	keys  bundle.Opener
	holds atomic.Bool
	came  chan struct{}
	let   chan error
}

func (o *opensWhenLet) Open(kid ids.KeyID, nonce, ciphertext, aad []byte) ([]byte, error) {
	if o.holds.CompareAndSwap(true, false) {
		opened, err := o.keys.Open(kid, nonce, ciphertext, aad)
		close(o.came)
		if with := <-o.let; with != nil {
			return nil, with
		}
		return opened, err
	}
	return o.keys.Open(kid, nonce, ciphertext, aad)
}
