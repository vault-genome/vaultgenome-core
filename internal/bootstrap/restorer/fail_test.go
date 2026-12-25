// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// letGo is a key a restorer let go of, and the end it named.
type letGo struct {
	kid   ids.KeyID
	until time.Time
}

// lettingGo is the fixture's restorer as a server of a fleet has it, and
// what it lets go of.
func (f *fixture) lettingGo(clock shared_time.Clock, more func(*Config)) *[]letGo {
	f.t.Helper()
	let := new([]letGo)
	f.r = f.serverOf(clock, func() (bool, error) { return false, nil }, func(c *Config) {
		c.LetGo = func(kid ids.KeyID, until time.Time) { *let = append(*let, letGo{kid, until}) }
		if more != nil {
			more(c)
		}
	})
	return let
}

// saidFailed is why the restore of kid failed, as the TEE signed it and
// whoever asks for the receipt is told.
func (f *fixture) saidFailed(kid string) string {
	f.t.Helper()
	status, said := f.asked(kid)
	require.Equal(f.t, http.StatusUnprocessableEntity, status)
	require.NotNil(f.t, said.Failure)
	failed, _, err := receipt.VerifyFailure(*said.Failure, tee.NewSimulatedVerifier(f.tee.PublicKey(), f.tee.Measurement()))
	require.NoError(f.t, err)
	require.Equal(f.t, kid, failed.KeyID)
	return failed.Reason
}

// A server of a fleet whose restore failed has no more use for its key: it
// is let go of at once, with the end of its decisions, and not at that end.
// A restore that was signed for lets go of nothing.
func TestRestorer_LetsGoOfTheKeyOfARestoreThatFailed(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	let := f.lettingGo(clock, nil)
	until := clock.Now().Add(15 * time.Minute)
	good, _ := f.deliverInRing(2, until)
	blob, dek, bad := f.seal(modelGenome(t))
	blob[len(blob)-3] ^= 0x01
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, bad+".genome"), blob, 0o644))
	f.redeliver(bad, dek, 2, until)
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(good).State, f.record(good).Error)
	require.Equal(t, StateFailed, f.record(bad).State)
	require.Equal(t, []letGo{{ids.KeyID(bad), until}}, *let)
	require.NotEmpty(t, f.saidFailed(bad))
}

// A server of a fleet goes on from a restore whose gate gave at least the
// verdict the policy asks for. One with less is no restore to go on from:
// it failed, under the TEE's signature, nothing of it is left, and the
// command that goes on is not run. The verdict stays on the restore's
// record.
func TestRestorer_AVerdictBelowTheLeastIsARestoreThatFailed(t *testing.T) {
	exact, near, off := []float32{1.5, -2}, []float32{1.5001, -2}, []float32{9, -2}
	for name, tc := range map[string]struct {
		least   string
		outputs []float32
		level   string
		says    string // why it failed; empty when it did not
	}{
		"off, and equivalent is asked":        {receipt.GateEquivalent, off, receipt.GateFail, "restorer: the gate's verdict is FAIL, and a move of the ring goes on from EQUIVALENT or better"},
		"equivalent, and equivalent is asked": {receipt.GateEquivalent, near, receipt.GateEquivalent, ""},
		"equivalent, and exact is asked":      {receipt.GateExact, near, receipt.GateEquivalent, "restorer: the gate's verdict is EQUIVALENT, and a move of the ring goes on from EXACT or better"},
		"exact, and exact is asked":           {receipt.GateExact, exact, receipt.GateExact, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
			after, notes := noting(t)
			gate := exactDoor(t)
			gate.Command = door(t, tc.outputs, []float32{0.25, 3})
			let := f.lettingGo(clock, func(c *Config) { c.Gate, c.RequireGate, c.AfterRestore = gate, tc.least, after })
			until := clock.Now().Add(15 * time.Minute)
			kid, _ := f.deliverInRing(2, until)
			f.r.work(context.Background())
			require.Equal(t, tc.level, f.record(kid).Gate.Level)
			if tc.says == "" {
				require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
				require.Empty(t, *let)
				require.Len(t, ran(t, notes), 1)
				return
			}
			require.Equal(t, StateFailed, f.record(kid).State)
			require.Equal(t, tc.says, f.saidFailed(kid))
			require.Equal(t, []letGo{{ids.KeyID(kid), until}}, *let)
			require.Empty(t, ran(t, notes), "the command that goes on ran on a restore that failed")
			left, err := os.ReadDir(f.restores)
			require.NoError(t, err)
			require.Empty(t, left, "nothing of the restore that failed is left")
		})
	}
}

// The least verdict is one a gate gives to a model that is right, and needs
// a gate that has to give one.
func TestNew_HoldsTheLeastVerdictToAGate(t *testing.T) {
	f := newFixture(t)
	gate := exactDoor(t)
	optional := *gate
	optional.Required = false
	for name, tc := range map[string]struct {
		least string
		gate  *GateConfig
		says  string
	}{
		"a verdict of a model that is not right": {receipt.GateFail, gate, `RequireGate "FAIL" (want EQUIVALENT or EXACT)`},
		"no verdict":                             {"exact", gate, `RequireGate "exact"`},
		"no gate":                                {receipt.GateExact, nil, "RequireGate needs a required gate"},
		"a gate that need not give one":          {receipt.GateExact, &optional, "RequireGate needs a required gate"},
	} {
		_, err := New(Config{BundleDir: f.bundles, RestoreDir: f.restores, Keys: f.keys, TEE: f.tee, Kind: tee.ProviderSimulated, Gate: tc.gate, RequireGate: tc.least})
		require.ErrorContains(t, err, tc.says, name)
	}
}

// A server that signed for a restore, and then could not go on from it, has
// closed it on its disk and says so: whoever asks for the receipt is told
// that the restore failed, and why, under the TEE's signature, and no more
// that it was done; the key is let go of. Of a key that no restore is told
// of here nothing is said.
func TestRestorer_ARestoreSignedForThatCouldNotBeGoneOnFrom(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	let := f.lettingGo(clock, nil)
	until := clock.Now().Add(15 * time.Minute)
	kid, dek := f.deliverInRing(2, until)
	f.r.work(context.Background())
	status, _ := f.asked(kid)
	require.Equal(t, http.StatusOK, status)

	clock.Step(time.Minute)
	const why = "the model's disk is full"
	require.NoError(t, CloseRing(f.restores, kid, clock.Now(), why))
	f.r.Fail(kid, why, clock.Now())
	require.Equal(t, why, f.saidFailed(kid))
	signed, rec, known := f.r.Receipt(kid)
	require.True(t, known)
	require.Nil(t, signed.Receipt, "the receipt of the restore is told of still")
	require.Equal(t, StateFailed, rec.State)
	require.Equal(t, why, rec.Error)
	require.True(t, rec.FinishedAt.Equal(clock.Now()))
	require.Equal(t, []letGo{{ids.KeyID(kid), until}}, *let)

	f.r.Fail("genome-aaaaaaaaaaaa-g9-bbbbbbbbbbbb", why, clock.Now())
	require.Len(t, f.r.Records(), 1)
	require.Len(t, *let, 1, "a key no restore is told of here is let go of")

	// A share released under a decision taken since gives the key again: it
	// is restored anew.
	f.keys.EraseSealing(ids.KeyID(kid))
	f.redeliver(kid, dek, 2, until.Add(time.Hour))
	f.r.work(context.Background())
	status, _ = f.asked(kid)
	require.Equal(t, http.StatusOK, status)
}

// When the key came again before the restore of its earlier decisions was
// found to have come to nothing, the custodians of the newer ones wait for
// a restore of their own: they hear nothing of the earlier one, the key is
// kept, and it is restored now.
func TestRestorer_AFailureGivesWayToTheKeyThatCameAgain(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	let := f.lettingGo(clock, nil)
	kid, dek := f.deliverInRing(2, clock.Now().Add(15*time.Minute))
	f.r.work(context.Background())
	clock.Step(15 * time.Minute)
	f.keys.EraseSealing(ids.KeyID(kid)) // the receiver's, at the end
	f.redeliver(kid, dek, 2, clock.Now().Add(15*time.Minute))
	require.NoError(t, CloseRing(f.restores, kid, clock.Now(), "the model's disk is full"))
	f.r.Fail(kid, "the model's disk is full", clock.Now())
	require.Empty(t, *let, "the key that came again is let go of")
	require.Equal(t, StateWaiting, f.record(kid).State)
	select {
	case <-f.r.wake:
	default:
		t.Fatal("the restore loop was not stirred")
	}
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State, f.record(kid).Error)
	status, _ := f.asked(kid)
	require.Equal(t, http.StatusOK, status)
}
