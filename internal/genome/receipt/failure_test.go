// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package receipt

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

func sampleFailure(m tee.Measurement) Failure {
	return Failure{Schema: FailureSchema, KeyID: "genome-x", DestinationKind: string(tee.ProviderSimulated),
		DestinationMeasurement: hex.EncodeToString(m), Reason: "restorer: the gate backend could not run: exit status 1",
		FailedAt: time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)}
}

// A destination's word that its restore failed is signed by its TEE and
// verified under it, as a receipt is — under another challenge, so that
// neither is taken for the other.
func TestFailure_SignedAndVerifiedUnderTheDestinationsTEE(t *testing.T) {
	t.Parallel()
	dest := simulated(t, 1)
	verifier := tee.NewSimulatedVerifier(dest.PublicKey(), dest.Measurement())
	want := sampleFailure(dest.Measurement())
	signed, err := SignFailure(want, dest)
	require.NoError(t, err)
	got, m, err := VerifyFailure(signed, verifier)
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, dest.Measurement(), m)

	// Not a receipt: its Evidence is over another challenge.
	_, _, err = Verify(Signed{Receipt: signed.Failure, Evidence: signed.Evidence}, verifier)
	require.Error(t, err)
	// And a receipt is no failure.
	r, err := Sign(sample(dest.Measurement()), dest)
	require.NoError(t, err)
	_, _, err = VerifyFailure(SignedFailure{Failure: r.Receipt, Evidence: r.Evidence}, verifier)
	require.ErrorContains(t, err, "does not verify")

	// Another TEE's word on this destination's measurement: refused.
	other := simulated(t, 2)
	lying, err := SignFailure(sampleFailure(dest.Measurement()), other)
	require.NoError(t, err)
	_, _, err = VerifyFailure(lying, tee.NewSimulatedVerifier(other.PublicKey(), other.Measurement()))
	require.ErrorContains(t, err, "names measurement")
}

// What a failure carries is held to its form, and its bytes are one
// document: an unknown field, or anything after the document — a closing
// brace too —, is refused.
func TestFailure_HeldToItsForm(t *testing.T) {
	t.Parallel()
	m := simulated(t, 1).Measurement()
	for name, edit := range map[string]func(*Failure){
		"another schema":        func(f *Failure) { f.Schema = "vault-genome/restore-failure/v0" },
		"no key":                func(f *Failure) { f.KeyID = "" },
		"no kind":               func(f *Failure) { f.DestinationKind = "" },
		"a measurement not hex": func(f *Failure) { f.DestinationMeasurement = "zz" },
		"no reason":             func(f *Failure) { f.Reason = "" },
		"a reason of two lines": func(f *Failure) { f.Reason = "one\ntwo" },
		"a reason too long":     func(f *Failure) { f.Reason = strings.Repeat("r", MaxFailureReason+1) },
		"no time":               func(f *Failure) { f.FailedAt = time.Time{} },
	} {
		f := sampleFailure(m)
		edit(&f)
		_, err := f.Marshal()
		require.Error(t, err, name)
	}
	good, err := sampleFailure(m).Marshal()
	require.NoError(t, err)
	_, err = ParseFailure(good)
	require.NoError(t, err)
	for name, raw := range map[string]string{
		"an unknown field":         strings.Replace(string(good), `{"schema"`, `{"more":1,"schema"`, 1),
		"a second document":        string(good) + string(good),
		"a closing brace after it": string(good) + "}",
	} {
		_, err := ParseFailure([]byte(raw))
		require.Error(t, err, name)
	}
}

// A reason is fitted to what a failure carries: one line, within the
// bound, with no character cut in two.
func TestFailureReason_FitsOneLineWithinTheBound(t *testing.T) {
	t.Parallel()
	require.Equal(t, "a b c", FailureReason("a\n b\t\tc "))
	long := strings.Repeat("é", MaxFailureReason)
	got := FailureReason(long)
	require.LessOrEqual(t, len(got), 2048)
	begins, ends, cut := strings.Cut(got, " … ")
	require.True(t, cut)
	require.Equal(t, strings.Repeat("é", 680), begins)
	require.Equal(t, strings.Repeat("é", 341), ends)
}
