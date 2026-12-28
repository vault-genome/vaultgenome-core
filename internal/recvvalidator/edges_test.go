// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package recvvalidator

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/validation_result"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// The operational dimension passes by the one word for it. Until 2026-12-27 a
// verdict that was neither a fail nor a conditional one was taken for a pass,
// and an unknown one of any other dimension for a fail.
func TestAggregate_AnUnknownOperationalVerdictIsNoPass(t *testing.T) {
	t.Parallel()
	for _, said := range []validation_result.Verdict{"", "PASS", "UnknownFutureState"} {
		require.Equal(t, validation_result.VerdictFail, Aggregate(map[validation_result.Dimension]validation_result.DimensionVerdict{
			validation_result.DimensionOperational: dv(said),
		}), "%q", said)
	}
}

// Each way in which a set is not whole has its own reason: what the manifest
// expects is the measure, however well the two counts agree.
func TestCheckRecvReassemblyCoverage_SaysWhatIsMissing(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		coverage ReassemblyCoverage
		says     string
	}{
		{ReassemblyCoverage{Expected: 99, Admitted: 99}, "does not match bootstrap manifest expected disclosure count"},
		{ReassemblyCoverage{Expected: 3, Admitted: 0}, "zero disclosures"},
		{ReassemblyCoverage{Expected: 3, Admitted: -1}, "zero disclosures"},
		{ReassemblyCoverage{Expected: 3, Admitted: 1}, "a partial set"},
		{ReassemblyCoverage{Expected: 3, Admitted: 4}, "more than the manifest expects"},
	} {
		f := newRecvFixtures(t)
		f.inputs.Coverage = c.coverage
		ok, reason := CheckRecvReassemblyCoverage(f.inputs)
		require.False(t, ok, "%+v", c.coverage)
		require.Contains(t, reason, c.says, "%+v", c.coverage)
	}
}

// The shortest window is a window: it is open at the moment of issue, and
// closed at its end.
func TestCheckRecvAttestationTTL_TheShortestWindow(t *testing.T) {
	t.Parallel()
	f := newRecvFixtures(t)
	f.inputs.Attestation.TTL = 1
	f.inputs.Now = f.inputs.Attestation.IssuedAt
	ok, reason := CheckRecvAttestationTTL(f.inputs)
	require.True(t, ok, reason)
	f.inputs.Now = f.inputs.Now.Add(1)
	ok, reason = CheckRecvAttestationTTL(f.inputs)
	require.False(t, ok)
	require.Contains(t, reason, "expired")
}

// A result is not dated before what it was asked at, even where the clock
// went back in between.
func TestValidate_AClockThatWentBack(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	asked := f.recvFixtures.inputs.Now.UTC()
	f.service.clock = shared_time.NewFakeClock(asked.Add(-time.Minute))
	result, err := f.service.Validate(ValidateInputs{OperationalInputs: f.recvFixtures.inputs})
	require.NoError(t, err)
	require.Equal(t, asked, result.ValidatedAt)
	completed, ok := audittest.EventAt(t, f.chain, 1)
	require.True(t, ok)
	require.Equal(t, asked, completed.OccurredAt)
}

// Each event and each result has a number of its own, in the order in which
// they came: what a second run writes of the same attempt is told from the
// first's.
func TestValidate_NumbersWhatItWrites(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	var written []string
	for range 2 {
		result, err := f.service.Validate(ValidateInputs{OperationalInputs: f.recvFixtures.inputs})
		require.NoError(t, err)
		require.Len(t, result.Evidence, 2)
		written = append(written, result.Evidence[0].AuditEventID.String(), result.ValidationResultID.String(), result.Evidence[1].AuditEventID.String())
	}
	attempt := "vr-recv-" + f.recvFixtures.inputs.BootstrapManifest.BootstrapID.String()
	require.Equal(t, []string{
		"audit-recv-val-start-0000000000000001", attempt + "-0000000000000002", "audit-recv-val-done-0000000000000003",
		"audit-recv-val-start-0000000000000004", attempt + "-0000000000000005", "audit-recv-val-done-0000000000000006",
	}, written)
}
