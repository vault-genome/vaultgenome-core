// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package incident

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain/chaintest"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// TestHandle_ClockRewindDoesNotPredateTermination proves that a clock
// stepping backwards between detection and termination — here rewound by
// the invalidator while the side effects run — cannot produce a
// TERMINATED record earlier than its DETECTED one: the termination time
// is clamped to the detection time on the result and on the chain.
func TestHandle_ClockRewindDoesNotPredateTermination(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC)
	fc := shared_time.NewFakeClock(start)
	store := keys.NewInMemoryStore(fc)
	auditKID := ids.KeyID("incident-audit-g1")
	_, err := store.GenerateSigning(auditKID, keys.PurposeSigningAudit)
	require.NoError(t, err)
	ch := chaintest.New()

	svc, err := NewService(ServiceOptions{
		AuditChain:  ch,
		AuditSigner: store,
		AuditKeyID:  auditKID,
		Clock:       fc,
		SessionInvalidator: SessionInvalidatorFunc(func(ids.SessionID, string) error {
			fc.SetNow(start.Add(-time.Hour))
			return nil
		}),
	})
	require.NoError(t, err)

	res, err := svc.HandleValidationHardFail(goodTrigger())
	require.NoError(t, err)
	require.Equal(t, start, res.DetectedAt)
	require.Equal(t, res.DetectedAt, res.TerminatedAt, "termination is clamped to detection")
	require.True(t, res.SessionInvalidated)

	require.Equal(t, 2, ch.Len())
	detected, ok := audittest.EventAt(t, ch, 0)
	require.True(t, ok)
	terminated, ok := audittest.EventAt(t, ch, 1)
	require.True(t, ok)
	require.Equal(t, audit_event.KindIncidentDetected, detected.Kind)
	require.Equal(t, audit_event.KindIncidentTerminated, terminated.Kind)
	require.Equal(t, detected.OccurredAt, terminated.OccurredAt)
	require.False(t, terminated.OccurredAt.Before(detected.OccurredAt))
	require.NoError(t, ch.Verify(store))
}
