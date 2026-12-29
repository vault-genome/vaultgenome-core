// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package incident

import (
	"encoding/hex"
	stderrors "errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/chain/chaintest"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// ---- test fixtures --------------------------------------------------------

type fixtures struct {
	svc         *Service
	ch          *chain.PersistentChain
	store       *keys.InMemoryStore
	clock       *shared_time.FakeClock
	auditKID    ids.KeyID
	invalidated []invalidateCall
}

type invalidateCall struct {
	SessionID ids.SessionID
	Reason    string
}

func newFixtures(t *testing.T) *fixtures {
	t.Helper()
	fc := shared_time.NewFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	store := keys.NewInMemoryStore(fc)

	auditKID := ids.KeyID("incident-audit-g1")
	_, err := store.GenerateSigning(auditKID, keys.PurposeSigningAudit)
	require.NoError(t, err)

	ch := chaintest.New()

	f := &fixtures{
		ch:       ch,
		store:    store,
		clock:    fc,
		auditKID: auditKID,
	}
	invalidator := SessionInvalidatorFunc(func(sid ids.SessionID, reason string) error {
		f.invalidated = append(f.invalidated, invalidateCall{SessionID: sid, Reason: reason})
		return nil
	})

	svc, err := NewService(ServiceOptions{
		AuditChain:         ch,
		AuditSigner:        store,
		AuditKeyID:         auditKID,
		Clock:              fc,
		SessionInvalidator: invalidator,
	})
	require.NoError(t, err)
	f.svc = svc
	return f
}

func goodTrigger() Trigger {
	return Trigger{
		SessionID:  ids.SessionID("session-abc"),
		ManifestID: ids.ManifestID("manifest-xyz"),
		Code:       "op.attestation_valid",
		Detail:     "attestation quote signature verification failed",
	}
}

// ---- constructor refusals -------------------------------------------------

func TestNewService_MissingAuditChain(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	_, err := NewService(ServiceOptions{
		AuditChain:         nil,
		AuditSigner:        f.store,
		AuditKeyID:         f.auditKID,
		Clock:              f.clock,
		SessionInvalidator: SessionInvalidatorFunc(func(ids.SessionID, string) error { return nil }),
	})
	require.Error(t, err)
	require.Equal(t, CodeMissingAuditChain, shared_errors.CodeOf(err))
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
}

func TestNewService_MissingAuditSigner(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	_, err := NewService(ServiceOptions{
		AuditChain:         f.ch,
		AuditSigner:        nil,
		AuditKeyID:         f.auditKID,
		Clock:              f.clock,
		SessionInvalidator: SessionInvalidatorFunc(func(ids.SessionID, string) error { return nil }),
	})
	require.Error(t, err)
	require.Equal(t, CodeMissingAuditSigner, shared_errors.CodeOf(err))
}

func TestNewService_MissingAuditKeyID(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	_, err := NewService(ServiceOptions{
		AuditChain:         f.ch,
		AuditSigner:        f.store,
		AuditKeyID:         "",
		Clock:              f.clock,
		SessionInvalidator: SessionInvalidatorFunc(func(ids.SessionID, string) error { return nil }),
	})
	require.Error(t, err)
	require.Equal(t, CodeMissingAuditKeyID, shared_errors.CodeOf(err))
}

func TestNewService_MissingClock(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	_, err := NewService(ServiceOptions{
		AuditChain:         f.ch,
		AuditSigner:        f.store,
		AuditKeyID:         f.auditKID,
		Clock:              nil,
		SessionInvalidator: SessionInvalidatorFunc(func(ids.SessionID, string) error { return nil }),
	})
	require.Error(t, err)
	require.Equal(t, CodeMissingClock, shared_errors.CodeOf(err))
}

func TestNewService_MissingSessionInvalidator(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	_, err := NewService(ServiceOptions{
		AuditChain:         f.ch,
		AuditSigner:        f.store,
		AuditKeyID:         f.auditKID,
		Clock:              f.clock,
		SessionInvalidator: nil,
	})
	require.Error(t, err)
	require.Equal(t, CodeMissingSessionInvalidator, shared_errors.CodeOf(err))
}

func TestNewService_UsesDefaultAuditPrefixWhenEmpty(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	require.Equal(t, DefaultAuditIDPrefix, f.svc.auditPrefix)
}

func TestNewService_RespectsCustomAuditPrefix(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	customPrefix := "audit-inc-test-"
	svc, err := NewService(ServiceOptions{
		AuditChain:         f.ch,
		AuditSigner:        f.store,
		AuditKeyID:         f.auditKID,
		Clock:              f.clock,
		SessionInvalidator: SessionInvalidatorFunc(func(ids.SessionID, string) error { return nil }),
		AuditIDPrefix:      customPrefix,
	})
	require.NoError(t, err)
	require.Equal(t, customPrefix, svc.auditPrefix)
}

// ---- per-call refusals ----------------------------------------------------

func TestHandleValidationHardFail_RefusesMissingSessionID(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	trig := goodTrigger()
	trig.SessionID = ""
	_, err := f.svc.HandleValidationHardFail(trig)
	require.Error(t, err)
	require.Equal(t, CodeMissingSessionID, shared_errors.CodeOf(err))
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
	require.Equal(t, 0, f.ch.Len(), "no audit events on refused call")
	require.Empty(t, f.invalidated)
}

func TestHandleValidationHardFail_RefusesMissingCode(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	trig := goodTrigger()
	trig.Code = ""
	_, err := f.svc.HandleValidationHardFail(trig)
	require.Error(t, err)
	require.Equal(t, CodeMissingCode, shared_errors.CodeOf(err))
	require.Equal(t, 0, f.ch.Len(), "no audit events on refused call")
	require.Empty(t, f.invalidated)
}

// ---- what a call does -----------------------------------------------------

func TestHandleValidationHardFail_HappyPath(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	trig := goodTrigger()

	res, err := f.svc.HandleValidationHardFail(trig)
	require.NoError(t, err)
	require.NotNil(t, res)

	require.Equal(t, trig.SessionID, res.SessionID)
	require.Equal(t, trig.ManifestID, res.ManifestID)
	require.True(t, res.SessionInvalidated)
	require.Empty(t, res.InvalidationFailedCode)
	require.NotEmpty(t, res.DetectedEventID)
	require.NotEmpty(t, res.TerminatedEventID)
	require.NotEqual(t, res.DetectedEventID, res.TerminatedEventID)

	// Chain: [DETECTED, TERMINATED], in order.
	require.Equal(t, 2, f.ch.Len())
	evt0, ok := audittest.EventAt(t, f.ch, 0)
	require.True(t, ok)
	require.Equal(t, audit_event.KindIncidentDetected, evt0.Kind)
	require.Equal(t, res.DetectedEventID, evt0.EventID)

	evt1, ok := audittest.EventAt(t, f.ch, 1)
	require.True(t, ok)
	require.Equal(t, audit_event.KindIncidentTerminated, evt1.Kind)
	require.Equal(t, res.TerminatedEventID, evt1.EventID)
	require.Equal(t, trig.SessionID, evt1.SessionID)
	require.Equal(t, trig.ManifestID, evt1.ManifestID)

	// The session was invalidated once, with the scenario as the reason.
	require.Equal(t, []invalidateCall{{SessionID: trig.SessionID, Reason: "validation_hard_fail"}}, f.invalidated)

	// Chain verifies under the same keystore.
	require.NoError(t, f.ch.Verify(f.store))
}

// ---- side-effect ordering -------------------------------------------------

func TestHandleValidationHardFail_DetectedBeforeSideEffects(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	// The invalidator sees how long the chain is at the moment it is called:
	// DETECTED is on it, and TERMINATED is not.
	var chainLenAtInvalidate int
	f.svc.invalidator = SessionInvalidatorFunc(func(ids.SessionID, string) error {
		chainLenAtInvalidate = f.ch.Len()
		return nil
	})

	_, err := f.svc.HandleValidationHardFail(goodTrigger())
	require.NoError(t, err)

	require.Equal(t, 1, chainLenAtInvalidate, "DETECTED must be on chain at invalidate time; TERMINATED must NOT be")
	require.Equal(t, 2, f.ch.Len(), "final chain length is 2 (DETECTED + TERMINATED)")
}

// ---- chain.Append failure survivorship ------------------------------------

// failingChain is a test double that fails on a configurable Append
// index. Other methods are no-ops suitable for error-path tests.
type failingChain struct {
	failOnIndex int // zero-based index of the Append call that fails
	calls       int
	events      []audit_event.AuditEvent
}

func (c *failingChain) Append(evt audit_event.AuditEvent, _ keys.Signer) (audit_event.AuditEvent, error) {
	idx := c.calls
	c.calls++
	if idx == c.failOnIndex {
		return audit_event.AuditEvent{}, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			"chain test double: append refused",
			nil,
		)
	}
	// Provide a deterministic EventID so Result comparisons are stable.
	if evt.EventID == "" {
		evt.EventID = ids.AuditEventID("fake-evt")
	}
	c.events = append(c.events, evt)
	return evt, nil
}

func (c *failingChain) Verify(keys.Resolver) error { return nil }
func (c *failingChain) Tip() []byte                { return make([]byte, audit_event.HashSize) }
func (c *failingChain) Len() int                   { return len(c.events) }
func (c *failingChain) EventAt(i int) (audit_event.AuditEvent, bool, error) {
	if i < 0 || i >= len(c.events) {
		return audit_event.AuditEvent{}, false, nil
	}
	return c.events[i], true, nil
}
func (c *failingChain) Events() ([]audit_event.AuditEvent, error) { return c.events, nil }

func TestHandleValidationHardFail_DetectedAppendFails_NoSideEffects(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	fc0 := &failingChain{failOnIndex: 0}
	f.svc.chain = fc0

	res, err := f.svc.HandleValidationHardFail(goodTrigger())
	require.Error(t, err)
	require.Nil(t, res)
	require.Equal(t, shared_errors.CodeResourceExhausted, shared_errors.CodeOf(err))
	require.Empty(t, f.invalidated, "detection append refused → invalidator must NOT run")
	require.Equal(t, 0, fc0.Len())
}

func TestHandleValidationHardFail_TerminatedAppendFails_SideEffectsStillRan(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	fc1 := &failingChain{failOnIndex: 1} // DETECTED append ok; TERMINATED refused.
	f.svc.chain = fc1

	res, err := f.svc.HandleValidationHardFail(goodTrigger())
	require.Error(t, err, "terminated append refused → surface error")
	require.Nil(t, res)
	require.Len(t, f.invalidated, 1, "DETECTED ok → invalidator ran")
	require.Equal(t, 1, fc1.Len(), "DETECTED survives on chain")
	first, ok := audittest.EventAt(t, fc1, 0)
	require.True(t, ok)
	require.Equal(t, audit_event.KindIncidentDetected, first.Kind)
}

// ---- invalidator-error survivorship ---------------------------------------

func TestHandleValidationHardFail_InvalidatorClassifiedFailure_IsRecordedAndDoesNotAbort(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	// Replace the invalidator with one that returns a classified error.
	f.svc.invalidator = SessionInvalidatorFunc(func(ids.SessionID, string) error {
		return shared_errors.Integrity("session.registry_broken", "registry unreachable", nil)
	})

	res, err := f.svc.HandleValidationHardFail(goodTrigger())
	require.NoError(t, err, "invalidator errors are recorded, not short-circuiting")
	require.NotNil(t, res)
	require.False(t, res.SessionInvalidated)
	require.Equal(t, "session.registry_broken", res.InvalidationFailedCode)

	// TERMINATED still emitted (chain length 2) and chain verifies.
	require.Equal(t, 2, f.ch.Len())
	require.NoError(t, f.ch.Verify(f.store))
}

func TestHandleValidationHardFail_InvalidatorUncategorisedFailure_FallsBackToStableCode(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	f.svc.invalidator = SessionInvalidatorFunc(func(ids.SessionID, string) error {
		return stderrors.New("registry: network timeout")
	})

	res, err := f.svc.HandleValidationHardFail(goodTrigger())
	require.NoError(t, err)
	require.NotNil(t, res)
	require.False(t, res.SessionInvalidated)
	require.Equal(t, "incident.invalidator_failed", res.InvalidationFailedCode,
		"uncategorised invalidator failures must fall back to a stable code")
}

// ---- monotonic IDs across repeated calls ----------------------------------

func TestHandle_MintsDistinctEventIDsAcrossCalls(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)

	res1, err := f.svc.HandleValidationHardFail(goodTrigger())
	require.NoError(t, err)
	res2, err := f.svc.HandleValidationHardFail(goodTrigger())
	require.NoError(t, err)

	require.NotEqual(t, res1.DetectedEventID, res2.DetectedEventID)
	require.NotEqual(t, res1.TerminatedEventID, res2.TerminatedEventID)
	require.NotEqual(t, res1.DetectedEventID, res2.TerminatedEventID)
	require.NotEqual(t, res1.TerminatedEventID, res2.DetectedEventID)

	// And the chain carries all four events.
	require.Equal(t, 4, f.ch.Len())
	require.NoError(t, f.ch.Verify(f.store))
}

// ---- payload shape (canonical-JSON) --------------------------------------

// Both events of a refusal, byte for byte: the payloads as they are written,
// and the hashes, which are over every other field and over the event before.
// The clock stands still, and the key comes from a fixed seed.
func TestHandleValidationHardFail_TheBytesOfBothEvents(t *testing.T) {
	t.Parallel()
	fc := shared_time.NewFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	store := keys.NewInMemoryStore(fc)
	auditKID := ids.KeyID("incident-audit-g1")
	_, err := store.RegisterSigningFromSeed(auditKID, keys.PurposeSigningAudit, []byte("the seed of this test, 32 bytes."))
	require.NoError(t, err)
	ch := chaintest.New()
	svc, err := NewService(ServiceOptions{
		AuditChain: ch, AuditSigner: store, AuditKeyID: auditKID, Clock: fc,
		SessionInvalidator: SessionInvalidatorFunc(func(ids.SessionID, string) error { return nil }),
	})
	require.NoError(t, err)
	_, err = svc.HandleValidationHardFail(Trigger{
		SessionID: "session-abc", ManifestID: "manifest-xyz", Code: "op.session_valid", Detail: "release refused: validation_fail",
	})
	require.NoError(t, err)

	require.Equal(t, 2, ch.Len())
	for i, want := range []struct{ payload, hash string }{
		{
			`{"code":"op.session_valid","detail":"release refused: validation_fail","manifest_id":"manifest-xyz","scenario":"validation_hard_fail","session_id":"session-abc","severity":"error"}`,
			"6b26223bee0792b57f045d80a8c70147c79537e5eb515033e5c808588a84b56a",
		},
		{
			`{"detected_event_id":"audit-incident-detected-0000000000000001","manifest_id":"manifest-xyz","scenario":"validation_hard_fail","session_id":"session-abc","session_invalidated":true,"severity":"error","zeroized":false}`,
			"6675913bce2d6624dd9dcc71bb0d0473faf32209800cb2490380f1148c5ee072",
		},
	} {
		evt, ok := audittest.EventAt(t, ch, i)
		require.True(t, ok)
		require.Equal(t, want.payload, string(evt.Payload))
		require.Equal(t, want.hash, hex.EncodeToString(evt.Hash))
	}
}

func TestTerminatedPayload_RecordsInvalidationFailureCode(t *testing.T) {
	t.Parallel()
	f := newFixtures(t)
	f.svc.invalidator = SessionInvalidatorFunc(func(ids.SessionID, string) error {
		return shared_errors.Integrity("session.registry_broken", "registry unreachable", nil)
	})
	_, err := f.svc.HandleValidationHardFail(goodTrigger())
	require.NoError(t, err)

	evt, ok := audittest.EventAt(t, f.ch, 1)
	require.True(t, ok)
	require.Equal(t, audit_event.KindIncidentTerminated, evt.Kind)

	payload := string(evt.Payload)
	require.Contains(t, payload, `"session_invalidated":false`)
	require.Contains(t, payload, `"invalidation_failed_code":"session.registry_broken"`)
}
