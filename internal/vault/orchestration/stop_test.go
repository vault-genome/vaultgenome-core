// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package orchestration

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/chain/chaintest"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/attestation_result"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/release_decision"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/session_object"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/validation_result"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	valservice "github.com/vault-genome/vaultgenome-core/internal/validation/service"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/internal/vault/trust"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// stopHarness is a harness whose operator's stop list the test sets, and says
// how often it was held.
type stopHarness struct {
	*harness
	list    revocation.List
	unread  error
	held    bool
	holds   int
	unasked bool // a question to the list that nothing held
}

func newStopHarness(t *testing.T) *stopHarness {
	t.Helper()
	return newStopHarnessOver(t, nil)
}

func newStopHarnessOver(t *testing.T, log chain.Chain) *stopHarness {
	t.Helper()
	s := &stopHarness{list: revocation.List{Serial: 3}}
	s.harness = newHarness(t, log, func(o *AuthorityOptions) {
		o.StopList = func() (revocation.List, error) {
			s.unasked = s.unasked || !s.held
			return s.list, s.unread
		}
		o.StopHold = func() func() {
			require.False(t, s.held, "the list is held once at a time: whoever puts another one in force would wait for ever")
			s.held = true
			s.holds++
			return func() { s.held = false }
		}
	})
	return s
}

// toDisclosure is a flow that has its session.
func (s *stopHarness) toDisclosure(t *testing.T, id string) *Flow {
	t.Helper()
	f, err := s.authority.Intake(s.request(id, "gate"), nil)
	require.NoError(t, err)
	dec, err := f.Admit(s.peer, 10*time.Minute)
	require.NoError(t, err)
	require.True(t, dec.Allowed)
	_, err = f.IssueSession(10 * time.Minute)
	require.NoError(t, err)
	return f
}

// payload is what the idx-th record from the end says.
func (s *stopHarness) payload(t *testing.T, fromEnd int) (audit_event.AuditEvent, map[string]any) {
	t.Helper()
	e, _ := audittest.EventAt(t, s.chain, s.chain.Len()-fromEnd)
	var said map[string]any
	require.NoError(t, json.Unmarshal(e.Payload, &said))
	return e, said
}

// The operator's stop reaches a request that was admitted before it. Nothing
// of the model goes to the worker any more: the denial is on the record, the
// session ends, and the request has its signed refusal.
func TestFlow_AStopBeforeTheDisclosure(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		list   revocation.List
		reason string
	}{
		"everything is stopped": {revocation.List{Serial: 4, StopAll: true, Reason: "drill"}, trust.ReasonOperatorStop},
		"what the worker runs is revoked": {revocation.List{Serial: 4, Reason: "drill", RevokedMeasurements: map[string][]string{
			string(tee.ProviderSimulated): {hex.EncodeToString(make([]byte, 32))}}}, trust.ReasonMeasurementRevoked},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newStopHarness(t)
			f := s.toDisclosure(t, "req-1")
			first := f.Trust()
			s.list = tc.list

			weights := []Component{{ID: "descriptor", Plaintext: []byte("weights")}}
			msgs, err := f.Disclose(weights)
			require.Nil(t, msgs)
			require.Equal(t, CodeTrustWithdrawn, shared_errors.CodeOf(err))
			require.Equal(t, shared_errors.CategoryAuthority, shared_errors.CategoryOf(err))
			require.ErrorContains(t, err, "drill")
			require.Equal(t, make([]byte, 7), weights[0].Plaintext, "what was not disclosed is wiped all the same")
			require.Equal(t, StateRelease, f.State())

			now := f.Trust()
			require.False(t, now.Allowed)
			require.Equal(t, tc.reason, now.Reason)
			require.Equal(t, tc.list.Under(), now.Under)
			require.NotEqual(t, first.Result.AttestationID, now.Result.AttestationID)
			require.Equal(t, attestation_result.OutcomeDeny, now.Result.Outcome)
			require.NoError(t, now.Result.VerifySignature(s.store))
			require.Equal(t, f.Request().RequestID, now.Result.RequestID)

			_, err = f.Disclose(weights)
			require.Equal(t, CodeIllegalTransition, shared_errors.CodeOf(err), "nothing is disclosed after a denial")
			_, err = f.IssueManifest(ManifestParams{})
			require.Equal(t, CodeIllegalTransition, shared_errors.CodeOf(err))

			d, err := f.Decide()
			require.NoError(t, err)
			require.False(t, d.Release)
			require.Equal(t, release_decision.ReasonTrustDenied, d.Reason)
			require.Equal(t, now.Result.AttestationID, d.AttestationID)
			require.Empty(t, d.SessionID)
			require.NoError(t, d.VerifySignature(s.store))
			final, err := f.Seal()
			require.NoError(t, err)
			require.Equal(t, StateIncidentTerminated, final)

			require.Equal(t, []string{"REQUEST_RECEIVED", "TRUST_EVALUATED", "SESSION_ISSUED", "TRUST_EVALUATED", "SESSION_INVALIDATED", "RELEASE_DECIDED"}, kinds(t, s.chain))
			require.NoError(t, s.chain.Verify(s.audit))
			e, said := s.payload(t, 3)
			require.Equal(t, f.SessionID(), e.SessionID)
			require.Equal(t, "deny", said["outcome"])
			require.Equal(t, tc.reason, said["reason"])
			require.EqualValues(t, 4, said["stop_serial"])
			require.Equal(t, tc.list.Under().StopSHA256, said["stop_sha256"])
			require.Equal(t, s.peer.RemoteAddr, said["remote_addr"])
			require.NotEmpty(t, said["evidence_at"])
			_, said = s.payload(t, 2)
			require.Equal(t, tc.reason, said["reason"])
			e, said = s.payload(t, 1)
			require.Equal(t, f.SessionID(), e.SessionID)
			require.EqualValues(t, 4, said["stop_serial"])
			require.Equal(t, tc.list.Under().StopSHA256, said["stop_sha256"])
			v := f.Snapshot()
			require.Equal(t, session_object.StateInvalidated, v.Session.State)
			require.Equal(t, attestation_result.OutcomeDeny, v.Attestation.Outcome)
			require.Nil(t, v.Incident, "a stop of the operator's is no incident")
			require.Nil(t, v.Abort)
			require.False(t, s.unasked, "the list is held from the question to the record of what was let go")
			require.Equal(t, 3, s.holds)
		})
	}
}

// toDecision is a flow whose candidate was validated with that verdict.
func (s *stopHarness) toDecision(t *testing.T, id string, dims map[validation_result.Dimension]valservice.EvaluatedDimension) *Flow {
	t.Helper()
	f := s.driveToValidation(t, id)
	_, err := f.Validate(ValidateParams{Verdicts: dims})
	require.NoError(t, err)
	return f
}

// A stop that comes while the worker answers keeps the answer in the vault.
func TestFlow_AStopBeforeTheRelease(t *testing.T) {
	t.Parallel()
	s := newStopHarness(t)
	f := s.toDecision(t, "req-1", passDims())
	s.list = revocation.List{Serial: 4, StopAll: true, Reason: "drill"}

	d, err := f.Decide()
	require.NoError(t, err)
	require.False(t, d.Release)
	require.Equal(t, release_decision.ReasonTrustDenied, d.Reason)
	require.Equal(t, f.Trust().Result.AttestationID, d.AttestationID)
	require.Equal(t, trust.ReasonOperatorStop, f.Trust().Reason)
	require.Empty(t, d.ValidationResultID, "the refusal rests on the denial alone")
	require.NoError(t, d.Validate())
	final, err := f.Seal()
	require.NoError(t, err)
	require.Equal(t, StateIncidentTerminated, final)

	got := kinds(t, s.chain)
	require.Equal(t, []string{"VALIDATION_COMPLETED", "TRUST_EVALUATED", "SESSION_INVALIDATED", "RELEASE_DECIDED"}, got[len(got)-4:])
	e, said := s.payload(t, 1)
	require.Equal(t, f.SessionID(), e.SessionID)
	require.Equal(t, f.ManifestID(), e.ManifestID)
	require.EqualValues(t, 4, said["stop_serial"])
	require.NotContains(t, said, "validation_result_id")
	require.Nil(t, f.Snapshot().Incident)
	require.False(t, s.unasked)
	require.False(t, s.held)

	// An answer that is released says under which list: a newer one than the
	// peer was admitted under may be in force by then.
	s = newStopHarness(t)
	f = s.toDecision(t, "req-2", passDims())
	s.list = revocation.List{Serial: 9}
	d, err = f.Decide()
	require.NoError(t, err)
	require.True(t, d.Release)
	_, said = s.payload(t, 1)
	require.EqualValues(t, 9, said["stop_serial"])
	require.True(t, f.Trust().Allowed)

	// One that is refused by its validation is refused by that, stop or no
	// stop: the list is not asked.
	s = newStopHarness(t)
	dims := passDims()
	dims[validation_result.DimensionBehavioral] = valservice.EvaluatedDimension{Evaluator: "equivalence-ladder",
		Verdict: validation_result.DimensionVerdict{Verdict: validation_result.VerdictFail, Threshold: 1}}
	f = s.toDecision(t, "req-3", dims)
	s.list, s.unread = revocation.List{}, errors.New("no list")
	d, err = f.Decide()
	require.NoError(t, err)
	require.Equal(t, release_decision.ReasonValidationFail, d.Reason)
	_, said = s.payload(t, 1)
	require.NotContains(t, said, "stop_serial")
}

// A list that cannot be asked again lets nothing go, and neither does a log
// that does not take the denial.
func TestFlow_AStopListThatCannotBeAskedAgain(t *testing.T) {
	t.Parallel()
	s := newStopHarness(t)
	f := s.toDisclosure(t, "req-1")
	s.unread = errors.New("the disk is gone")
	_, err := f.Disclose([]Component{{ID: "descriptor", Plaintext: []byte("weights")}})
	require.Equal(t, trust.CodeStopListUnavailable, shared_errors.CodeOf(err))
	require.Equal(t, StateDisclosure, f.State())
	require.Equal(t, 0, len(f.Snapshot().Disclosures))
	require.False(t, s.held)

	s = newStopHarness(t)
	f = s.toDecision(t, "req-2", passDims())
	s.unread = errors.New("the disk is gone")
	_, err = f.Decide()
	require.Equal(t, trust.CodeStopListUnavailable, shared_errors.CodeOf(err))
	require.Nil(t, f.Decision())
	require.False(t, s.held)

	for _, what := range []audit_event.Kind{audit_event.KindTrustEvaluated, audit_event.KindSessionInvalidated} {
		log := &choosyChain{Chain: chaintest.New()}
		s = newStopHarnessOver(t, log)
		f = s.toDisclosure(t, "req-3")
		s.list, log.refuses = revocation.List{Serial: 4, StopAll: true}, what
		msgs, err := f.Disclose([]Component{{ID: "descriptor", Plaintext: []byte("weights")}})
		require.Equal(t, CodeAuditUnavailable, shared_errors.CodeOf(err), what)
		require.Empty(t, msgs)
		require.Equal(t, StateDisclosure, f.State())
		require.True(t, f.Trust().Allowed, "a denial that is not on the record is not one yet")
		require.False(t, s.held)
	}
}

// choosyChain takes no record of one kind.
type choosyChain struct {
	chain.Chain
	refuses audit_event.Kind
}

func (c *choosyChain) Append(evt audit_event.AuditEvent, signer keys.Signer) (audit_event.AuditEvent, error) {
	if evt.Kind == c.refuses {
		return audit_event.AuditEvent{}, errors.New("disk full")
	}
	return c.Chain.Append(evt, signer)
}

// Before anybody was admitted there is no decision on trust, and a peer whose
// evidence has no time is on the record without one.
func TestFlow_TrustBeforeItIsDecided(t *testing.T) {
	t.Parallel()
	s := newStopHarness(t)
	f, err := s.authority.Intake(s.request("req-1", "gate"), nil)
	require.NoError(t, err)
	require.Equal(t, trust.Decision{}, f.Trust())
	s.peer.EvidenceAt = time.Time{}
	_, err = f.Admit(s.peer, 0)
	require.NoError(t, err)
	_, said := s.payload(t, 1)
	require.NotContains(t, said, "evidence_at")
	require.Equal(t, "allow", said["outcome"])
}
