// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/chain/chaintest"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/attestation_result"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/reconstruction_job_manifest"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/session_object"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/validation_result"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/validation/operational"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// ---- release-side service fixtures ----------------------------------------

type serviceFixtures struct {
	service  *ValidationService
	chain    *chain.PersistentChain
	store    *keys.InMemoryStore
	clock    shared_time.Clock
	auditKID ids.KeyID
	inputs   ValidateInputs
}

// newServiceFixtures builds a request that passes in every dimension:
// attestation + session + manifest all signed and in time, and a gate that
// passed the answer on both of its dimensions. Each test changes what it is
// about before calling Validate. The clock stands still.
func newServiceFixtures(t *testing.T) *serviceFixtures {
	t.Helper()
	now := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	fc := shared_time.NewFakeClock(now)
	store := keys.NewInMemoryStore(fc)

	vaultKID := ids.KeyID("vault-auth-rel-1")
	trustKID := ids.KeyID("trust-auth-rel-1")
	auditKID := ids.KeyID("release-audit-1")
	_, err := store.GenerateSigning(vaultKID, keys.PurposeSigningAuthority)
	require.NoError(t, err)
	_, err = store.GenerateSigning(trustKID, keys.PurposeSigningAuthority)
	require.NoError(t, err)
	_, err = store.GenerateSigning(auditKID, keys.PurposeSigningAudit)
	require.NoError(t, err)

	activePolicy := ids.PolicyVersion("policy-rel-v1")
	sessionID := ids.SessionID("sess-rel-0001")
	manifestID := ids.ManifestID("man-rel-0001")
	requestID := ids.RequestID("req-rel-0001")
	genomeID := ids.GenomeID("genome-rel-1")

	// Attestation — allow, signed, within TTL.
	att := attestation_result.AttestationResult{
		SchemaVersion: attestation_result.SchemaVersionCurrent,
		AttestationID: ids.AttestationID("att-rel-0001"),
		RequestID:     requestID,
		Outcome:       attestation_result.OutcomeAllow,
		IssuedAt:      now,
		TTL:           attestation_result.DefaultTTL,
		SigningKeyID:  trustKID,
	}
	require.NoError(t, att.SignWith(store))

	// Session — active, in-window.
	sess := session_object.SessionObject{
		SchemaVersion: session_object.SchemaVersionCurrent,
		SessionID:     sessionID,
		RequestID:     requestID,
		GenomeID:      genomeID,
		PolicyVersion: activePolicy,
		IssuedAt:      now,
		ExpiresAt:     now.Add(30 * time.Minute),
		State:         session_object.StateActive,
		SigningKeyID:  vaultKID,
	}
	require.NoError(t, sess.SignWith(store))

	// Manifest — bound to the session.
	m := reconstruction_job_manifest.ReconstructionJobManifest{
		SchemaVersion:          reconstruction_job_manifest.SchemaVersionCurrent,
		ManifestID:             manifestID,
		SessionID:              sessionID,
		GenomeID:               genomeID,
		PolicyVersion:          activePolicy,
		DisclosureIDs:          []ids.DisclosureID{"disc-rel-0001"},
		ExpectedOutputKind:     reconstruction_job_manifest.OutputKindBytesFixedLength,
		ExpectedOutputMaxBytes: 4096,
		RecipientKeyID:         ids.KeyID("recipient-rel-1"),
		Deadline:               now.Add(20 * time.Minute),
		IssuedAt:               now,
		SigningKeyID:           vaultKID,
	}
	require.NoError(t, m.SignWith(store))

	ch := chaintest.New()
	svc, err := NewValidationService(ServiceOptions{
		AuditChain:  ch,
		AuditSigner: store,
		AuditKeyID:  auditKID,
		Clock:       fc,
	})
	require.NoError(t, err)

	inputs := ValidateInputs{
		SessionID:  sessionID,
		ManifestID: manifestID,
		Operational: operational.Inputs{
			Attestation:     att,
			Session:         sess,
			Manifest:        m,
			ActivePolicy:    activePolicy,
			TamperSignalled: false,
			Now:             now.Add(1 * time.Second),
			Resolver:        store,
		},
		Verdicts: map[validation_result.Dimension]EvaluatedDimension{
			validation_result.DimensionSemantic:   {Evaluator: "top1-agreement", Verdict: dv(validation_result.VerdictPass), Detail: []byte(`{"total":6}`)},
			validation_result.DimensionBehavioral: {Evaluator: "equivalence-ladder", Verdict: dv(validation_result.VerdictPass), Detail: []byte(`{"fixtures":6}`)},
		},
	}

	return &serviceFixtures{
		service:  svc,
		chain:    ch,
		store:    store,
		clock:    fc,
		auditKID: auditKID,
		inputs:   inputs,
	}
}

// supply gives the request v as the gate's verdict on dim.
func (f *serviceFixtures) supply(dim validation_result.Dimension, v validation_result.DimensionVerdict) {
	ev := f.inputs.Verdicts[dim]
	ev.Verdict = v
	f.inputs.Verdicts[dim] = ev
}

// semanticFail is a gate's verdict on an answer whose top-1 token is not the
// reference's.
func semanticFail() validation_result.DimensionVerdict {
	return validation_result.DimensionVerdict{Verdict: validation_result.VerdictFail, Score: 0.5, Threshold: 1, Details: []validation_result.Finding{
		{Code: "sem.top1_disagreement", Severity: validation_result.SeverityError, Message: "fixture fx-001: top-1 index 0, reference 1"},
		{Code: "sem.top1_disagreement", Severity: validation_result.SeverityWarning, Message: "fixture fx-002: top-1 index 2, reference 1"},
	}}
}

// behavioralFail is a gate's verdict on an answer that no door opened for.
func behavioralFail() validation_result.DimensionVerdict {
	return validation_result.DimensionVerdict{Verdict: validation_result.VerdictFail, Score: 0, Threshold: 1, Details: []validation_result.Finding{
		{Code: "reconstruction_door_failed", Severity: validation_result.SeverityError, Message: "door failed"},
		{Code: "reconstruction_no_door_opened", Severity: validation_result.SeverityError, Message: "no door opened"},
	}}
}

// ---- constructor refusals -------------------------------------------------

func TestNewValidationService_MissingAuditChain(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	_, err := NewValidationService(ServiceOptions{
		AuditChain:  nil,
		AuditSigner: f.store,
		AuditKeyID:  f.auditKID,
		Clock:       f.clock,
	})
	require.Error(t, err)
	require.Equal(t, CodeServiceMissingAuditChain, shared_errors.CodeOf(err))
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
}

func TestNewValidationService_MissingAuditSigner(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	_, err := NewValidationService(ServiceOptions{
		AuditChain:  chaintest.New(),
		AuditSigner: nil,
		AuditKeyID:  f.auditKID,
		Clock:       f.clock,
	})
	require.Error(t, err)
	require.Equal(t, CodeServiceMissingAuditSigner, shared_errors.CodeOf(err))
}

func TestNewValidationService_MissingAuditKeyID(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	_, err := NewValidationService(ServiceOptions{
		AuditChain:  chaintest.New(),
		AuditSigner: f.store,
		AuditKeyID:  "",
		Clock:       f.clock,
	})
	require.Error(t, err)
	require.Equal(t, CodeServiceMissingAuditKeyID, shared_errors.CodeOf(err))
}

func TestNewValidationService_MissingClock(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	_, err := NewValidationService(ServiceOptions{
		AuditChain:  chaintest.New(),
		AuditSigner: f.store,
		AuditKeyID:  f.auditKID,
		Clock:       nil,
	})
	require.Error(t, err)
	require.Equal(t, CodeServiceMissingClock, shared_errors.CodeOf(err))
}

// ---- Validate refusals ----------------------------------------------------

func TestValidate_MissingSessionID(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.inputs.SessionID = ""
	_, err := f.service.Validate(f.inputs)
	require.Error(t, err)
	require.Equal(t, CodeServiceMissingSessionID, shared_errors.CodeOf(err))
	require.Zero(t, f.chain.Len(), "nothing is on the log")
}

func TestValidate_MissingManifestID(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.inputs.ManifestID = ""
	_, err := f.service.Validate(f.inputs)
	require.Error(t, err)
	require.Equal(t, CodeServiceMissingManifestID, shared_errors.CodeOf(err))
	require.Zero(t, f.chain.Len(), "nothing is on the log")
}

// A validation takes the gate's two verdicts, both of them and no other. A set
// that lacks one is refused by the code that names it, a set with another
// dimension by a code of its own. The refusal comes before anything is on the
// log, whatever the operational checks would have said.
func TestValidate_RefusesASetThatIsNotTheTwoVerdicts(t *testing.T) {
	t.Parallel()
	const sem, beh, op = validation_result.DimensionSemantic, validation_result.DimensionBehavioral, validation_result.DimensionOperational
	type set = map[validation_result.Dimension]EvaluatedDimension
	given, blank := EvaluatedDimension{Evaluator: "a gate", Verdict: dv(validation_result.VerdictPass)}, EvaluatedDimension{Evaluator: "a gate"}
	cases := []struct {
		name string
		set  set
		code string
	}{
		{"neither", nil, CodeServiceMissingSemanticVerdict},
		{"no semantic one", set{beh: given}, CodeServiceMissingSemanticVerdict},
		{"no behavioral one", set{sem: given}, CodeServiceMissingBehavioralVerdict},
		{"a semantic entry without a verdict", set{sem: blank, beh: given}, CodeServiceMissingSemanticVerdict},
		{"a behavioral entry without a verdict", set{sem: given, beh: blank}, CodeServiceMissingBehavioralVerdict},
		{"an operational one beside the two", set{sem: given, beh: given, op: given}, CodeServiceDimensionNotEvaluable},
		{"a dimension that does not exist beside the two", set{sem: given, beh: given, "rumor": given}, CodeServiceDimensionNotEvaluable},
	}
	for _, tc := range cases {
		for _, tampered := range []bool{false, true} {
			name := tc.name
			if tampered {
				name += ", and a check that fails"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := newServiceFixtures(t)
				f.inputs.Operational.TamperSignalled = tampered
				both := f.inputs.Verdicts
				f.inputs.Verdicts = tc.set
				vr, err := f.service.Validate(f.inputs)
				require.Nil(t, vr)
				require.Equal(t, tc.code, shared_errors.CodeOf(err))
				require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
				require.Zero(t, f.chain.Len(), "nothing is on the log")

				// With both, the same request is validated, and its first
				// event is the service's first.
				f.inputs.Verdicts = both
				vr, err = f.service.Validate(f.inputs)
				require.NoError(t, err)
				require.Equal(t, ids.AuditEventID(DefaultAuditIDPrefix+"start-0000000000000001"), vr.Evidence[0].AuditEventID)
			})
		}
	}
}

// ---- happy path ----------------------------------------------------------

func TestValidate_HappyPath_AllPass(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.NotNil(t, vr)
	require.Equal(t, validation_result.VerdictPass, vr.OverallVerdict,
		"all-pass inputs must yield overall=pass")

	// Every dimension present, all pass.
	require.Contains(t, vr.Dimensions, validation_result.DimensionOperational)
	require.Contains(t, vr.Dimensions, validation_result.DimensionSemantic)
	require.Contains(t, vr.Dimensions, validation_result.DimensionBehavioral)
	require.Equal(t, validation_result.VerdictPass, vr.Dimensions[validation_result.DimensionOperational].Verdict)
	require.Equal(t, validation_result.VerdictPass, vr.Dimensions[validation_result.DimensionSemantic].Verdict)
	require.Equal(t, validation_result.VerdictPass, vr.Dimensions[validation_result.DimensionBehavioral].Verdict)

	// Static validator must accept the returned result.
	require.NoError(t, vr.Validate(), "returned ValidationResult must pass static Validate()")

	// Audit chain length: STARTED + 3 DIMENSION + COMPLETED = 5 events
	// (no findings on the all-pass path).
	require.Equal(t, 5, f.chain.Len(), "expected STARTED + 3×DIMENSION + COMPLETED = 5 events")
	require.NoError(t, f.chain.Verify(f.store), "chain must verify under the audit resolver")

	// Evidence trail covers every sealed event.
	require.Len(t, vr.Evidence, 5)
	require.Equal(t, string(audit_event.KindValidationStarted), vr.Evidence[0].Kind)
	require.Equal(t, string(audit_event.KindValidationCompleted), vr.Evidence[len(vr.Evidence)-1].Kind)
}

// TestValidate_HappyPath_AuditOrder asserts the strict audit ordering:
// STARTED → one DIMENSION per dim → (FINDINGs) → COMPLETED, with COMPLETED
// last. On the all-pass path there are no findings, so the order collapses to
// STARTED, DIM, DIM, DIM, COMPLETED. The dimensions come operational first,
// then semantic, then behavioral.
func TestValidate_HappyPath_AuditOrder(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	_, err := f.service.Validate(f.inputs)
	require.NoError(t, err)

	kinds := kindsInChain(t, f.chain)
	require.Equal(t, []audit_event.Kind{
		audit_event.KindValidationStarted,
		audit_event.KindValidationDimension,
		audit_event.KindValidationDimension,
		audit_event.KindValidationDimension,
		audit_event.KindValidationCompleted,
	}, kinds, "strict audit ordering violated")
	require.Equal(t, []string{"operational", "semantic", "behavioral"}, dimensionsOf(t, f.chain, audit_event.KindValidationDimension))
}

// ---- what does not pass --------------------------------------------------

// The gate's semantic verdict is fail → OverallVerdict=fail → Release=false.
func TestValidate_Negative1_SemanticFail(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.supply(validation_result.DimensionSemantic, semanticFail())

	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Equal(t, validation_result.VerdictFail, vr.OverallVerdict,
		"a semantic fail must fail release")
	require.Equal(t, validation_result.VerdictFail,
		vr.Dimensions[validation_result.DimensionSemantic].Verdict)
	require.Equal(t, validation_result.VerdictPass,
		vr.Dimensions[validation_result.DimensionOperational].Verdict,
		"operational must still pass — the failure is semantic")
	require.Equal(t, validation_result.VerdictPass,
		vr.Dimensions[validation_result.DimensionBehavioral].Verdict,
		"behavioral untouched — the failure is semantic")

	// One VALIDATION_FINDING event for each finding of the verdict.
	require.Equal(t, 2, countKind(t, f.chain, audit_event.KindValidationFinding),
		"semantic-fail must emit a VALIDATION_FINDING event for each finding")
}

// The gate's behavioral verdict is fail → OverallVerdict=fail.
func TestValidate_Negative2_BehavioralFail(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.supply(validation_result.DimensionBehavioral, behavioralFail())

	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Equal(t, validation_result.VerdictFail, vr.OverallVerdict,
		"a behavioral fail must fail overall")
	require.Equal(t, validation_result.VerdictFail,
		vr.Dimensions[validation_result.DimensionBehavioral].Verdict)
	require.Equal(t, validation_result.VerdictPass,
		vr.Dimensions[validation_result.DimensionSemantic].Verdict,
		"semantic untouched — the failure is behavioral")
	require.Equal(t, 2, countKind(t, f.chain, audit_event.KindValidationFinding),
		"behavioral-fail must emit a VALIDATION_FINDING event for each finding")
}

// Session expired before validation ran → operational=fail →
// OverallVerdict=fail — and the gate's verdicts, both a pass here, are left
// off the record and out of the result.
func TestValidate_Negative3_SessionExpired_NoDownstreamDims(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	// Move Now past session.ExpiresAt.
	f.inputs.Operational.Now = f.inputs.Operational.Session.ExpiresAt.Add(time.Second)

	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Equal(t, validation_result.VerdictFail, vr.OverallVerdict)
	require.Equal(t, validation_result.VerdictFail,
		vr.Dimensions[validation_result.DimensionOperational].Verdict)

	// The ValidationResult must not carry the two dimensions, and the audit
	// chain must not contain a VALIDATION_DIMENSION_EVALUATED event for
	// them.
	require.NotContains(t, vr.Dimensions, validation_result.DimensionSemantic,
		"semantic must be skipped when operational fails")
	require.NotContains(t, vr.Dimensions, validation_result.DimensionBehavioral,
		"behavioral must be skipped when operational fails")
	require.Equal(t, []string{"operational"}, dimensionsOf(t, f.chain, audit_event.KindValidationDimension),
		"exactly one dimension event (operational) must be present on op-fail")
}

// The gate's findings are skipped with its verdicts: when an operational check
// fails, the findings on record are the operational ones alone, and COMPLETED
// says that the other two dimensions were not evaluated.
func TestValidate_OperationalFailLeavesTheGatesFindingsOut(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.inputs.Operational.TamperSignalled = true
	f.supply(validation_result.DimensionSemantic, semanticFail())
	f.supply(validation_result.DimensionBehavioral, behavioralFail())

	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Len(t, vr.Dimensions, 1)
	require.Equal(t, []string{"operational"}, dimensionsOf(t, f.chain, audit_event.KindValidationDimension))
	require.Equal(t, []string{"operational"}, dimensionsOf(t, f.chain, audit_event.KindValidationFinding))
	evts := audittest.Events(t, f.chain)
	completed := string(evts[len(evts)-1].Payload)
	require.Contains(t, completed, `"semantic_evaluated":false`)
	require.Contains(t, completed, `"behavioral_evaluated":false`)
	require.Contains(t, completed, `"total_findings":1`)
	require.NotContains(t, completed, "semantic_verdict")
	require.NotContains(t, completed, "behavioral_verdict")
	require.Len(t, vr.Evidence, len(evts), "the evidence names the events there are")
}

// Manifest integrity fails (simulated tamper) → operational=fail →
// short-circuit.
func TestValidate_Negative4_ManifestTamperedShortCircuits(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	// Mutate the manifest after signing — signature no longer verifies.
	f.inputs.Operational.Manifest.ExpectedOutputMaxBytes = 1

	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Equal(t, validation_result.VerdictFail, vr.OverallVerdict)
	require.Equal(t, validation_result.VerdictFail,
		vr.Dimensions[validation_result.DimensionOperational].Verdict)
	require.NotContains(t, vr.Dimensions, validation_result.DimensionSemantic)
	require.NotContains(t, vr.Dimensions, validation_result.DimensionBehavioral)
}

// Attestation TTL expired → operational=fail → short-circuit.
func TestValidate_Negative5_AttestationTTLExpired(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	// Push Now past attestation TTL but keep session valid.
	f.inputs.Operational.Now = f.inputs.Operational.Attestation.IssuedAt.
		Add(f.inputs.Operational.Attestation.TTL).
		Add(time.Second)

	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Equal(t, validation_result.VerdictFail, vr.OverallVerdict)
	require.Equal(t, validation_result.VerdictFail,
		vr.Dimensions[validation_result.DimensionOperational].Verdict)
	require.NotContains(t, vr.Dimensions, validation_result.DimensionSemantic)
	require.NotContains(t, vr.Dimensions, validation_result.DimensionBehavioral)
}

// The behavioral verdict is conditional_fail → OverallVerdict=
// conditional_fail → Release=false.
func TestValidate_Negative6_BehavioralConditional(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.supply(validation_result.DimensionBehavioral, validation_result.DimensionVerdict{
		Verdict: validation_result.VerdictConditionalFail, Score: 0.9, Threshold: 0.95,
	})

	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Equal(t, validation_result.VerdictConditionalFail, vr.OverallVerdict,
		"a conditional behavioral verdict must yield conditional_fail")
	require.Equal(t, validation_result.VerdictConditionalFail,
		vr.Dimensions[validation_result.DimensionBehavioral].Verdict)
}

// ---- audit-trail & ordering assertions -----------------------------------

// TestValidate_AuditTrail_StartedComesFirst — discipline check: no
// dimension event may precede STARTED in the chain.
func TestValidate_AuditTrail_StartedComesFirst(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	_, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	evts := audittest.Events(t, f.chain)
	require.NotEmpty(t, evts)
	require.Equal(t, audit_event.KindValidationStarted, evts[0].Kind,
		"first audit event must be VALIDATION_STARTED")
}

// TestValidate_AuditTrail_CompletedComesLast — symmetric: COMPLETED is
// the final event, before the result is surfaced.
func TestValidate_AuditTrail_CompletedComesLast(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	_, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	evts := audittest.Events(t, f.chain)
	require.NotEmpty(t, evts)
	require.Equal(t, audit_event.KindValidationCompleted, evts[len(evts)-1].Kind,
		"last audit event must be VALIDATION_COMPLETED")
}

// TestValidate_AuditTrail_FindingsAfterDimensionsBeforeCompleted —
// structural check on the combined ordering when findings exist: the semantic
// ones come before the behavioral ones.
func TestValidate_AuditTrail_FindingsAfterDimensionsBeforeCompleted(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.supply(validation_result.DimensionSemantic, semanticFail())
	f.supply(validation_result.DimensionBehavioral, behavioralFail())

	_, err := f.service.Validate(f.inputs)
	require.NoError(t, err)

	kinds := kindsInChain(t, f.chain)
	// Find positions: last DIMENSION must precede first FINDING; first
	// FINDING must precede COMPLETED.
	lastDim := -1
	firstFinding := -1
	completedPos := -1
	for i, k := range kinds {
		switch k {
		case audit_event.KindValidationDimension:
			lastDim = i
		case audit_event.KindValidationFinding:
			if firstFinding == -1 {
				firstFinding = i
			}
		case audit_event.KindValidationCompleted:
			completedPos = i
		}
	}
	require.GreaterOrEqual(t, firstFinding, 0, "at least one finding must appear")
	require.Greater(t, firstFinding, lastDim, "findings must come after dimensions")
	require.Greater(t, completedPos, firstFinding, "completed must come after findings")
	require.Equal(t, []string{"semantic", "semantic", "behavioral", "behavioral"}, dimensionsOf(t, f.chain, audit_event.KindValidationFinding))
}

// TestValidate_ResultIDsDistinctAcrossCalls — the counter-derived suffix
// must make VRIDs unique for distinct requests on the same service.
func TestValidate_ResultIDsDistinctAcrossCalls(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	vr1, err := f.service.Validate(f.inputs)
	require.NoError(t, err)

	// Second call with identical inputs — the service advances its
	// internal counter so IDs differ.
	vr2, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.NotEqual(t, vr1.ValidationResultID, vr2.ValidationResultID,
		"distinct validations must mint distinct VRIDs")
}

// TestValidate_EvidenceRefsPointAtChain — every EvidenceRef must cite an
// event that actually lives in the chain, and every event of the validation
// must be cited, in the order it was written.
func TestValidate_EvidenceRefsPointAtChain(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.supply(validation_result.DimensionSemantic, semanticFail())
	f.supply(validation_result.DimensionBehavioral, behavioralFail())
	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)

	evts := audittest.Events(t, f.chain)
	require.Len(t, vr.Evidence, len(evts))
	for i, ref := range vr.Evidence {
		require.Equalf(t, evts[i].EventID, ref.AuditEventID, "Evidence[%d]", i)
		require.Equalf(t, string(evts[i].Kind), ref.Kind,
			"Evidence ref kind mismatch for %s", ref.AuditEventID)
	}
}

// TestValidate_ValidatedAtNotBeforeNow — ValidatedAt must never be
// earlier than the STARTED timestamp.
func TestValidate_ValidatedAtNotBeforeNow(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	before := f.clock.Now().UTC()
	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Falsef(t, vr.ValidatedAt.Before(before),
		"ValidatedAt=%s must not be before Now=%s", vr.ValidatedAt, before)
}

// TestValidate_ChainVerifiesOnAllBranches runs the service with each
// dimension failing in turn and verifies the chain each time — the audit
// trail must verify whichever dimension failed.
func TestValidate_ChainVerifiesOnAllBranches(t *testing.T) {
	t.Parallel()
	scenarios := []struct {
		name   string
		mutate func(*serviceFixtures)
	}{
		{"happy", func(_ *serviceFixtures) {}},
		{"semantic_fail", func(f *serviceFixtures) {
			f.supply(validation_result.DimensionSemantic, semanticFail())
		}},
		{"behavioral_fail", func(f *serviceFixtures) {
			f.supply(validation_result.DimensionBehavioral, behavioralFail())
		}},
		{"operational_session_expired", func(f *serviceFixtures) {
			f.inputs.Operational.Now = f.inputs.Operational.Session.ExpiresAt.Add(time.Second)
		}},
		{"operational_ttl_expired", func(f *serviceFixtures) {
			f.inputs.Operational.Now = f.inputs.Operational.Attestation.IssuedAt.
				Add(f.inputs.Operational.Attestation.TTL + time.Second)
		}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			f := newServiceFixtures(t)
			sc.mutate(f)
			_, err := f.service.Validate(f.inputs)
			require.NoError(t, err)
			require.NoError(t, f.chain.Verify(f.store),
				"chain must verify under the audit resolver on %s", sc.name)
		})
	}
}

// Every event of a validation, byte for byte: the payloads as they are
// written, and the hashes, which are over every other field and over the event
// before. The result is written out as JSON.
func TestValidate_TheBytesOfEveryEventAndOfTheResult(t *testing.T) {
	t.Parallel()
	type event struct{ payload, hash string }
	for _, tc := range []struct {
		name    string
		arrange func(*serviceFixtures)
		events  []event
		result  string
	}{
		{
			name:    "the answer passes",
			arrange: func(*serviceFixtures) {},
			events: []event{
				{`{"manifest_id":"man-rel-0001","session_id":"sess-rel-0001"}`,
					"fa1a30d3914c359e4bd2f45bd1cabeb876f33f4d08dfe3bb5bb6084d27434943"},
				{`{"dimension":"operational","findings":0,"manifest_id":"man-rel-0001","score":1,"session_id":"sess-rel-0001","threshold":1,"verdict":"pass"}`,
					"310c10e3518bb2836d01f164c4ea81300f93c0c80bde008d9acded33cb433efc"},
				{`{"detail":{"total":6},"dimension":"semantic","evaluator":"top1-agreement","findings":0,"manifest_id":"man-rel-0001","score":1,"session_id":"sess-rel-0001","threshold":1,"verdict":"pass"}`,
					"10d279f1d5b68b57abccbbe721d65455093f29d283041379a618faace3dc1e68"},
				{`{"detail":{"fixtures":6},"dimension":"behavioral","evaluator":"equivalence-ladder","findings":0,"manifest_id":"man-rel-0001","score":1,"session_id":"sess-rel-0001","threshold":1,"verdict":"pass"}`,
					"79d29b024aab89517a9383caad8573283d2d11b84f7eb45498656a5e1b03f891"},
				{`{"behavioral_evaluated":true,"behavioral_verdict":"pass","manifest_id":"man-rel-0001","operational_verdict":"pass","overall_verdict":"pass","semantic_evaluated":true,"semantic_verdict":"pass","session_id":"sess-rel-0001","total_findings":0,"validation_result_id":"vr-rel-sess-rel-0001-0000000000000005"}`,
					"7c7ccba5960bf35fb377b32dd7978199df9d1c81d267cc36aebdd529b18e2ebf"},
			},
			result: `{"schema_version":1,"validation_result_id":"vr-rel-sess-rel-0001-0000000000000005","session_id":"sess-rel-0001","manifest_id":"man-rel-0001","dimensions":{"behavioral":{"verdict":"pass","score":1,"threshold":1},"operational":{"verdict":"pass","score":1,"threshold":1},"semantic":{"verdict":"pass","score":1,"threshold":1}},"overall_verdict":"pass","evidence":[{"audit_event_id":"audit-rel-val-start-0000000000000001","kind":"VALIDATION_STARTED"},{"audit_event_id":"audit-rel-val-dim-0000000000000002","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"audit-rel-val-dim-0000000000000003","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"audit-rel-val-dim-0000000000000004","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"audit-rel-val-done-0000000000000006","kind":"VALIDATION_COMPLETED"}],"validated_at":"2026-04-20T12:00:00Z"}`,
		},
		{
			name: "the gate refuses it",
			arrange: func(f *serviceFixtures) {
				f.supply(validation_result.DimensionSemantic, semanticFail())
				f.supply(validation_result.DimensionBehavioral, behavioralFail())
			},
			events: []event{
				{`{"manifest_id":"man-rel-0001","session_id":"sess-rel-0001"}`,
					"fa1a30d3914c359e4bd2f45bd1cabeb876f33f4d08dfe3bb5bb6084d27434943"},
				{`{"dimension":"operational","findings":0,"manifest_id":"man-rel-0001","score":1,"session_id":"sess-rel-0001","threshold":1,"verdict":"pass"}`,
					"310c10e3518bb2836d01f164c4ea81300f93c0c80bde008d9acded33cb433efc"},
				{`{"detail":{"total":6},"dimension":"semantic","evaluator":"top1-agreement","findings":2,"manifest_id":"man-rel-0001","score":0.5,"session_id":"sess-rel-0001","threshold":1,"verdict":"fail"}`,
					"9ec8af8a03c39456126b3dcad3997d1845c2a9b831acdbd42c84f33a3b8eff80"},
				{`{"detail":{"fixtures":6},"dimension":"behavioral","evaluator":"equivalence-ladder","findings":2,"manifest_id":"man-rel-0001","score":0,"session_id":"sess-rel-0001","threshold":1,"verdict":"fail"}`,
					"c10d383b051c0ead3b6eab7c00305870a3a00b02e05f45ec9d25c1467a7a9249"},
				{`{"code":"sem.top1_disagreement","dimension":"semantic","manifest_id":"man-rel-0001","message":"fixture fx-001: top-1 index 0, reference 1","session_id":"sess-rel-0001","severity":"error"}`,
					"af3f9592785806256ea94380e13c2da1d45775a95245240228b47d54dd4c677f"},
				{`{"code":"sem.top1_disagreement","dimension":"semantic","manifest_id":"man-rel-0001","message":"fixture fx-002: top-1 index 2, reference 1","session_id":"sess-rel-0001","severity":"warning"}`,
					"df46010f263929adad8ccf2a93c8cefe5b4364f9363fd4b39dc5d0a328c45a5d"},
				{`{"code":"reconstruction_door_failed","dimension":"behavioral","manifest_id":"man-rel-0001","message":"door failed","session_id":"sess-rel-0001","severity":"error"}`,
					"c53e93ca0fe84e1a32ba6e29f11deddfaea9f7be695a7d8d31af5cbdc621cd64"},
				{`{"code":"reconstruction_no_door_opened","dimension":"behavioral","manifest_id":"man-rel-0001","message":"no door opened","session_id":"sess-rel-0001","severity":"error"}`,
					"c7a834ddee32806227a8631422900f8fc0d63f37b284200baaf5d158ddb182aa"},
				{`{"behavioral_evaluated":true,"behavioral_verdict":"fail","manifest_id":"man-rel-0001","operational_verdict":"pass","overall_verdict":"fail","semantic_evaluated":true,"semantic_verdict":"fail","session_id":"sess-rel-0001","total_findings":4,"validation_result_id":"vr-rel-sess-rel-0001-0000000000000009"}`,
					"584b2171ae4dd49c69ee836cfbff5a68892712bcff3591cdebbd7dd55f369248"},
			},
			result: `{"schema_version":1,"validation_result_id":"vr-rel-sess-rel-0001-0000000000000009","session_id":"sess-rel-0001","manifest_id":"man-rel-0001","dimensions":{"behavioral":{"verdict":"fail","score":0,"threshold":1,"details":[{"code":"reconstruction_door_failed","severity":"error","message":"door failed"},{"code":"reconstruction_no_door_opened","severity":"error","message":"no door opened"}]},"operational":{"verdict":"pass","score":1,"threshold":1},"semantic":{"verdict":"fail","score":0.5,"threshold":1,"details":[{"code":"sem.top1_disagreement","severity":"error","message":"fixture fx-001: top-1 index 0, reference 1"},{"code":"sem.top1_disagreement","severity":"warning","message":"fixture fx-002: top-1 index 2, reference 1"}]}},"overall_verdict":"fail","evidence":[{"audit_event_id":"audit-rel-val-start-0000000000000001","kind":"VALIDATION_STARTED"},{"audit_event_id":"audit-rel-val-dim-0000000000000002","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"audit-rel-val-dim-0000000000000003","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"audit-rel-val-dim-0000000000000004","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"audit-rel-val-find-0000000000000005","kind":"VALIDATION_FINDING"},{"audit_event_id":"audit-rel-val-find-0000000000000006","kind":"VALIDATION_FINDING"},{"audit_event_id":"audit-rel-val-find-0000000000000007","kind":"VALIDATION_FINDING"},{"audit_event_id":"audit-rel-val-find-0000000000000008","kind":"VALIDATION_FINDING"},{"audit_event_id":"audit-rel-val-done-000000000000000a","kind":"VALIDATION_COMPLETED"}],"validated_at":"2026-04-20T12:00:00Z"}`,
		},
		{
			name: "operational checks fail",
			arrange: func(f *serviceFixtures) {
				f.inputs.Operational.Now = f.inputs.Operational.Session.ExpiresAt.Add(time.Second)
				f.inputs.Operational.TamperSignalled = true
			},
			events: []event{
				{`{"manifest_id":"man-rel-0001","session_id":"sess-rel-0001"}`,
					"fa1a30d3914c359e4bd2f45bd1cabeb876f33f4d08dfe3bb5bb6084d27434943"},
				{`{"dimension":"operational","findings":3,"manifest_id":"man-rel-0001","score":0.5,"session_id":"sess-rel-0001","threshold":1,"verdict":"fail"}`,
					"2df8a86020fa238fd575ddefddb67b9e83b2213cf0bb6cf49846bdedf9983c9d"},
				{`{"code":"op.attestation_ttl","dimension":"operational","manifest_id":"man-rel-0001","message":"attestation expired at 2026-04-20T12:05:00Z; now is 2026-04-20T12:30:01Z","session_id":"sess-rel-0001","severity":"error"}`,
					"654b30900ee795f4020821bf373d2b909f4fd420516bd3d05a2dcbd9023ad885"},
				{`{"code":"op.session_valid","dimension":"operational","manifest_id":"man-rel-0001","message":"session expired","session_id":"sess-rel-0001","severity":"error"}`,
					"23b3692184187e359ee64a841b0af8aa8955f8ddef6cb71056890657af22bd10"},
				{`{"code":"op.tamper_absent","dimension":"operational","manifest_id":"man-rel-0001","message":"tamper signal present on this session or workflow","session_id":"sess-rel-0001","severity":"error"}`,
					"efdde28eebf657364e708792835a7afc17d05be48ea625797a4912b87c1bd674"},
				{`{"behavioral_evaluated":false,"manifest_id":"man-rel-0001","operational_verdict":"fail","overall_verdict":"fail","semantic_evaluated":false,"session_id":"sess-rel-0001","total_findings":3,"validation_result_id":"vr-rel-sess-rel-0001-0000000000000006"}`,
					"ef9924e0641145e22fb765bb325bcca3f212882abdb4ffe494b7fec410003d30"},
			},
			result: `{"schema_version":1,"validation_result_id":"vr-rel-sess-rel-0001-0000000000000006","session_id":"sess-rel-0001","manifest_id":"man-rel-0001","dimensions":{"operational":{"verdict":"fail","score":0.5,"threshold":1,"details":[{"code":"op.attestation_ttl","severity":"error","message":"attestation expired at 2026-04-20T12:05:00Z; now is 2026-04-20T12:30:01Z"},{"code":"op.session_valid","severity":"error","message":"session expired"},{"code":"op.tamper_absent","severity":"error","message":"tamper signal present on this session or workflow"}]}},"overall_verdict":"fail","evidence":[{"audit_event_id":"audit-rel-val-start-0000000000000001","kind":"VALIDATION_STARTED"},{"audit_event_id":"audit-rel-val-dim-0000000000000002","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"audit-rel-val-find-0000000000000003","kind":"VALIDATION_FINDING"},{"audit_event_id":"audit-rel-val-find-0000000000000004","kind":"VALIDATION_FINDING"},{"audit_event_id":"audit-rel-val-find-0000000000000005","kind":"VALIDATION_FINDING"},{"audit_event_id":"audit-rel-val-done-0000000000000007","kind":"VALIDATION_COMPLETED"}],"validated_at":"2026-04-20T12:00:00Z"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newServiceFixtures(t)
			tc.arrange(f)
			vr, err := f.service.Validate(f.inputs)
			require.NoError(t, err)
			var got []event
			for _, e := range audittest.Events(t, f.chain) {
				got = append(got, event{string(e.Payload), hex.EncodeToString(e.Hash)})
			}
			require.Equal(t, tc.events, got)
			raw, err := json.Marshal(vr)
			require.NoError(t, err)
			require.Equal(t, tc.result, string(raw))
		})
	}
}

// ---- helpers --------------------------------------------------------------

func kindsInChain(t testing.TB, ch *chain.PersistentChain) []audit_event.Kind {
	evts := audittest.Events(t, ch)
	out := make([]audit_event.Kind, 0, len(evts))
	for _, e := range evts {
		out = append(out, e.Kind)
	}
	return out
}

func countKind(t testing.TB, ch *chain.PersistentChain, k audit_event.Kind) int {
	n := 0
	for _, e := range audittest.Events(t, ch) {
		if e.Kind == k {
			n++
		}
	}
	return n
}

// dimensionsOf is the dimension that each event of kind k names, in order.
func dimensionsOf(t testing.TB, ch *chain.PersistentChain, k audit_event.Kind) []string {
	t.Helper()
	var out []string
	for _, e := range audittest.Events(t, ch) {
		if e.Kind != k {
			continue
		}
		var p struct {
			Dimension string `json:"dimension"`
		}
		require.NoError(t, json.Unmarshal(e.Payload, &p))
		out = append(out, p.Dimension)
	}
	return out
}

// The gate hands its semantic and behavioral verdicts in; the service records
// them as it records its own — one DIMENSION event, here naming the
// evaluator, one FINDING per finding — and aggregates the three.
func TestValidate_SuppliedVerdictsAreRecordedAndAggregated(t *testing.T) {
	t.Parallel()
	f := newServiceFixtures(t)
	f.supply(validation_result.DimensionBehavioral, behavioralFail())
	vr, err := f.service.Validate(f.inputs)
	require.NoError(t, err)
	require.Equal(t, validation_result.VerdictFail, vr.OverallVerdict)
	require.Equal(t, 1.0, vr.Dimensions[validation_result.DimensionSemantic].Score)
	require.Equal(t, validation_result.VerdictFail, vr.Dimensions[validation_result.DimensionBehavioral].Verdict)

	var sawSemantic, sawFinding bool
	for _, e := range audittest.Events(t, f.chain) {
		switch e.Kind {
		case audit_event.KindValidationDimension:
			if strings.Contains(string(e.Payload), `"dimension":"semantic"`) {
				sawSemantic = true
				require.Contains(t, string(e.Payload), `"evaluator":"top1-agreement"`)
				require.Contains(t, string(e.Payload), `"detail":{"total":6}`)
			}
		case audit_event.KindValidationFinding:
			if strings.Contains(string(e.Payload), "reconstruction_no_door_opened") {
				sawFinding = true
			}
		}
	}
	require.True(t, sawSemantic && sawFinding)
	require.NoError(t, f.chain.Verify(f.store))
}
