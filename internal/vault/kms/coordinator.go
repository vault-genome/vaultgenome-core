// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// AuditEmitter is the abstraction the Coordinator uses to append
// audit events to the release-side audit chain. The chain itself is
// implemented in /internal/audit/chain — this interface keeps the kms
// package decoupled from chain internals (hash linking, signature
// over hash chain, persistence) and lets tests substitute a mock.
//
// Emit MUST be synchronous and atomic from the caller's perspective:
// either the event is durably appended and a non-zero AuditEventID is
// returned, or an error is returned and no chain mutation has
// occurred. Partial appends are not permitted.
type AuditEmitter interface {
	Emit(
		kind audit_event.Kind,
		payload []byte,
		sessionID ids.SessionID,
		manifestID ids.ManifestID,
		requestID ids.RequestID,
	) (ids.AuditEventID, error)
}

// IDGenerator produces fresh, unique identifiers for cross-cloud
// flows. The Coordinator generates one RequestID per CoordinateRestore
// invocation and one TokenID per KeyReleaseToken dispatched. Tests
// substitute deterministic generators; production uses crypto/rand.
type IDGenerator interface {
	NewRequestID() (ids.RequestID, error)
	NewDecisionID() (ids.DecisionID, error)
}

// NonceSource produces fresh handshake / wrap nonces. Separated from
// IDGenerator because nonces are raw bytes whereas IDs are typed
// strings, and tests for adversarial paths often want to substitute
// only one of them.
type NonceSource func(n int) ([]byte, error)

// Coordinator is the release-side orchestrator for cross-cloud
// KMS-mediated restore. It is constructed once at daemon startup with
// all dependencies injected. CoordinateRestore is safe for concurrent
// invocation across distinct DecisionIDs.
type Coordinator struct {
	auditChain  AuditEmitter
	keySigner   keys.Signer
	verifiers   *tee.Registry
	policy      KeyReleasePolicy
	transport   Transport
	idGenerator IDGenerator
	nonceSource NonceSource
	clock       shared_time.Clock
	signingKID  ids.KeyID
	receipts    ReceiptFetcher
	suites      SuitePolicy
}

// Config bundles the Coordinator's dependencies. Every field is
// required (no implicit defaults) — operators construct the
// Coordinator explicitly so missing wiring fails at startup, not
// mid-flight.
//
// There is no key-wrapping option: every DEK is encapsulated, under a
// KEM suite the profile accepts (ADR 0029), to the key the destination
// TEE attested in this handshake (ADR 0009). The measurement-derived
// symmetric wrap (defect b) no longer exists.
type Config struct {
	AuditChain  AuditEmitter
	Signer      keys.Signer
	Verifiers   *tee.Registry
	Policy      KeyReleasePolicy
	Transport   Transport
	IDGenerator IDGenerator
	NonceSource NonceSource
	Clock       shared_time.Clock

	// SigningKeyID is the source-authority signing key under
	// keys.PurposeSigningAuthority. Used to sign both the
	// CrossCloudHandshakeRequest and the KeyReleaseToken.
	SigningKeyID ids.KeyID

	// Receipts fetches destinations' signed restore receipts for
	// ConfirmRestore. Optional: without it, releases work and
	// confirmation is refused.
	Receipts ReceiptFetcher

	// Suites is the deployment's cryptographic profile as a policy (ADR
	// 0029): the KEM suites this authority offers a destination, in its
	// order of preference, and the only ones it accepts an answer under.
	// Zero selects the general profile.
	Suites SuitePolicy
}

// NewCoordinator validates the Config and returns a ready-to-use
// Coordinator. Returns Structural errors when any required field is
// missing.
func NewCoordinator(cfg Config) (*Coordinator, error) {
	if cfg.AuditChain == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: AuditChain required", nil)
	}
	if cfg.Signer == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: Signer required", nil)
	}
	if cfg.Verifiers == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: Verifiers registry required", nil)
	}
	if cfg.Policy == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: Policy required", nil)
	}
	if cfg.Transport == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: Transport required", nil)
	}
	if cfg.IDGenerator == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: IDGenerator required", nil)
	}
	if cfg.NonceSource == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: NonceSource required", nil)
	}
	if cfg.Clock == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: Clock required", nil)
	}
	if cfg.SigningKeyID.IsZero() {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.NewCoordinator: SigningKeyID required", nil)
	}
	suites := cfg.Suites
	if suites.IsZero() {
		suites = DefaultSuitePolicy()
	}
	return &Coordinator{
		auditChain:  cfg.AuditChain,
		keySigner:   cfg.Signer,
		verifiers:   cfg.Verifiers,
		policy:      cfg.Policy,
		transport:   cfg.Transport,
		idGenerator: cfg.IDGenerator,
		nonceSource: cfg.NonceSource,
		clock:       cfg.Clock,
		signingKID:  cfg.SigningKeyID,
		receipts:    cfg.Receipts,
		suites:      suites,
	}, nil
}

// SigningKeyID is the ID of the key this authority signs its handshakes
// and tokens under: what a destination and a failover policy know it by.
func (c *Coordinator) SigningKeyID() ids.KeyID { return c.signingKID }

// Suites returns the policy the Coordinator offers and accepts suites under.
func (c *Coordinator) Suites() SuitePolicy { return c.suites }

// KeyMaterial is the plaintext-DEK input the operator supplies to the
// Coordinator. The Coordinator encapsulates each entry to the key the
// destination TEE attested in this handshake and dispatches them in a
// KeyReleaseToken.
//
// The operator is responsible for sourcing the plaintext from its
// own keystore (typically by privileged unwrap inside the source TEE).
// The Coordinator does not interact with the operator's keystore —
// that boundary is intentional: the keystore stays sealed; the
// Coordinator only orchestrates the cross-cloud delivery.
type KeyMaterial struct {
	KeyID     ids.KeyID
	Purpose   uint8 // krt.PurposeSealing, or krt.PurposeSealingShare with Share
	Plaintext []byte
	// Share, with Purpose krt.PurposeSealingShare, says which share of
	// which sharing Plaintext is (ADR 0042): a custodian releases its
	// share of a key, never the key. A request releases keys or shares,
	// not both.
	Share *krt.Share
}

// Named is what a destination that takes a genome key in custodians'
// shares said in a handshake, under its Evidence (ADR 0042, decision 6):
// the key it is assembling, and the words of the sentinel's that its copy
// of the outbox holds.
type Named struct {
	KeyID ids.KeyID
	Words []OutboxWord
}

// CoordinationRequest bundles all per-restore inputs.
type CoordinationRequest struct {
	DecisionID          ids.DecisionID
	DestinationKind     tee.Provider
	DestinationEndpoint string
	// Verifier, when set, is what the destination's Evidence is held to, in
	// place of the registry's verifier for its kind: the verifier of the one
	// machine this release goes to. A custodian under a policy that names a
	// fleet releases to a server that policy pins — its measurements, and
	// its chip or its provider (ADR 0044, decision 1) —, and another machine
	// that runs the same image is not that server.
	Verifier      tee.Verifier
	KeysToRelease []KeyMaterial

	// Share, in place of KeysToRelease, is how a custodian releases (ADR
	// 0042, decision 6). The destination says, under its Evidence, which
	// key it is assembling and which words of the sentinel's its copy of
	// the outbox holds; once that Evidence has verified, Share is called
	// with what was named and returns this custodian's shares of that key —
	// one of each sharing it holds a checked share of: the sentinel's, and
	// a re-dealing's beside it (decision 8), no more than MaxSharesOfAKey —
	// or the reason the custodian releases none: the generation has to
	// pass the custodian's own checks. A reason that is a *NotVouched is
	// what the custodian found of the generation, and the destination is
	// told so in a refusal under this authority's signature; any other is
	// recorded and not sent. A request has KeysToRelease or Share, not
	// both.
	Share func(named Named) ([]KeyMaterial, error)

	// OpenFor, with a release of shares, says how much longer the
	// custodian's decision this release is made under stays open (ADR
	// 0042, decision 5). It is asked once the destination's Evidence has
	// verified and the share is chosen, and what it says — in whole
	// milliseconds, counted down — goes into the token and onto the record:
	// the destination keeps the share no longer. A refusal says it the
	// same way, and is counted no longer. With no whole millisecond left
	// no share is released and nothing is refused. Required with a
	// release of shares, and absent with one of keys.
	OpenFor func() time.Duration

	// Lineage, with a release of shares, is how the set of custodians in
	// force for this custodian came to be, as a machine of that set gives
	// it (ADR 0042, decision 9): the handshake carries it under its
	// signature (cchr.CrossCloudHandshakeRequest.CustodyLineage), and a
	// destination whose copy of the outbox does not show that set yet takes
	// it before it holds this custodian to the set. Absent for a custodian
	// of the policy's own set, and with a release of keys.
	Lineage []byte

	// Ring, with a release of shares under a policy that names a fleet, is
	// the turn of the ring this custodian releases in (ADR 0044, decision
	// 2): the token names it under this authority's signature
	// (krt.SchemaVersionRing), and so does the record of the release. The
	// destination takes the shares only with shares of the same turn, and
	// its receipt has to name that turn for the restore to be confirmed.
	// Absent under a policy that names no fleet, and with a release of
	// keys.
	Ring *krt.Ring

	// SessionID and ManifestID are propagated into audit events as
	// correlators. Both may be zero if the cross-cloud operation
	// is not bound to a specific Session / Manifest (rare in
	// practice — the source-side ReleaseDecision typically supplies
	// both).
	SessionID  ids.SessionID
	ManifestID ids.ManifestID

	// SourceEvidence + SourceMeasurement are optional mutual-
	// attestation fields. When empty, the destination cannot
	// authenticate the source TEE; only the source authority's
	// signing key authenticates the handshake. Production
	// deployments SHOULD supply both for defence-in-depth.
	SourceEvidence    []byte
	SourceMeasurement []byte
}

// CoordinationResult is returned on successful CoordinateRestore. All
// its IDs are populated when the function returns nil error; on
// failure, intermediate IDs may be populated to assist diagnostics.
// The restore's completion is confirmed separately, by ConfirmRestore.
type CoordinationResult struct {
	HandshakeRequestID     ids.RequestID
	HandshakeAuditID       ids.AuditEventID
	AttestationAuditID     ids.AuditEventID
	KeyReleaseAuditID      ids.AuditEventID
	DestinationMeasurement []byte
	// RecipientKeySHA256 identifies the attested per-handshake key the
	// DEKs were encapsulated to; the destination logs the same digest.
	RecipientKeySHA256 []byte
	// RecipientKeySuite is the KEM suite the key is under and the DEKs
	// were encapsulated with; the destination logs the same suite.
	RecipientKeySuite Suite
	PolicyVersion     string
	TokenID           ids.DecisionID
	DispatchedAt      time.Time
	// RefusalID is set when what the destination was given is not a token
	// but a custodian's refusal of the key it is assembling (ADR 0042,
	// decision 6): the refusal's ID, as this authority's log records it.
	// CoordinateRestore then also returns the custodian's reason.
	RefusalID ids.DecisionID
}

// --- Audit payload types -------------------------------------------

// handshakeInitiatedPayload is the JSON payload of a
// KindCrossCloudHandshakeInitiated audit event. The handshake nonce
// itself is NOT included — only its SHA-256 hash, so the audit chain
// can correlate without leaking the nonce value.
type handshakeInitiatedPayload struct {
	DecisionID          ids.DecisionID `json:"decision_id"`
	RequestID           ids.RequestID  `json:"request_id"`
	DestinationKind     tee.Provider   `json:"destination_kind"`
	DestinationEndpoint string         `json:"destination_endpoint"`
	HandshakeNonceHash  []byte         `json:"handshake_nonce_hash"`
	HandshakeNonceLen   int            `json:"handshake_nonce_len"`
	InitiatedAt         time.Time      `json:"initiated_at"`
}

// attestationVerifiedPayload is the JSON payload of a
// KindCrossCloudAttestationVerified audit event.
type attestationVerifiedPayload struct {
	DecisionID             ids.DecisionID `json:"decision_id"`
	RequestID              ids.RequestID  `json:"request_id"`
	DestinationKind        tee.Provider   `json:"destination_kind"`
	DestinationMeasurement []byte         `json:"destination_measurement"`
	// DestinationDetail is what the verifier said beyond the measurement
	// (the platform, the GPUs and their evaluations), when it had more.
	DestinationDetail  *tee.AttestationDetail `json:"destination_detail,omitempty"`
	EvidenceHash       []byte                 `json:"evidence_hash"`
	RecipientKeySHA256 []byte                 `json:"recipient_key_sha256"`
	RecipientKeySuite  string                 `json:"recipient_key_suite"`
	// Assembling is the key the destination said, under this Evidence,
	// that it is assembling from custodians' shares (ADR 0042); Words the
	// words of the sentinel's it said, under the same Evidence, that its
	// copy of the outbox holds.
	Assembling ids.KeyID    `json:"assembling,omitempty"`
	Words      []OutboxWord `json:"words,omitempty"`
	VerifiedAt time.Time    `json:"verified_at"`
}

// Stages at which a key release can be refused, as recorded in
// KindKeyReleaseDenied payloads.
const (
	denialAttestation = "attestation" // the destination could not prove its TEE or its key
	denialPolicy      = "policy"      // the operator's policy refused the verified destination
	denialCustody     = "custody"     // the custodian releases no share of the key the destination is assembling
)

// keyReleaseDeniedPayload is the JSON payload of a KindKeyReleaseDenied
// audit event (ADR 0010).
type keyReleaseDeniedPayload struct {
	DecisionID             ids.DecisionID `json:"decision_id"`
	RequestID              ids.RequestID  `json:"request_id"`
	DestinationKind        tee.Provider   `json:"destination_kind"`
	DestinationMeasurement []byte         `json:"destination_measurement,omitempty"`
	Stage                  string         `json:"stage"`
	Reason                 string         `json:"reason"`
	PolicyVersion          string         `json:"policy_version"`
	PolicyList
	DeniedAt time.Time `json:"denied_at"`

	// A custodian that found the generation the destination is assembling
	// wanting tells the destination so, in a refusal under its signature
	// (ADR 0042, decision 6). The record of such a denial names that
	// refusal: its ID, the key refused, the reason as the refusal carries
	// it, the key the destination made for the handshake the refusal was
	// given in, and how many more milliseconds the custodian's decision
	// stayed open. It is made before the refusal is sent. Absent from
	// every other denial: nothing was said to the destination.
	RefusalID          ids.DecisionID `json:"refusal_id,omitempty"`
	KeyID              ids.KeyID      `json:"key_id,omitempty"`
	RefusalReason      string         `json:"refusal_reason,omitempty"`
	RecipientKeySHA256 []byte         `json:"recipient_key_sha256,omitempty"`
	DecisionOpenMillis int64          `json:"decision_open_ms,omitempty"`
}

// record puts a denial on this authority's log: what p says of it, under
// the request's decision, destination and policy.
func (c *Coordinator) record(req CoordinationRequest, requestID ids.RequestID, p keyReleaseDeniedPayload) (ids.AuditEventID, error) {
	p.DecisionID, p.RequestID, p.DestinationKind = req.DecisionID, requestID, req.DestinationKind
	p.PolicyVersion, p.PolicyList = under(c.policy)
	payload, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return c.auditChain.Emit(audit_event.KindKeyReleaseDenied, payload, req.SessionID, req.ManifestID, requestID)
}

// deny records a refused key release before the refusal is returned, so
// the flow ends on the record as a decision rather than trailing off. The
// refusal stands even if it cannot be recorded; the returned error then
// says so as well. A refusal of the destination — of what it attests, or by
// the policy of the machine it proved to be — is marked as one that stands
// on it (DestinationError).
func (c *Coordinator) deny(req CoordinationRequest, requestID ids.RequestID, stage string, measurement []byte, refusal error) error {
	if _, err := c.record(req, requestID, keyReleaseDeniedPayload{
		DestinationMeasurement: measurement, Stage: stage, Reason: refusal.Error(), DeniedAt: c.clock.Now().UTC(),
	}); err != nil {
		return errors.Join(refusal, fmt.Errorf("kms.CoordinateRestore: recording the refusal failed: %w", err))
	}
	switch stage {
	case denialAttestation:
		return onItsAnswer(refusal)
	case denialPolicy:
		return onItsTEE(refusal)
	}
	return refusal
}

// keyReleaseAuthorizedPayload is the JSON payload of a
// KindKeyReleaseAuthorized audit event. Recorded only on policy
// approval; denial returns an error and emits no Authorized event.
type keyReleaseAuthorizedPayload struct {
	DecisionID             ids.DecisionID `json:"decision_id"`
	RequestID              ids.RequestID  `json:"request_id"`
	TokenID                ids.DecisionID `json:"token_id"`
	DestinationKind        tee.Provider   `json:"destination_kind"`
	DestinationMeasurement []byte         `json:"destination_measurement"`
	KeyIDs                 []ids.KeyID    `json:"key_ids"`
	// Shares, when what was released is a custodian's shares of those
	// keys and not the keys (ADR 0042): which share of which sharing,
	// in the order of KeyIDs.
	Shares []ReleasedShare `json:"shares,omitempty"`
	// DeliveryMode is the KEM suite the DEKs were encapsulated under
	// (ADR 0029); CryptoProfile the profile that chose it.
	DeliveryMode       string `json:"delivery_mode"`
	CryptoProfile      string `json:"crypto_profile"`
	RecipientKeySHA256 []byte `json:"recipient_key_sha256"`
	PolicyVersion      string `json:"policy_version"`
	PolicyList
	PolicyReason string    `json:"policy_reason"`
	AuthorizedAt time.Time `json:"authorized_at"`
	// DecisionOpenMillis, with Shares: for how many more milliseconds the
	// custodian's decision stayed open when the shares were released, as
	// the token says it (ADR 0042, decision 5).
	DecisionOpenMillis int64 `json:"decision_open_ms,omitempty"`
	// Ring, with Shares released under a policy that names a fleet: the
	// turn of the ring they were released in, as the token says it (ADR
	// 0044, decision 2).
	Ring *krt.Ring `json:"ring,omitempty"`
}

// ReleasedShare is one share a custodian released, as its audit log
// records it: the key, the share's index, how many shares of the sharing
// give the key back, and the sharing's name — the ID of its commitments.
type ReleasedShare struct {
	KeyID     ids.KeyID `json:"key_id"`
	Index     uint32    `json:"index"`
	Threshold int       `json:"threshold"`
	Sharing   string    `json:"sharing"`
}

// --- Coordinator main logic ----------------------------------------

// CoordinateRestore runs the full cross-cloud handshake → verify →
// policy → wrap → dispatch flow synchronously. Returns once the
// KeyReleaseToken has been dispatched; the destination's restore is
// confirmed later, from its TEE-signed receipt, by ConfirmRestore.
//
// The function emits exactly three audit events on the success path
// (Handshake → Attestation → KeyRelease). Each emission is
// audit-first-class: the record is durably appended BEFORE the
// outward action it describes is taken.
//
// On any failure, the function returns immediately. Already-emitted
// audit events stay in the chain — they record what was decided up
// to the point of failure, which is the desired audit-trail
// behaviour.
func (c *Coordinator) CoordinateRestore(
	ctx context.Context,
	req CoordinationRequest,
) (CoordinationResult, error) {
	if err := c.validateRequest(req); err != nil {
		return CoordinationResult{}, err
	}

	// 1. Generate request id + handshake nonce.
	requestID, err := c.idGenerator.NewRequestID()
	if err != nil {
		return CoordinationResult{}, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"kms.CoordinateRestore: request id generation failed",
			err,
		)
	}
	nonce, err := c.nonceSource(tee.NonceMinBytes)
	if err != nil {
		return CoordinationResult{}, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			"kms.CoordinateRestore: nonce generation failed",
			err,
		)
	}
	if len(nonce) < tee.NonceMinBytes {
		return CoordinationResult{}, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("kms.CoordinateRestore: nonceSource returned %d bytes; minimum is %d", len(nonce), tee.NonceMinBytes),
			nil,
		)
	}

	now := c.clock.Now().UTC()

	// 2. Emit KindCrossCloudHandshakeInitiated BEFORE dispatch.
	nonceHash := crypto.SHA256(nonce)
	hsPayload, err := json.Marshal(handshakeInitiatedPayload{
		DecisionID:          req.DecisionID,
		RequestID:           requestID,
		DestinationKind:     req.DestinationKind,
		DestinationEndpoint: req.DestinationEndpoint,
		HandshakeNonceHash:  nonceHash[:],
		HandshakeNonceLen:   len(nonce),
		InitiatedAt:         now,
	})
	if err != nil {
		return CoordinationResult{}, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"kms.CoordinateRestore: handshake audit payload marshal failed",
			err,
		)
	}
	hsAuditID, err := c.auditChain.Emit(
		audit_event.KindCrossCloudHandshakeInitiated,
		hsPayload,
		req.SessionID,
		req.ManifestID,
		requestID,
	)
	if err != nil {
		return CoordinationResult{}, err
	}

	// 3. Build + sign + dispatch CrossCloudHandshakeRequest: of schema 3
	// with the lineage of a custodian's set, and as it was written before
	// without one (cchr.SchemaVersionLineage).
	hsSchema := cchr.SchemaVersionCurrent
	if len(req.Lineage) != 0 {
		hsSchema = cchr.SchemaVersionLineage
	}
	hsReq := cchr.CrossCloudHandshakeRequest{
		SchemaVersion:       hsSchema,
		RequestID:           requestID,
		DecisionID:          req.DecisionID,
		DestinationTEEKind:  req.DestinationKind,
		DestinationEndpoint: req.DestinationEndpoint,
		HandshakeNonce:      nonce,
		KEMSuites:           c.suites.SuiteIDs(),
		CustodyLineage:      req.Lineage,
		SourceEvidence:      req.SourceEvidence,
		SourceMeasurement:   req.SourceMeasurement,
		InitiatedAt:         now,
		SigningKeyID:        c.signingKID,
		// Signature filled by SignWith.
		AuditEventID: hsAuditID,
	}
	// Pre-fill a sentinel signature so Validate (called by SignWith→
	// CanonicalJSON's contract caller chain) does not reject; SignWith
	// nulls the signature and signs over the canonical bytes anyway.
	hsReq.Signature = []byte{0x00}
	if err := hsReq.SignWith(c.keySigner); err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID}, err
	}

	hsResp, err := c.transport.SendHandshakeRequest(ctx, req.DestinationEndpoint, hsReq)
	if err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID},
			onItsAnswer(shared_errors.Operational(
				shared_errors.CodeResourceExhausted,
				"kms.CoordinateRestore: handshake transport failed",
				err,
			))
	}
	if len(hsResp.Evidence) == 0 {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID},
			onItsAnswer(shared_errors.Integrity(
				shared_errors.CodeAttestationDenied,
				"kms.CoordinateRestore: destination returned empty Evidence",
				nil,
			))
	}

	// 4. The destination must name the KEM suite it chose from the
	// request's list — one this policy accepts — and present the key its
	// TEE generated under it for this handshake; the Evidence must have
	// been quoted over RecipientChallengeV2(suite, key, nonce). Verifying
	// under that challenge proves, in one check and for every TEE family,
	// a genuine TEE with the attested measurement, freshness, and that
	// the suite and the key are the TEE's own rather than substituted in
	// transit. Without such a key there is nothing safe to wrap to, so
	// there is no fallback.
	early := CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID}
	if hsResp.RecipientKeySuite == "" {
		return early, c.deny(req, requestID, denialAttestation, nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			"kms.CoordinateRestore: destination named no KEM suite for its recipient key (ADR 0029: both daemons move together)",
			nil,
		))
	}
	suite := Suite(hsResp.RecipientKeySuite)
	if !c.suites.Allows(suite) {
		return early, c.deny(req, requestID, denialAttestation, nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.CoordinateRestore: destination answered under KEM suite %q, which the %s profile does not accept (offered %v)", hsResp.RecipientKeySuite, c.suites.Profile(), c.suites.SuiteIDs()),
			nil,
		))
	}
	if err := suite.ValidateRecipientPublicKey(hsResp.RecipientPublicKey); err != nil {
		return early, c.deny(req, requestID, denialAttestation, nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.CoordinateRestore: destination presented no usable %s recipient key", suite),
			err,
		))
	}
	recipientPub := append([]byte(nil), hsResp.RecipientPublicKey...)
	recipientKeyHash := crypto.SHA256(recipientPub)

	verifier := req.Verifier
	if verifier == nil {
		if verifier, err = c.verifiers.Resolve(req.DestinationKind); err != nil {
			return early, err
		}
	}
	// A destination that names the key it is assembling quoted over the
	// challenge that commits to the name as well, and to the words of the
	// sentinel's it says it holds (ADR 0042, decision 6). Only such a
	// destination names words, and what it names has their form.
	challenge := RecipientChallengeV2(suite, recipientPub, nonce)
	switch err := checkOutboxWords(hsResp.Words); {
	case !hsResp.Assembling.IsZero() && !bundle.IsKeyID(string(hsResp.Assembling)):
		// What it names goes onto this authority's log with the attestation
		// verified, and is held to its form first (finding A8-9).
		return early, c.deny(req, requestID, denialAttestation, nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.CoordinateRestore: what the destination names as the key it is assembling (%d bytes) is no genome key's ID", len(hsResp.Assembling)), nil))
	case err != nil:
		return early, c.deny(req, requestID, denialAttestation, nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			"kms.CoordinateRestore: the words of the sentinel's the destination named are not well formed", err))
	case hsResp.Assembling.IsZero() && len(hsResp.Words) != 0:
		return early, c.deny(req, requestID, denialAttestation, nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			"kms.CoordinateRestore: the destination named words of the sentinel's and no key it is assembling: nothing vouches for them", nil))
	case !hsResp.Assembling.IsZero():
		challenge = RecipientChallengeV3(suite, recipientPub, nonce, hsResp.Assembling, hsResp.Words)
	}
	measurement, detail, err := tee.VerifyDetailed(verifier, hsResp.Evidence, challenge)
	if err != nil {
		return early, c.deny(req, requestID, denialAttestation, nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			"kms.CoordinateRestore: destination Evidence does not verify for the presented recipient key and suite under this nonce",
			err,
		))
	}
	measurementBytes := measurement[:]

	// 5. Emit KindCrossCloudAttestationVerified.
	evidenceHash := crypto.SHA256(hsResp.Evidence)
	avPayload, err := json.Marshal(attestationVerifiedPayload{
		DecisionID:             req.DecisionID,
		RequestID:              requestID,
		DestinationKind:        req.DestinationKind,
		DestinationMeasurement: measurementBytes,
		DestinationDetail:      detail,
		EvidenceHash:           evidenceHash[:],
		RecipientKeySHA256:     recipientKeyHash[:],
		RecipientKeySuite:      string(suite),
		Assembling:             hsResp.Assembling,
		Words:                  hsResp.Words,
		VerifiedAt:             c.clock.Now().UTC(),
	})
	if err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID},
			shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				"kms.CoordinateRestore: attestation audit payload marshal failed",
				err,
			)
	}
	avAuditID, err := c.auditChain.Emit(
		audit_event.KindCrossCloudAttestationVerified,
		avPayload,
		req.SessionID,
		req.ManifestID,
		requestID,
	)
	if err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID}, err
	}

	// A custodian learns here which key the attested destination is
	// assembling, and releases its share of that key or none. What it
	// found of the generation, when it found it wanting, it tells the
	// destination in the same handshake.
	if req.Share != nil {
		attested := CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, DestinationMeasurement: measurementBytes}
		// A custodian says nothing to a destination its policy does not
		// release to — neither its share nor its refusal, which is a word
		// of its own under its signature — and holds no generation to its
		// checks for it (finding A8-9). The policy is asked of the key the
		// destination names; what the share is of is asked again below.
		if !hsResp.Assembling.IsZero() {
			verdict, err := c.policy.AuthorizeKeyRelease(req.DestinationKind, measurementBytes, req.DecisionID, []ids.KeyID{hsResp.Assembling})
			switch {
			case err != nil:
				return attested, err
			case !verdict.Authorized:
				return attested, c.deny(req, requestID, denialPolicy, measurementBytes, shared_errors.Authority(
					shared_errors.CodeAttestationDenied, fmt.Sprintf("kms.CoordinateRestore: policy denied key release: %s", verdict.Reason), nil))
			}
		}
		materials, err := c.shareOf(req, Named{KeyID: hsResp.Assembling, Words: hsResp.Words})
		var found *NotVouched
		switch {
		case errors.As(err, &found):
			attested.RefusalID, err = c.refuse(ctx, req, requestID, measurementBytes, recipientKeyHash[:], hsResp.Assembling, found, err)
			return attested, err
		case err != nil:
			return attested, c.deny(req, requestID, denialCustody, measurementBytes, err)
		}
		req.KeysToRelease = materials
	}

	// 6. Apply policy.
	keyIDs := make([]ids.KeyID, 0, len(req.KeysToRelease))
	for _, k := range req.KeysToRelease {
		keyIDs = append(keyIDs, k.KeyID)
	}
	settled := func() {}
	if held, ok := c.policy.(HeldPolicy); ok {
		settled = held.Hold()
	}
	defer settled()
	verdict, err := c.policy.AuthorizeKeyRelease(req.DestinationKind, measurementBytes, req.DecisionID, keyIDs)
	if err != nil {
		return CoordinationResult{
			HandshakeRequestID:     requestID,
			HandshakeAuditID:       hsAuditID,
			AttestationAuditID:     avAuditID,
			DestinationMeasurement: measurementBytes,
		}, err
	}
	if !verdict.Authorized {
		return CoordinationResult{
				HandshakeRequestID:     requestID,
				HandshakeAuditID:       hsAuditID,
				AttestationAuditID:     avAuditID,
				DestinationMeasurement: measurementBytes,
			},
			c.deny(req, requestID, denialPolicy, measurementBytes, shared_errors.Authority(
				shared_errors.CodeAttestationDenied,
				fmt.Sprintf("kms.CoordinateRestore: policy denied key release: %s", verdict.Reason),
				nil,
			))
	}

	// 7. Allocate token id; build per-key wraps.
	tokenID, err := c.idGenerator.NewDecisionID()
	if err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, DestinationMeasurement: measurementBytes},
			shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				"kms.CoordinateRestore: token id generation failed",
				err,
			)
	}
	// A request releases keys or shares (validateRequest): the token is
	// of the one or of the other.
	schema := krt.SchemaVersionCurrent
	var released []ReleasedShare
	wrappedKeys := make([]krt.WrappedKey, 0, len(req.KeysToRelease))
	for i, m := range req.KeysToRelease {
		if m.Share == nil && m.Purpose != krt.PurposeSealing {
			return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, DestinationMeasurement: measurementBytes},
				shared_errors.Structural(
					shared_errors.CodeFieldValueInvalid,
					fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d].Purpose must be PurposeSealing (=%d); got %d", i, krt.PurposeSealing, m.Purpose),
					nil,
				)
		}
		purpose, aad := PurposeCrossCloudDEK, canonicalWrapAAD(tokenID, measurementBytes, m.KeyID)
		if m.Share != nil {
			sharing := keyshare.Commitments(m.Share.Commitments)
			schema = krt.SchemaVersionShares
			purpose, aad = PurposeCrossCloudShare, shareWrapAAD(tokenID, measurementBytes, m.KeyID, *m.Share)
			released = append(released, ReleasedShare{KeyID: m.KeyID, Index: m.Share.Index, Threshold: sharing.Threshold(), Sharing: sharing.ID()})
		}
		ct, err := suite.Wrap(purpose, m.Plaintext, recipientPub, aad)
		if err != nil {
			return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, DestinationMeasurement: measurementBytes}, err
		}
		wrappedKeys = append(wrappedKeys, krt.WrappedKey{
			KeyID:      m.KeyID,
			Purpose:    m.Purpose,
			Suite:      string(suite),
			Ciphertext: ct,
			AAD:        aad,
			Share:      m.Share,
		})
	}

	// A share is released under a custodian's open decision, and says how
	// long that decision stays open: asked now, with the share chosen and
	// wrapped, and after the destination answered the handshake — so the
	// destination, counting from its answer, is done with the share no
	// later than the custodian is done with the decision.
	var openFor int64
	if len(released) > 0 {
		openFor = int64(req.OpenFor() / time.Millisecond)
		attested := CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, DestinationMeasurement: measurementBytes}
		switch {
		case openFor < 1:
			return attested, c.deny(req, requestID, denialCustody, measurementBytes, shared_errors.Operational(
				shared_errors.CodeResourceExhausted,
				"kms.CoordinateRestore: the decision this share would be released under has run out: no share is released under it",
				nil,
			))
		case openFor > krt.MaxDecisionOpenMillis:
			return attested, shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("kms.CoordinateRestore: a decision open for %d more milliseconds; a token of shares says at most %d", openFor, krt.MaxDecisionOpenMillis),
				nil,
			)
		}
	}

	authorizedAt := c.clock.Now().UTC()
	policyVersion, list := under(c.policy)

	// 8. Emit KindKeyReleaseAuthorized BEFORE dispatching token.
	krPayload, err := json.Marshal(keyReleaseAuthorizedPayload{
		DecisionID:             req.DecisionID,
		RequestID:              requestID,
		TokenID:                tokenID,
		DestinationKind:        req.DestinationKind,
		DestinationMeasurement: measurementBytes,
		KeyIDs:                 keyIDs,
		Shares:                 released,
		DeliveryMode:           string(suite),
		CryptoProfile:          string(c.suites.Profile()),
		RecipientKeySHA256:     recipientKeyHash[:],
		PolicyVersion:          policyVersion,
		PolicyList:             list,
		PolicyReason:           verdict.Reason,
		AuthorizedAt:           authorizedAt,
		DecisionOpenMillis:     openFor,
		Ring:                   ringOf(req.Ring),
	})
	if err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, DestinationMeasurement: measurementBytes},
			shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				"kms.CoordinateRestore: key release audit payload marshal failed",
				err,
			)
	}
	krAuditID, err := c.auditChain.Emit(
		audit_event.KindKeyReleaseAuthorized,
		krPayload,
		req.SessionID,
		req.ManifestID,
		requestID,
	)
	settled()
	if err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, DestinationMeasurement: measurementBytes}, err
	}

	// 9. Build + sign + dispatch KeyReleaseToken. Shares released in a
	// turn of a fleet's ring go in a token that names the turn.
	if req.Ring != nil {
		schema = krt.SchemaVersionRing
	}
	token := krt.KeyReleaseToken{
		SchemaVersion:          schema,
		TokenID:                tokenID,
		DecisionID:             req.DecisionID,
		RequestID:              requestID,
		DestinationMeasurement: measurementBytes,
		Wrapped:                wrappedKeys,
		PolicyVersion:          policyVersion,
		AuthorizedAt:           authorizedAt,
		DecisionOpenMillis:     openFor,
		Ring:                   ringOf(req.Ring),
		SigningKeyID:           c.signingKID,
		AuditEventID:           krAuditID,
		Signature:              []byte{0x00},
	}
	if err := token.SignWith(c.keySigner); err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, KeyReleaseAuditID: krAuditID, DestinationMeasurement: measurementBytes}, err
	}
	if err := c.transport.SendKeyReleaseToken(ctx, req.DestinationEndpoint, token); err != nil {
		return CoordinationResult{HandshakeRequestID: requestID, HandshakeAuditID: hsAuditID, AttestationAuditID: avAuditID, KeyReleaseAuditID: krAuditID, DestinationMeasurement: measurementBytes},
			onItsAnswer(shared_errors.Operational(
				shared_errors.CodeResourceExhausted,
				"kms.CoordinateRestore: token transport failed",
				err,
			))
	}

	return CoordinationResult{
		HandshakeRequestID:     requestID,
		HandshakeAuditID:       hsAuditID,
		AttestationAuditID:     avAuditID,
		KeyReleaseAuditID:      krAuditID,
		DestinationMeasurement: measurementBytes,
		RecipientKeySHA256:     recipientKeyHash[:],
		RecipientKeySuite:      suite,
		PolicyVersion:          policyVersion,
		TokenID:                tokenID,
		DispatchedAt:           authorizedAt,
	}, nil
}

// validateRequest runs structural checks on a CoordinationRequest.
// The request must specify a non-zero DecisionID, a known
// DestinationKind, a non-empty DestinationEndpoint, and at least one
// KeyMaterial entry with non-empty plaintext.
func (c *Coordinator) validateRequest(req CoordinationRequest) error {
	if req.DecisionID.IsZero() {
		return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.CoordinateRestore: DecisionID required", nil)
	}
	if req.DestinationKind == "" {
		return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.CoordinateRestore: DestinationKind required", nil)
	}
	if req.Verifier == nil && !c.verifiers.Has(req.DestinationKind) {
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("kms.CoordinateRestore: no verifier registered for %q (available: %v)", req.DestinationKind, c.verifiers.Providers()),
			nil,
		)
	}
	if req.DestinationEndpoint == "" {
		return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.CoordinateRestore: DestinationEndpoint required", nil)
	}
	// A release of shares is made under a custodian's decision, and says
	// how long that decision stays open; a release of keys has no such
	// thing to say.
	needsOpenFor := func(shares bool) error {
		switch {
		case shares && req.OpenFor == nil:
			return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.CoordinateRestore: a release of shares says how long the custodian's decision stays open: OpenFor required", nil)
		case !shares && req.OpenFor != nil:
			return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent, "kms.CoordinateRestore: OpenFor is a custodian's, with a release of shares; a release of keys has no decision's life to state", nil)
		}
		return nil
	}
	// The lineage of a custodian's set in force goes with a release of
	// shares, within what a handshake carries.
	lineage := func(shares bool) error {
		switch {
		case !shares && len(req.Lineage) != 0:
			return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent, "kms.CoordinateRestore: a lineage is a custodian's, with a release of shares; a release of keys is one authority's, and has no set of custodians to show", nil)
		case len(req.Lineage) > cchr.MaxCustodyLineageBytes:
			return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, fmt.Sprintf("kms.CoordinateRestore: a lineage of %d bytes; a handshake carries at most %d", len(req.Lineage), cchr.MaxCustodyLineageBytes), nil)
		}
		return nil
	}
	// The turn of a ring goes with a release of shares, and names the
	// policy it is under in full.
	ring := func(shares bool) error {
		switch r := req.Ring; {
		case r == nil:
		case !shares:
			return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent, "kms.CoordinateRestore: a turn of a ring is a custodian's, with a release of shares; a release of keys is one authority's, and is of no turn", nil)
		case r.PolicySerial == 0 || len(r.PolicySHA256) != sha256.Size:
			return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, fmt.Sprintf("kms.CoordinateRestore: Ring names the policy its turn is under by a serial from 1 and the %d bytes of its digest", sha256.Size), nil)
		}
		return nil
	}
	if req.Share != nil {
		if len(req.KeysToRelease) != 0 {
			return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent, "kms.CoordinateRestore: a request names the keys to release or how a custodian's share is chosen, not both", nil)
		}
		if err := needsOpenFor(true); err != nil {
			return err
		}
		if err := lineage(true); err != nil {
			return err
		}
		if err := ring(true); err != nil {
			return err
		}
		return c.validateSource(req)
	}
	if len(req.KeysToRelease) == 0 {
		return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.CoordinateRestore: KeysToRelease must contain at least one key", nil)
	}
	// An entry is a share when it says so either way: by its purpose or
	// by its share section. What says it half-way is refused below.
	isShare := func(m KeyMaterial) bool { return m.Share != nil || m.Purpose == krt.PurposeSealingShare }
	shares := isShare(req.KeysToRelease[0])
	for i, m := range req.KeysToRelease {
		if m.KeyID.IsZero() {
			return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d].KeyID required", i), nil)
		}
		if len(m.Plaintext) == 0 {
			return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d].Plaintext required", i), nil)
		}
		if isShare(m) != shares {
			return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent, "kms.CoordinateRestore: a release is of keys or of shares of keys, not of both", nil)
		}
		if !shares {
			continue
		}
		if err := checkShare(i, m); err != nil {
			return err
		}
	}
	if shares {
		if err := ofOneCustodian(req.KeysToRelease); err != nil {
			return err
		}
	}
	if err := needsOpenFor(shares); err != nil {
		return err
	}
	if err := lineage(shares); err != nil {
		return err
	}
	if err := ring(shares); err != nil {
		return err
	}
	return c.validateSource(req)
}

// ringOf is a copy of the turn a release is made in, for the token and
// the record: nil for none.
func ringOf(r *krt.Ring) *krt.Ring {
	if r == nil {
		return nil
	}
	return &krt.Ring{PolicySerial: r.PolicySerial, PolicySHA256: append([]byte(nil), r.PolicySHA256...), Turn: r.Turn}
}

// MaxSharesOfAKey bounds the shares of one key a custodian releases in one
// release: one of each sharing it holds a checked share of, no more than a
// re-dealing's opening names of a generation, and no more than a
// destination takes from one custodian.
const MaxSharesOfAKey = 4

// ofOneCustodian says why the shares of a release — each one checkShare
// holds to — are not what one custodian releases: all of its place (the
// index of every share), of each sharing of a key once, and no more than
// MaxSharesOfAKey of one key; nil when they are. A custodian has one share
// of a sharing, at its place, the same place in each sharing.
func ofOneCustodian(ms []KeyMaterial) error {
	seen := make(map[ids.KeyID][]string, len(ms))
	for i, m := range ms {
		sharing, of := keyshare.Commitments(m.Share.Commitments).ID(), seen[m.KeyID]
		switch {
		case m.Share.Index != ms[0].Share.Index:
			return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent,
				fmt.Sprintf("kms.CoordinateRestore: share %d is of place %d, share 0 of place %d; a custodian releases at its place", i, m.Share.Index, ms[0].Share.Index), nil)
		case slices.Contains(of, sharing):
			return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent,
				fmt.Sprintf("kms.CoordinateRestore: share %d is a second share of one sharing of key %q; a custodian has one of each", i, m.KeyID), nil)
		case len(of) == MaxSharesOfAKey:
			return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent,
				fmt.Sprintf("kms.CoordinateRestore: share %d is a share of a sharing of key %q past %d; a custodian releases no more", i, m.KeyID, MaxSharesOfAKey), nil)
		}
		seen[m.KeyID] = append(of, sharing)
	}
	return nil
}

// shareOf asks the custodian for its shares of the key the destination is
// assembling and holds the answer to what a release of shares is: at least
// one, each of that key and no other, each what checkShare holds every
// share to, all at one place, and of each sharing once (ofOneCustodian).
func (c *Coordinator) shareOf(req CoordinationRequest, named Named) ([]KeyMaterial, error) {
	assembling := named.KeyID
	if assembling.IsZero() {
		return nil, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			"kms.CoordinateRestore: the destination named no key it is assembling: it takes no shares, or it holds no generation to assemble", nil)
	}
	ms, err := req.Share(named)
	if err != nil {
		return nil, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.CoordinateRestore: no share of key %q, which the destination is assembling, is released", assembling), err)
	}
	if len(ms) == 0 {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing,
			fmt.Sprintf("kms.CoordinateRestore: no share of key %q, which the destination is assembling, was offered", assembling), nil)
	}
	for i, m := range ms {
		if m.KeyID != assembling {
			return nil, shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent,
				fmt.Sprintf("kms.CoordinateRestore: the destination is assembling key %q; share %d offered is of key %q", assembling, i, m.KeyID), nil)
		}
		if len(m.Plaintext) == 0 {
			return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, fmt.Sprintf("kms.CoordinateRestore: share %d offered is empty", i), nil)
		}
		if err := checkShare(i, m); err != nil {
			return nil, err
		}
	}
	if err := ofOneCustodian(ms); err != nil {
		return nil, err
	}
	return ms, nil
}

// validateSource holds the optional mutual-attestation fields to their
// form.
func (c *Coordinator) validateSource(req CoordinationRequest) error {
	if len(req.SourceMeasurement) != 0 {
		if _, err := tee.MeasurementFromBytes(req.SourceMeasurement); err != nil {
			return shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("kms.CoordinateRestore: SourceMeasurement must be 32, 48 or 64 bytes when present; got %d", len(req.SourceMeasurement)),
				err,
			)
		}
	}
	return nil
}

// checkShare holds a share that is to be released to what it says it is,
// before anything is sent: a share of this build's scheme that checks
// against the commitments it travels with, under the index it names. A
// share that does not check is not released: the destination would find
// the fault and name this authority for it.
func checkShare(i int, m KeyMaterial) error {
	if m.Share == nil {
		return shared_errors.Structural(shared_errors.CodeRequiredFieldMissing,
			fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d] has the purpose of a share and does not say of which sharing", i), nil)
	}
	if m.Purpose != krt.PurposeSealingShare {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d] is a share; its Purpose must be PurposeSealingShare (=%d); got %d", i, krt.PurposeSealingShare, m.Purpose), nil)
	}
	if m.Share.Scheme != keyshare.Scheme {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d] is a share of scheme %q; this build shares under %q", i, m.Share.Scheme, keyshare.Scheme), nil)
	}
	sh, err := keyshare.ParseShare(m.Plaintext)
	if err != nil {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d]", i), err)
	}
	if sh.Index != m.Share.Index {
		return shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent,
			fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d] is the share with index %d, named as index %d", i, sh.Index, m.Share.Index), nil)
	}
	if err := keyshare.Commitments(m.Share.Commitments).Check(sh); err != nil {
		return shared_errors.Integrity(shared_errors.CodeFieldValueInvalid, fmt.Sprintf("kms.CoordinateRestore: KeysToRelease[%d] is not released", i), err)
	}
	return nil
}

// shareAADLabel leads the additional data of a wrapped share.
const shareAADLabel = "vault-genome xcc-share-aad v1"

// shareWrapAAD computes the additional data a wrapped share is bound to:
// SHA-256 over the label and, each behind its length, the token ID, the
// destination's measurement, the key ID, the scheme, the share's index
// and the sharing's ID (keyshare.Commitments.ID). A share moved to
// another token, another destination, another key, another index or
// another set of commitments does not open.
func shareWrapAAD(tokenID ids.DecisionID, destinationMeasurement []byte, keyID ids.KeyID, share krt.Share) []byte {
	var index [4]byte
	binary.BigEndian.PutUint32(index[:], share.Index)
	h := sha256.New()
	h.Write([]byte(shareAADLabel))
	for _, part := range [][]byte{
		[]byte(tokenID), destinationMeasurement, []byte(keyID), []byte(share.Scheme), index[:],
		[]byte(keyshare.Commitments(share.Commitments).ID()),
	} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return h.Sum(nil)
}

// canonicalWrapAAD computes the AAD bound into each WrappedKey's
// AES-GCM tag. The AAD is SHA-256(TokenID || DestinationMeasurement
// || KeyID), encoded as raw bytes. Both source-side wrapping and
// destination-side unwrapping derive identical AAD.
func canonicalWrapAAD(tokenID ids.DecisionID, destinationMeasurement []byte, keyID ids.KeyID) []byte {
	// slices.Concat sizes the join itself, so no size arithmetic stands
	// in front of the allocation (CodeQL go/allocation-size-overflow).
	h := crypto.SHA256(slices.Concat([]byte(tokenID), destinationMeasurement, []byte(keyID)))
	return h[:]
}
