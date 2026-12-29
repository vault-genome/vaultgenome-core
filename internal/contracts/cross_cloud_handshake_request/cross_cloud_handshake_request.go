// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package cross_cloud_handshake_request defines the
// CrossCloudHandshakeRequest canonical contract: the signed message
// with which a release authority opens a restore on a host in another
// cloud (ADR 0006).
//
// It is the first of the two messages the authority sends to the
// destination; the KeyReleaseToken is the second. It carries:
//
//   - The DecisionID of the release it is sent under.
//   - The TEE family the destination is expected to run, and its
//     endpoint.
//   - A fresh nonce (at least 16 bytes), which the destination MUST put
//     into the Evidence it answers with.
//   - The KEM suites the authority accepts an answer under (ADR 0029).
//
// The authority signs it with its signing key, under
// keys.PurposeSigningAuthority. The destination verifies the signature
// against the authority's public key, which its operator put there
// before (ADR 0006, "Migration path").
//
// AuditEventID names the KindCrossCloudHandshakeInitiated event that is
// on the log before the request is sent. A request without one is
// invalid: the audit log is a part of the decision (invariant 8, ADR
// 0004).
package cross_cloud_handshake_request

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

const (
	// SchemaVersionCurrent is the schema a request without a lineage is
	// written under. A schema-2 request names the KEM suites the source
	// accepts (KEMSuites, ADR 0029), and a schema-1 request names none. A
	// new field raises Max and not Min, so that what an older writer sends
	// is still read. A field with another meaning raises Min and Current
	// together.
	//
	// A schema-3 request carries the lineage of its custodian's set in
	// force (SchemaVersionLineage; ADR 0042, decision 9), and nothing else
	// is written under schema 3. So a destination that reads schemas 1 and
	// 2 alone reads what a single release authority, or a custodian of the
	// policy's own set, sends.
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 3
	SchemaVersionCurrent uint16 = 2

	// SchemaVersionLineage is the schema of a request that carries the
	// lineage of its custodian's set in force (CustodyLineage), and of no
	// other: a schema-3 request carries one, a request of an earlier
	// schema none.
	SchemaVersionLineage uint16 = 3

	// HandshakeNonceMinBytes is the minimum acceptable length for the
	// handshake nonce. Aligned with tee.NonceMinBytes (RFC 9334 §10.1).
	HandshakeNonceMinBytes = tee.NonceMinBytes

	// MaxCustodyLineageBytes bounds the lineage a request carries: the
	// bound a sentinel and a machine of a re-dealing keep a lineage under
	// (sentinel.MaxLineageBytes, kept.MaxLineageBytes).
	MaxCustodyLineageBytes = 16 << 20
)

// CrossCloudHandshakeRequest is the source-authority artifact that
// initiates a cross-cloud restore handshake.
type CrossCloudHandshakeRequest struct {
	SchemaVersion uint16 `json:"schema_version"`

	// RequestID names this handshake on every audit event of the restore.
	// It is not the RecoveryRequest.RequestID of a release on this side.
	RequestID ids.RequestID `json:"request_id"`

	// DecisionID binds this handshake to a specific source-side
	// ReleaseDecision. The destination MUST refuse to consume a
	// later KeyReleaseToken whose DecisionID does not match.
	DecisionID ids.DecisionID `json:"decision_id"`

	// DestinationTEEKind is the TEE family the destination is expected to
	// run. The authority verifies the destination's Evidence with the
	// verifier its tee.Registry has for this family, so Evidence of
	// another family does not verify. A destination that runs another
	// family refuses the request.
	DestinationTEEKind tee.Provider `json:"destination_tee_kind"`

	// DestinationEndpoint is the operator-supplied transport hint
	// (e.g., "https://acp-bootstrap.example.com:8443"). Not
	// authenticated by this contract — transport-layer authentication
	// (mTLS) is the operator's responsibility.
	DestinationEndpoint string `json:"destination_endpoint"`

	// HandshakeNonce is fresh randomness (≥ HandshakeNonceMinBytes)
	// the destination MUST echo into its attestation Evidence. Replay
	// of a prior handshake response is rejected because the embedded
	// nonce will not match.
	HandshakeNonce []byte `json:"handshake_nonce"`

	// KEMSuites names, in the source's order of preference, the KEM
	// suites of ADR 0029 the source accepts an answer under (schema 2;
	// required there, absent in schema 1). The destination generates its
	// handshake key under the first it supports and names it in its
	// answer; the source refuses an answer under any other. The ids are
	// opaque strings to this contract; the kms package knows them.
	KEMSuites []string `json:"kem_suites,omitempty"`

	// SourceEvidence is attestation Evidence of the source authority's own
	// TEE, as raw bytes. It is optional. No program of this repository
	// sets it, and the destination does not read it.
	SourceEvidence []byte `json:"source_evidence,omitempty"`

	// SourceMeasurement is the measurement SourceEvidence is for: 32, 48
	// or 64 bytes, as tee.MeasurementFromBytes accepts. It is optional,
	// and is set and read as SourceEvidence is: by no program of this
	// repository.
	SourceMeasurement []byte `json:"source_measurement,omitempty"`

	// CustodyLineage, in a schema-3 request and in no other
	// (SchemaVersionLineage), is how the set of custodians in force for
	// the source came to be: the lineage of its re-dealings, as a machine
	// of that set gives it (ADR 0042, decisions 8 and 9). A custodian
	// whose set a re-dealing made carries it, as an endpoint in TLS
	// conveys its certificate chain to the peer in the handshake (RFC
	// 9846, Section 4.5.1): a destination whose copy of the outbox does
	// not show that set yet holds the lineage to the policy, keeps it, and
	// hears that set from then on — the custodian that came in by it among
	// them. It is under the signature, and the destination reads it only
	// once the signature verifies: the lineage is held to the chips of its
	// members, which costs more. Opaque bytes to this contract, at most
	// MaxCustodyLineageBytes; absent for a custodian of the policy's own
	// set, whose request is of schema 2.
	CustodyLineage []byte `json:"custody_lineage,omitempty"`

	// InitiatedAt is the source-authority wall-clock moment of
	// dispatch.
	InitiatedAt time.Time `json:"initiated_at"`

	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature"`

	// AuditEventID names the KindCrossCloudHandshakeInitiated event that
	// records this request. A request without one is invalid.
	AuditEventID ids.AuditEventID `json:"audit_event_id"`
}
