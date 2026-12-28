// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package key_release_token defines the KeyReleaseToken canonical
// contract — the signed authority artifact dispatched by a release-
// side authority to a destination environment AFTER successful
// cross-cloud attestation handshake, authorising delivery of wrapped
// data-encryption keys (DEKs) to the destination.
//
// # Doctrinal role
//
// A KeyReleaseToken is the second of the two cross-cloud wire artifacts
// (the first being CrossCloudHandshakeRequest). It is dispatched only
// after:
//
//  1. The destination has produced Evidence under the source-supplied
//     handshake nonce.
//  2. The source authority's KMS Coordinator has resolved the
//     appropriate Verifier from its tee.Registry and validated the
//     Evidence (KindCrossCloudAttestationVerified audit event
//     emitted).
//  3. The source authority's KeyReleasePolicy has authorised key
//     release for the verified destination measurement
//     (KindKeyReleaseAuthorized audit event emitted).
//
// The token carries a list of WrappedKey entries — each one is a DEK
// encapsulated to the destination's attested X25519 public key via the
// production KEM (ADR 0009). Only the destination TEE — which holds the
// corresponding private key, bound to its attestation Evidence
// (REPORT_DATA = hash(pubkey ‖ nonce)) — can decapsulate it. This is the
// cryptographic gate that prevents an attacker who intercepts the token in
// transit from extracting the DEKs: even with the bytes and the (public)
// measurement in hand, the attacker lacks the TEE-held private key. (The
// legacy symmetric measurement-derived wrap it replaced was defect b — the
// measurement is a public reference value, not a secret — and remains only in
// the simulation wrapper.)
//
// AuditEventID points at the KindKeyReleaseAuthorized audit record,
// asserted before the token is dispatched. An un-evidenced token is
// structurally invalid (audit-first-class invariant).
//
// Canonical term: "Key Release Token" — Phase 4. See ADR 0006
// §"New Wire Contracts".
package key_release_token

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	// SchemaVersionMin stays 1; Current is 2 since ADR 0029: a
	// schema-2 token names the KEM suite of every wrapped key
	// (WrappedKey.Suite), a schema-1 token names none and its keys are
	// under the ECIES of ADR 0009. Safe additions bump Max (not Min);
	// reordering or reinterpretation bumps Min and Current together.
	//
	// Max is 3 since ADR 0042: a schema-3 token is a token of shares
	// (SchemaVersionShares). A token of whole keys is still written as
	// schema 2, to the byte, so a destination that has not moved reads
	// what a single release authority sends as it did.
	//
	// Max is 4 since ADR 0044: a schema-4 token is a token of shares
	// released in a turn of a fleet's ring (SchemaVersionRing). A token
	// of shares released under a policy that names no fleet is still
	// written as schema 3, to the byte.
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 4
	SchemaVersionCurrent uint16 = 2

	// SchemaVersionShares is the schema of a token whose wrapped
	// entries are shares of keys and not keys (ADR 0042): every entry
	// has PurposeSealingShare and says, in WrappedKey.Share, which share
	// of which sharing it holds. A token holds keys or shares, never
	// both.
	SchemaVersionShares uint16 = 3

	// SchemaVersionRing is the schema of a token of shares released in a
	// turn of a fleet's ring (ADR 0044, decision 2). It is a token of
	// shares in everything a schema-3 token is, and names in Ring the
	// operator's policy and the turn under it its custodian released the
	// shares in.
	SchemaVersionRing uint16 = 4

	// PurposeSealing is the keys.Purpose value (3) reserved for
	// AES-256-GCM sealing keys. A WrappedKey delivered via Phase 4
	// MUST carry this purpose — sealing is the only Phase 4 use case
	// for cross-cloud key delivery. Mirrors keys.PurposeSealing
	// without importing /internal/vault/keys, keeping the contract
	// layer self-contained.
	PurposeSealing uint8 = 3

	// MaxDecisionOpenMillis bounds what a token of shares may say is left
	// of its custodian's decision (DecisionOpenMillis): a day, the most a
	// failover policy lets a decision live.
	MaxDecisionOpenMillis int64 = 24 * 60 * 60 * 1000

	// PurposeSealingShare marks a wrapped entry that is one share of a
	// sealing key (ADR 0042): what is wrapped is not the key KeyID names
	// but a custodian's share of it. A share is never registered as a
	// key. The destination combines as many shares of one sharing as
	// its threshold, each from a different custodian, and only what
	// they give is the key. The value is one no keys.Purpose has, so
	// that a share is never taken for a key of the keystore.
	PurposeSealingShare uint8 = 5
)

// KeyReleaseToken is the source-authority artifact that authorises
// delivery of wrapped DEKs to a verified destination.
type KeyReleaseToken struct {
	SchemaVersion uint16 `json:"schema_version"`

	// TokenID is unique per release event. The destination MUST
	// reject a token whose TokenID has already been consumed in this
	// session, defending against replay of the same authorised
	// release.
	TokenID ids.DecisionID `json:"token_id"`

	// DecisionID binds this token to a specific source-side
	// ReleaseDecision. The destination MUST refuse to apply a token
	// whose DecisionID does not match the in-flight handshake's
	// DecisionID.
	DecisionID ids.DecisionID `json:"decision_id"`

	// RequestID binds this token to a specific
	// CrossCloudHandshakeRequest exchange. The destination MUST
	// refuse to apply a token whose RequestID does not match the
	// handshake it just completed.
	RequestID ids.RequestID `json:"request_id"`

	// DestinationMeasurement is the destination's verified
	// measurement. The destination MUST reject a token whose
	// DestinationMeasurement does not equal its local TEE Producer's
	// Measurement byte-for-byte. Length: 32, 48 or 64 bytes (see
	// ValidMeasurementLen).
	DestinationMeasurement []byte `json:"destination_measurement"`

	// Wrapped is the slice of sealed DEKs being released. Order is
	// significant only for canonicalization stability; the
	// destination indexes by KeyID, not position.
	Wrapped []WrappedKey `json:"wrapped"`

	// PolicyVersion is the version string of the KeyReleasePolicy
	// that authorised this release. Recorded in the audit payload so
	// that auditors can replay the policy against historical
	// decisions.
	PolicyVersion string `json:"policy_version"`

	// AuthorizedAt is the source-authority wall-clock moment the
	// KeyReleasePolicy approved the release. Used for freshness
	// checks at the destination — a token consumed long after its
	// AuthorizedAt is suspicious and SHOULD be rejected per operator
	// policy.
	AuthorizedAt time.Time `json:"authorized_at"`

	// DecisionOpenMillis, in a token of shares (schema 3), is how many
	// more milliseconds the custodian's decision this share is released
	// under stays open, counted down when the token was made (ADR 0042,
	// decision 5). The destination keeps the share no longer than that,
	// counted by its own clock from its answer to the token's handshake —
	// which it gave before the token was made — so the share is gone there
	// by the time the decision is closed. A custodian releases no share
	// under a decision that has no whole millisecond left. Absent in a
	// token of keys.
	DecisionOpenMillis int64 `json:"decision_open_ms,omitempty"`

	// Ring, in a token of shares released in a turn of a fleet's ring
	// (schema 4), is that turn (ADR 0044, decision 2). The destination
	// takes the shares only under the same policy, with shares of the same
	// turn, and signs for the restore in that turn. Absent in every other
	// token.
	Ring *Ring `json:"ring,omitempty"`

	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature"`

	// AuditEventID points at the KindKeyReleaseAuthorized audit
	// event that records this dispatch. An un-evidenced token is
	// structurally invalid (audit-first-class invariant).
	AuditEventID ids.AuditEventID `json:"audit_event_id"`
}

// WrappedKey holds one sealed DEK plus its routing metadata.
type WrappedKey struct {
	// KeyID identifies the key inside the destination's local
	// keystore once unwrapped. The destination registers the
	// unwrapped material under this KeyID for the existing bootstrap
	// orchestrator to consume.
	KeyID ids.KeyID `json:"key_id"`

	// Purpose declares the keys.Purpose value the unwrapped material
	// will assume in the destination's keystore. Phase 4 admits only
	// PurposeSealing (= keys.PurposeSealing). Future versions may
	// extend.
	Purpose uint8 `json:"purpose"`

	// Suite names the KEM suite of ADR 0029 the DEK is encapsulated
	// under (schema 2; required there, absent in schema 1). It is the
	// suite the destination named in its handshake answer; the
	// destination refuses a wrapped key under any other.
	Suite string `json:"suite,omitempty"`

	// Ciphertext is the wrapped DEK material: under Suite, the HPKE
	// encapsulated key followed by the AEAD ciphertext with its tag,
	// decapsulable only with the private key the destination TEE
	// generated for this handshake (ADR 0029); in schema 1, the ECIES of
	// ADR 0009 — ephPub(32) ‖ nonce(12) ‖ AES-256-GCM ciphertext.
	Ciphertext []byte `json:"ciphertext"`

	// AAD is the additional-authenticated-data binding the wrap to
	// the token. Canonical form: SHA-256(TokenID || DestinationMeasurement || KeyID).
	// The destination's Sealer.Unseal MUST be invoked with the
	// identical AAD; mismatch causes Integrity failure. For a share
	// the canonical form binds the share's place in its sharing as
	// well (kms.ShareWrapAAD).
	AAD []byte `json:"aad"`

	// Share says which share the ciphertext holds: present exactly
	// when Purpose is PurposeSealingShare (schema 3).
	Share *Share `json:"share,omitempty"`
}

// Ring places a release in a fleet's ring (ADR 0044, decision 2): the
// operator's policy that names the fleet, by its serial and the SHA-256
// of the signed policy, and the turn under it, counted from 0, in which
// the custodian that signs the token released its shares. One turn
// performs at most one move, so a share is of the move of its turn: what
// was released in one turn gives no key with what was released in
// another.
type Ring struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 []byte `json:"policy_sha256"`
	Turn         uint64 `json:"turn"`
}

// Share places a wrapped share in its sharing (ADR 0042): the scheme,
// the share's index, and the commitments every share of that sharing is
// checked against. The custodian that signs the token took the
// commitments from the seal record of the generation — signed by the
// sentinel and quoted by the primary's chip — and held its own share to
// them before releasing it. The contract holds the section to its form;
// what the scheme's arithmetic says of it is the destination's to check.
type Share struct {
	// Scheme names the sharing (keyshare.Scheme); opaque here.
	Scheme string `json:"scheme"`
	// Index is the share's index in the sharing, from 1.
	Index uint32 `json:"index"`
	// Commitments are the sharing's commitments, the constant terms
	// first: as many as the shares that give the key back.
	Commitments [][]byte `json:"commitments"`
}
