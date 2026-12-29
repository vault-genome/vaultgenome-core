// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package key_release_token defines the KeyReleaseToken canonical contract:
// the signed message in which a release authority sends genome keys, or a
// custodian its shares of them, to a destination that has proved its TEE (ADR
// 0006, ADR 0042).
//
// It is the second of the two messages the authority sends to the
// destination, after the CrossCloudHandshakeRequest. It is sent only once:
//
//  1. The destination answered the handshake with Evidence under the
//     authority's nonce, and the Evidence verified: the event
//     KindCrossCloudAttestationVerified is on the log.
//  2. The KeyReleasePolicy allowed the release to the measurement that
//     Evidence proved: the event KindKeyReleaseAuthorized is on the log.
//
// Each WrappedKey is encapsulated to the public key the destination made for
// this handshake, which its TEE bound into the Evidence (ADR 0009, ADR 0029).
// Only the destination holds the private key. Whoever reads the token on its
// way cannot open it, even knowing the destination's measurement, which is a
// public value.
//
// AuditEventID names the KindKeyReleaseAuthorized event that is on the log
// before the token is sent. A token without one is invalid: the audit log is
// a part of the decision (invariant 8, ADR 0004).
package key_release_token

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	// SchemaVersionCurrent is the schema a token of whole keys is written
	// under. A schema-2 token names the KEM suite of every wrapped key
	// (WrappedKey.Suite, ADR 0029). A schema-1 token names none, and its
	// keys are under the ECIES of ADR 0009. A new field raises Max and not
	// Min, so that what an older writer sends is still read. A field with
	// another meaning raises Min and Current together.
	//
	// A schema-3 token is a token of shares (SchemaVersionShares, ADR
	// 0042), and a schema-4 token one of shares released in a turn of a
	// fleet's ring (SchemaVersionRing, ADR 0044). A token of whole keys is
	// never written under them, and a token of shares under a policy that
	// names no fleet never under schema 4. So a destination that knows no
	// later schema reads each.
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

	// PurposeSealing is keys.PurposeSealing (3), the purpose of an
	// AES-256-GCM sealing key. A wrapped entry that is a whole key MUST
	// carry it: no key of another purpose crosses clouds.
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

	// TokenID is unique per release. It is bound into the AAD of every
	// wrapped key. A token is not taken twice: the first one that names a
	// handshake uses the handshake up.
	TokenID ids.DecisionID `json:"token_id"`

	// DecisionID binds this token to a specific source-side
	// ReleaseDecision. The destination MUST refuse to apply a token
	// whose DecisionID does not match the in-flight handshake's
	// DecisionID.
	DecisionID ids.DecisionID `json:"decision_id"`

	// RequestID binds this token to a specific CrossCloudHandshakeRequest
	// exchange. The destination MUST refuse a token whose RequestID names
	// no handshake it holds open.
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

	// AuthorizedAt is when the KeyReleasePolicy approved the release, by
	// the source authority's clock. The destination compares it with
	// nothing: a token's age is bounded by how long the destination holds
	// the handshake open.
	AuthorizedAt time.Time `json:"authorized_at"`

	// DecisionOpenMillis, in a token of shares (schemas 3 and 4), is how
	// many more milliseconds the custodian's decision this share is
	// released under stays open, counted down when the token was made (ADR
	// 0042, decision 5). The destination keeps the share no longer than
	// that, counted by its own clock from its answer to the token's
	// handshake — which it gave before the token was made — so the share
	// is gone there by the time the decision is closed. A custodian
	// releases no share under a decision that has no whole millisecond
	// left. Absent in a token of keys.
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
	// event that records this dispatch. A token without one is invalid
	// (audit-first-class invariant).
	AuditEventID ids.AuditEventID `json:"audit_event_id"`
}

// WrappedKey holds one sealed key, or one sealed share of a key, and says
// what it is.
type WrappedKey struct {
	// KeyID is the key's ID. The destination registers what it unwrapped
	// in its keystore under this ID, and its restorer asks for the key by
	// it.
	KeyID ids.KeyID `json:"key_id"`

	// Purpose says what is wrapped: PurposeSealing for a key, which the
	// destination registers under that purpose, or PurposeSealingShare for
	// a custodian's share of one.
	Purpose uint8 `json:"purpose"`

	// Suite names the KEM suite of ADR 0029 the DEK is encapsulated under.
	// It is required from schema 2 on and absent in schema 1. It is the
	// suite the destination named in its handshake answer; the
	// destination refuses a wrapped key under any other.
	Suite string `json:"suite,omitempty"`

	// Ciphertext is the wrapped DEK material: under Suite, the HPKE
	// encapsulated key followed by the AEAD ciphertext with its tag,
	// decapsulable only with the private key the destination TEE
	// generated for this handshake (ADR 0029); in schema 1, the ECIES of
	// ADR 0009 — ephPub(32) ‖ nonce(12) ‖ AES-256-GCM ciphertext.
	Ciphertext []byte `json:"ciphertext"`

	// AAD is the additional-authenticated-data binding the wrap to the token.
	// Canonical form: SHA-256(TokenID || DestinationMeasurement || KeyID). The
	// destination derives it anew, refuses a wrap that carries another one as an
	// Integrity failure, and opens the wrap with it. For a share the canonical
	// form binds the share's place in its sharing as well (shareWrapAAD in
	// internal/vault/kms).
	AAD []byte `json:"aad"`

	// Share says which share the ciphertext holds: present exactly
	// when Purpose is PurposeSealingShare (schemas 3 and 4).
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
