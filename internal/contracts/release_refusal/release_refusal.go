// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package release_refusal defines the ReleaseRefusal canonical contract:
// what a custodian sends a destination in place of a key-release token
// when it releases no share of the key the destination is assembling (ADR
// 0042, decision 6).
//
// A destination that takes a genome key in custodians' shares names, in
// its answer to every handshake and under its TEE's quote, the key it is
// assembling. Each custodian holds that generation to its own checks. One
// that does not vouch for it — it was sealed within the policy's
// quarantine, or after the sentinel's last word, or the custodian's own
// share of it does not check — says so, under its signing key. When so
// many custodians have refused a generation that as many as the threshold
// can no longer release, the destination steps back and names the
// generation before.
//
// A refusal is of one handshake. It names the request it answers and the
// key the destination made for that handshake, which the destination's
// TEE quoted: a refusal given in one handshake is no refusal in another,
// and one given long ago does not send a destination back today. It is
// under the signature of a custodian the operator's policy names, so that
// only the policy's custodians are counted, each once.
package release_refusal

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// The schema version of the contract.
const (
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 1
	SchemaVersionCurrent uint16 = 1
)

const (
	// MaxReason bounds the reason a refusal carries: one line.
	MaxReason = 256
	// MaxDecisionOpenMillis bounds what a refusal may say is left of its
	// custodian's decision: a day, the most a failover policy lets a
	// decision live (the same bound as a token of shares has).
	MaxDecisionOpenMillis int64 = 24 * 60 * 60 * 1000
	// RecipientKeyDigestLen is the length of a SHA-256.
	RecipientKeyDigestLen = 32
)

// ReleaseRefusal is a custodian's refusal to release its share of the key
// a destination is assembling, given in the handshake it names.
type ReleaseRefusal struct {
	SchemaVersion uint16 `json:"schema_version"`

	// RefusalID is the refusal's own ID, as a token has one.
	RefusalID ids.DecisionID `json:"refusal_id"`

	// DecisionID is the custodian's decision the handshake was made
	// under, and RequestID the handshake: the destination counts a
	// refusal only for a handshake it answered, under that decision.
	DecisionID ids.DecisionID `json:"decision_id"`
	RequestID  ids.RequestID  `json:"request_id"`

	// RecipientKeySHA256 is the SHA-256 of the public key the destination
	// made for that handshake and its TEE quoted. It is what makes the
	// refusal that handshake's and no other's.
	RecipientKeySHA256 []byte `json:"recipient_key_sha256"`

	// DestinationMeasurement is the measurement the custodian verified
	// the destination's Evidence to: 32, 48 or 64 bytes.
	DestinationMeasurement []byte `json:"destination_measurement"`

	// KeyID is the key the destination said, under that Evidence, that it
	// is assembling: the generation the custodian does not vouch for.
	KeyID ids.KeyID `json:"key_id"`

	// Index is the custodian's place among the policy's custodians: the
	// index its shares carry.
	Index uint32 `json:"index"`

	// Reason says why the custodian releases no share of that key: one
	// line, for the destination's receipt and for a person.
	Reason string `json:"reason"`

	// DecisionOpenMillis is how many more milliseconds the custodian's
	// decision stays open, counted down when the refusal was made (ADR
	// 0042, decision 5). The destination counts the refusal for that long
	// by its own clock, from its answer to the handshake, as it keeps a
	// share: a refusal has the life of the decision it was given under.
	DecisionOpenMillis int64 `json:"decision_open_ms"`

	RefusedAt time.Time `json:"refused_at"`

	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature"`

	// AuditEventID points at the KindKeyReleaseDenied event on the
	// custodian's own log that records this refusal: it is on the record
	// before it is sent.
	AuditEventID ids.AuditEventID `json:"audit_event_id"`
}
