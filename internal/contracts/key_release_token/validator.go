// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package key_release_token

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// Validate runs static consistency checks. Invariants enforced here:
//
//   - SchemaVersion is in the supported range.
//   - All required IDs (TokenID, DecisionID, RequestID, SigningKeyID,
//     AuditEventID) are non-zero — un-evidenced releases are
//     structurally invalid.
//   - DestinationMeasurement is 32, 48 or 64 bytes (ValidMeasurementLen).
//   - Wrapped is non-empty (no token releases zero keys).
//   - Each WrappedKey:
//   - KeyID non-zero
//   - Purpose == PurposeSealing in schemas 1 and 2; in schemas 3 and 4
//     (ADR 0042) PurposeSealingShare, with the Share section: a scheme,
//     an index from 1 and at least two commitments. A token holds keys
//     or shares, never both, and no two shares of one sharing of a key:
//     a custodian may hold a share of more than one sharing of a key — a
//     re-dealing's, beside the one before it (ADR 0042, decision 8) — and
//     carries each once.
//   - Suite non-empty from schema 2, empty in schema 1 (ADR 0029)
//   - Ciphertext non-empty
//   - AAD non-empty (binds wrap to token)
//   - DecisionOpenMillis is 1 to MaxDecisionOpenMillis in a token of
//     shares — a share is released under a custodian's open decision, and
//     says for how many more milliseconds it stays open — and absent in a
//     token of keys.
//   - Ring is present exactly in schema 4 (ADR 0044): the policy by a
//     serial from 1 and a digest of 32 bytes, and the turn.
//   - PolicyVersion is non-empty (audit payload requires it).
//   - AuthorizedAt is non-zero.
//   - Signature is non-empty (sign-before-send required).
//
// The Validate function does NOT verify the signature itself — that is
// VerifySignature's responsibility. Validate does NOT verify that
// each WrappedKey actually unwraps under the destination's Sealer —
// that is the destination's CrossCloudReceiver responsibility at
// consume time.
func (t KeyReleaseToken) Validate() error {
	if t.SchemaVersion < SchemaVersionMin || t.SchemaVersion > SchemaVersionMax {
		return shared_errors.Structural(
			shared_errors.CodeSchemaVersionUnsupported,
			"key_release_token: schema_version out of supported range",
			nil,
		)
	}
	if t.TokenID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: token_id required",
			nil,
		)
	}
	if t.DecisionID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: decision_id required",
			nil,
		)
	}
	if t.RequestID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: request_id required",
			nil,
		)
	}
	if !ValidMeasurementLen(len(t.DestinationMeasurement)) {
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("key_release_token: destination_measurement must be 32, 48 or 64 bytes; got %d", len(t.DestinationMeasurement)),
			nil,
		)
	}
	if len(t.Wrapped) == 0 {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: wrapped must contain at least one key",
			nil,
		)
	}
	shares := t.SchemaVersion >= SchemaVersionShares
	// The sharings of each key the token carries a share of, by the digest
	// of their commitments: a second share of one is found in one look,
	// however many shares the token carries — this runs before the
	// signature is checked (finding A8-6).
	seen := make(map[string]map[[sha256.Size]byte]bool, len(t.Wrapped))
	for i, w := range t.Wrapped {
		if w.KeyID.IsZero() {
			return shared_errors.Structural(
				shared_errors.CodeRequiredFieldMissing,
				fmt.Sprintf("key_release_token: wrapped[%d].key_id required", i),
				nil,
			)
		}
		if err := w.validateShare(i, t.SchemaVersion); err != nil {
			return err
		}
		if shares {
			sharing := commitmentsDigest(w.Share.Commitments)
			if seen[string(w.KeyID)][sharing] {
				return shared_errors.Structural(
					shared_errors.CodeCrossFieldInconsistent,
					fmt.Sprintf("key_release_token: wrapped[%d] is a second share of one sharing of key %q; a token carries a custodian's share of each sharing of a key once", i, w.KeyID),
					nil,
				)
			}
			if seen[string(w.KeyID)] == nil {
				seen[string(w.KeyID)] = map[[sha256.Size]byte]bool{}
			}
			seen[string(w.KeyID)][sharing] = true
		}
		if t.SchemaVersion >= 2 && w.Suite == "" {
			return shared_errors.Structural(
				shared_errors.CodeRequiredFieldMissing,
				fmt.Sprintf("key_release_token: wrapped[%d].suite required from schema 2 (ADR 0029)", i),
				nil,
			)
		}
		if t.SchemaVersion < 2 && w.Suite != "" {
			return shared_errors.Structural(
				shared_errors.CodeCrossFieldInconsistent,
				fmt.Sprintf("key_release_token: wrapped[%d].suite is a schema-2 field; a schema-1 token names no suite", i),
				nil,
			)
		}
		if len(w.Ciphertext) == 0 {
			return shared_errors.Structural(
				shared_errors.CodeRequiredFieldMissing,
				fmt.Sprintf("key_release_token: wrapped[%d].ciphertext required", i),
				nil,
			)
		}
		if len(w.AAD) == 0 {
			return shared_errors.Structural(
				shared_errors.CodeRequiredFieldMissing,
				fmt.Sprintf("key_release_token: wrapped[%d].aad required", i),
				nil,
			)
		}
	}
	switch {
	case shares && (t.DecisionOpenMillis < 1 || t.DecisionOpenMillis > MaxDecisionOpenMillis):
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("key_release_token: decision_open_ms must be 1 to %d in a token of shares — for how many more milliseconds the decision the shares are released under stays open; got %d", MaxDecisionOpenMillis, t.DecisionOpenMillis),
			nil,
		)
	case !shares && t.DecisionOpenMillis != 0:
		return shared_errors.Structural(
			shared_errors.CodeCrossFieldInconsistent,
			fmt.Sprintf("key_release_token: decision_open_ms is a schema-%d field; a token of keys has none", SchemaVersionShares),
			nil,
		)
	}
	switch ring := t.Ring; {
	case t.SchemaVersion == SchemaVersionRing && ring == nil:
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			fmt.Sprintf("key_release_token: ring required in a schema-%d token: the policy and the turn its shares are released in", SchemaVersionRing),
			nil,
		)
	case t.SchemaVersion != SchemaVersionRing && ring != nil:
		return shared_errors.Structural(
			shared_errors.CodeCrossFieldInconsistent,
			fmt.Sprintf("key_release_token: ring is a schema-%d section; a schema-%d token has none", SchemaVersionRing, t.SchemaVersion),
			nil,
		)
	case ring != nil && ring.PolicySerial == 0:
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"key_release_token: ring.policy_serial is from 1",
			nil,
		)
	case ring != nil && len(ring.PolicySHA256) != sha256.Size:
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("key_release_token: ring.policy_sha256 must be %d bytes; got %d", sha256.Size, len(ring.PolicySHA256)),
			nil,
		)
	}
	if t.PolicyVersion == "" {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: policy_version required",
			nil,
		)
	}
	if t.AuthorizedAt.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: authorized_at required",
			nil,
		)
	}
	if t.SigningKeyID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: signing_key_id required",
			nil,
		)
	}
	if len(t.Signature) == 0 {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: signature required",
			nil,
		)
	}
	if t.AuditEventID.IsZero() {
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"key_release_token: audit_event_id required (un-evidenced releases are invalid)",
			nil,
		)
	}
	// What names the token and what it is of comes off the wire: each is
	// held to what an ID is before anything of it is kept or logged
	// (finding A8-6).
	named := []struct{ name, v string }{
		{"token_id", string(t.TokenID)}, {"decision_id", string(t.DecisionID)}, {"request_id", string(t.RequestID)},
		{"signing_key_id", string(t.SigningKeyID)}, {"audit_event_id", string(t.AuditEventID)},
	}
	for i, w := range t.Wrapped {
		named = append(named, struct{ name, v string }{fmt.Sprintf("wrapped[%d].key_id", i), string(w.KeyID)})
	}
	for _, id := range named {
		if err := ids.CheckWire(id.v); err != nil {
			return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, fmt.Sprintf("key_release_token: %s: %v", id.name, err), nil)
		}
	}
	return nil
}

// validateShare holds a wrapped entry to what its token is: a key in
// schemas 1 and 2, with no share section; a share in schemas 3 and 4,
// with one in its form.
func (w WrappedKey) validateShare(i int, schema uint16) error {
	if schema < SchemaVersionShares {
		if w.Purpose != PurposeSealing {
			return shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("key_release_token: wrapped[%d].purpose must be %d (sealing); got %d", i, PurposeSealing, w.Purpose),
				nil,
			)
		}
		if w.Share != nil {
			return shared_errors.Structural(
				shared_errors.CodeCrossFieldInconsistent,
				fmt.Sprintf("key_release_token: wrapped[%d].share is a schema-%d section; a token of keys has none", i, SchemaVersionShares),
				nil,
			)
		}
		return nil
	}
	if w.Purpose != PurposeSealingShare {
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("key_release_token: wrapped[%d].purpose must be %d (a share of a sealing key) in a schema-%d token; got %d", i, PurposeSealingShare, schema, w.Purpose),
			nil,
		)
	}
	s := w.Share
	switch {
	case s == nil:
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			fmt.Sprintf("key_release_token: wrapped[%d].share required: which share of which sharing the entry holds", i),
			nil,
		)
	case s.Scheme == "":
		return shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			fmt.Sprintf("key_release_token: wrapped[%d].share.scheme required", i),
			nil,
		)
	case s.Index == 0:
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("key_release_token: wrapped[%d].share.index is from 1", i),
			nil,
		)
	case len(s.Commitments) < 2:
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("key_release_token: wrapped[%d].share.commitments: a sharing has at least two; got %d", i, len(s.Commitments)),
			nil,
		)
	}
	for j, c := range s.Commitments {
		if len(c) == 0 {
			return shared_errors.Structural(
				shared_errors.CodeRequiredFieldMissing,
				fmt.Sprintf("key_release_token: wrapped[%d].share.commitments[%d] is empty", i, j),
				nil,
			)
		}
	}
	return nil
}

// ValidMeasurementLen reports whether n is the length of a TEE
// measurement the platform can pin in full: 32 bytes (SHA-256; the
// simulated TEE, SGX MRENCLAVE), 48 bytes (SHA-384; SEV-SNP MEASUREMENT,
// Nitro PCR0) or 64 bytes (SHA-512). It mirrors tee.MeasurementFromBytes
// (ADR 0007): a measurement is never truncated to fit.
func ValidMeasurementLen(n int) bool {
	return n == 32 || n == 48 || n == 64
}

// commitmentsDigest names a sharing by its commitments: each one's length,
// then its bytes, so that no two lists of commitments name one sharing.
func commitmentsDigest(commitments [][]byte) [sha256.Size]byte {
	h := sha256.New()
	var n [4]byte
	for _, c := range commitments {
		binary.BigEndian.PutUint32(n[:], uint32(len(c)))
		h.Write(n[:])
		h.Write(c)
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}
