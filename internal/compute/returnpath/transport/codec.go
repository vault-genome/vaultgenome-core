// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"encoding/json"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// EncodeBody canonical-JSON-encodes a body value. The output is the
// exact byte sequence that will become a frame payload (before any MAC
// is appended by the session layer).
//
// It is crypto.CanonicalJSON, the encoder of the contracts' signatures
// and the audit events' hashes: a frame, a signature and a hash are over
// the same bytes. No frame is encoded otherwise.
//
// EncodeBody does not attach the FrameType discriminator: each body
// struct has a Type field of its own (`json:"type"`).
func EncodeBody(v any) ([]byte, error) {
	b, err := crypto.CanonicalJSON(v)
	if err != nil {
		return nil, shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: canonical encode failed",
			err,
		)
	}
	return b, nil
}

// typeProbe is the minimal shape used to extract the `type`
// discriminator before the caller knows which concrete body struct to
// decode into. Decoding a well-formed wire frame into typeProbe
// cannot fail on well-formed input because `type` is a plain string
// and any extra fields are ignored by encoding/json.
type typeProbe struct {
	Type string `json:"type"`
}

// PeekType extracts the `type` discriminator from a canonical-JSON
// body without decoding the rest of the frame. Returns Structural /
// CodeProtocolViolation if the payload is not a JSON object, or if
// the `type` field is missing or empty.
//
// Conn.Read and the handshake call it to know which body struct
// DecodeBody has to fill.
func PeekType(payload []byte) (string, error) {
	var t typeProbe
	if err := json.Unmarshal(payload, &t); err != nil {
		return "", shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: payload is not canonical JSON or not an object",
			err,
		)
	}
	if t.Type == "" {
		return "", shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: frame body missing mandatory type field",
			nil,
		)
	}
	return t.Type, nil
}

// DecodeBody decodes a canonical-JSON payload into dst. dst must be a
// non-nil pointer to a concrete body struct whose `Type` field's
// expected value is known to the caller (typically because PeekType
// has already been called).
//
// DecodeBody does not compare dst's Type with the payload's: callers
// have dispatched on the type already. Nor does it check that a field
// is there; each body's Validate does.
//
// Malformed JSON and a value of the wrong shape are Structural /
// CodeProtocolViolation, with the decoder's own error as the cause.
func DecodeBody(payload []byte, dst any) error {
	if dst == nil {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: DecodeBody called with nil destination",
			nil,
		)
	}
	if err := json.Unmarshal(payload, dst); err != nil {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: canonical-JSON decode into body failed",
			err,
		)
	}
	return nil
}
