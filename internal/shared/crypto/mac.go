// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// HMACSize is the HMAC-SHA-256 tag length in bytes.
const HMACSize = sha256.Size

// HMACSHA256 computes HMAC-SHA-256(key, msg). Returns a freshly-allocated
// slice of length HMACSize.
//
// The key length is NOT policed here: HMAC is defined for arbitrary key
// lengths (shorter keys are zero-padded, longer keys are hashed down).
// Callers that require a specific key length (e.g. 32 bytes for the
// Return Path session MAC key) MUST validate length at their own layer.
func HMACSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// HMACSHA256Verify returns nil if tag equals HMAC-SHA-256(key, msg),
// using a constant-time comparison. On mismatch returns an Integrity-
// classified error (so callers' audit routing treats it as a
// tamper-adjacent event).
//
// tag MUST be exactly HMACSize bytes. A length mismatch is itself an
// integrity failure — a truncated tag on the wire is indistinguishable
// from an adversarial shortening and is handled identically.
func HMACSHA256Verify(key, msg, tag []byte) error {
	if len(tag) != HMACSize {
		return shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"crypto: HMAC-SHA-256 tag length wrong",
			nil,
		)
	}
	expected := HMACSHA256(key, msg)
	if !hmac.Equal(expected, tag) {
		return shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"crypto: HMAC-SHA-256 verification failed",
			nil,
		)
	}
	return nil
}

// HKDFSHA256 is HKDF (RFC 5869) with HMAC-SHA-256, computed by the
// cryptographic module's own crypto/hkdf (ADR 0030): the module keys the
// extract step's HMAC with the salt, which the Security Policy allows to
// be shorter than a MAC key (CMVP #5247 §2.7, IG C.M). An HMAC keyed with
// a short salt outside the module is refused under fips140=only.
//
// Parameters:
//
//   - salt: optional; nil is the default all-zero salt of HashSize bytes.
//     A caller that gives one gives a domain-separation label.
//   - ikm: input keying material. The Return Path's is the nonces of both
//     peers.
//   - info: per-context label; MUST uniquely identify the protocol, its
//     version and the key's purpose. The Return Path's is "rp-wire-v1.0
//     session-mac" and the handshake's DerivationContext.
//   - length: number of bytes to output, at most 255*HashSize (8160 for
//     SHA-256), the limit of RFC 5869.
//
// It returns the derived bytes, a Structural error if length is out of
// range, or an Integrity error if the module refuses.
func HKDFSHA256(salt, ikm, info []byte, length int) ([]byte, error) {
	if length < 0 {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"crypto: HKDF output length must be non-negative",
			nil,
		)
	}
	if length > 255*HashSize {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"crypto: HKDF output length exceeds 255*HashSize (RFC 5869)",
			nil,
		)
	}
	if length == 0 {
		return []byte{}, nil
	}
	okm, err := hkdf.Key(sha256.New, ikm, salt, string(info), length)
	if err != nil {
		return nil, shared_errors.Integrity(
			shared_errors.CodeFieldValueInvalid,
			"crypto: HKDF failed",
			err,
		)
	}
	return okm, nil
}
