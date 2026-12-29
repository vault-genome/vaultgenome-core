// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

// The ECIES of ADR 0009 (x25519-kem-v1): an ephemeral X25519 key, HKDF-SHA256
// and AES-256-GCM. No key is sent under it: what crosses clouds goes under the
// HPKE suites of ADR 0029 (suite.go). The escrow package opens documents that
// were wrapped under it (SuiteLegacyX25519).
//
// Wrapped layout: ephPub(32) || nonce(12) || ciphertext-with-tag.
//
// The file also holds what the X25519 suites share: the check of a recipient's
// public key.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/subtle"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

const kemInfoLabel = "vault-genome-xcc-kem-v1"

// RecipientKeySize is the length of an X25519 public or private key.
const RecipientKeySize = 32

// ValidateRecipientPublicKey accepts pub only if it is a usable X25519 public
// key: exactly 32 bytes and not a low-order point (which would give every
// encapsulation an all-zero shared secret). A point is of low order when
// its u-coordinate, decoded as RFC 7748 decodes it, is one of
// x25519SmallOrder: the check takes constant time, draws no randomness,
// and holds a key to what an X25519 with any of its keys would find, an
// all-zero shared secret.
func ValidateRecipientPublicKey(pub []byte) error {
	if crypto.FIPSOnly() {
		return legacyX25519Refusal("ValidateRecipientPublicKey")
	}
	if len(pub) != RecipientKeySize {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
			"kms: recipient public key must be a 32-byte X25519 key", nil)
	}
	if _, err := ecdh.X25519().NewPublicKey(pub); err != nil {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms: invalid X25519 recipient public key", err)
	}
	if x25519LowOrder(pub) {
		return shared_errors.Integrity(shared_errors.CodeFieldValueInvalid, "kms: recipient public key is a low-order point", nil)
	}
	return nil
}

// x25519SmallOrder are the 32-byte encodings, little-endian and with the
// top bit of the last byte clear, of the u-coordinates of the points of
// order dividing 8 on Curve25519 and on its twist: 0 (order 2), 1 and p−1
// (order 4), the two of order 8, and p and p+1 — 0 and 1 not reduced
// modulo p = 2^255−19, which RFC 7748 says to take as reduced. No other
// encoding names such a point: every other small-order value plus p is
// past 2^255. The list is libsodium's (has_small_order).
var x25519SmallOrder = [...][32]byte{
	{},
	{0x01},
	{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	{0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
}

// x25519LowOrder reports, in constant time, whether a 32-byte X25519
// public key names a point of low order (x25519SmallOrder): its top bit,
// which RFC 7748 masks, cleared, it is compared with every entry.
func x25519LowOrder(pub []byte) bool {
	var u [32]byte
	copy(u[:], pub)
	u[31] &= 0x7f
	found := 0
	for i := range x25519SmallOrder {
		found |= subtle.ConstantTimeCompare(u[:], x25519SmallOrder[i][:])
	}
	return found == 1
}

// legacyX25519Refusal names why this form is unavailable under
// fips140=only: the module refuses X25519 (ADR 0030). A caller sees the
// reason, not a panic from inside crypto/ecdh.
func legacyX25519Refusal(op string) error {
	return shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
		"kms: "+op+": x25519-kem-v1 is unavailable under fips140=only (the module refuses X25519); re-encapsulate under a suite of the fips or cnsa profile on a build without enforcement", nil)
}

// X25519KeyUnwrapper opens what was wrapped under x25519-kem-v1.
type X25519KeyUnwrapper struct{}

// Unwrap recovers the plaintext with recipientPriv, the 32-byte X25519 private
// key it was wrapped to. aad must be the bytes the wrapping bound into the
// AES-GCM tag.
func (X25519KeyUnwrapper) Unwrap(wrapped, recipientPriv, aad []byte) ([]byte, error) {
	if crypto.FIPSOnly() {
		return nil, legacyX25519Refusal("Unwrap")
	}
	if len(wrapped) < 32 {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "kms.Unwrap: wrapped material too short", nil)
	}
	curve := ecdh.X25519()
	priv, err := curve.NewPrivateKey(recipientPriv)
	if err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms.Unwrap: invalid recipient X25519 private key", err)
	}
	ephBytes := wrapped[:32]
	ephPub, err := curve.NewPublicKey(ephBytes)
	if err != nil {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "kms.Unwrap: invalid ephemeral public key", err)
	}
	shared, err := priv.ECDH(ephPub)
	if err != nil {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "kms.Unwrap: ECDH failed", err)
	}
	key, err := deriveKEMKey(shared, ephBytes, priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return aeadOpen(key, wrapped[32:], aad)
}

func deriveKEMKey(shared, ephPub, recipientPub []byte) ([]byte, error) {
	info := make([]byte, 0, len(kemInfoLabel)+len(ephPub)+len(recipientPub))
	info = append(info, []byte(kemInfoLabel)...)
	info = append(info, ephPub...)
	info = append(info, recipientPub...)
	k, err := crypto.HKDFSHA256(nil, shared, info, 32)
	if err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms: HKDF derivation failed", err)
	}
	return k, nil
}

// aeadOpen opens what AES-256-GCM sealed: blob is nonce ‖ ciphertext ‖ tag.
func aeadOpen(key, blob, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms: aes init failed", err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms: gcm init failed", err)
	}
	if len(blob) < gcm.Overhead() {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "kms: ciphertext too short", nil)
	}
	plain, err := gcm.Open(nil, nil, blob, aad)
	if err != nil {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "kms: tag verification failed (wrong key, AAD, or tampering)", err)
	}
	return plain, nil
}
