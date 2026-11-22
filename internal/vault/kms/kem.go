// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

// X25519 key-encapsulation (ECIES), the only way a DEK crosses clouds (ADR
// 0009). Each DEK is encapsulated to the destination's X25519 public key with
// an ephemeral X25519 key, HKDF-SHA256 and AES-256-GCM; only the holder of the
// destination private key can unwrap. The destination generates that key
// inside its TEE for one handshake and never writes it anywhere, and proves the
// binding in the Evidence itself: it quotes over RecipientChallenge(pub,
// nonce), so a measurement (a public value) is never enough to unwrap and a
// key substituted in transit fails attestation.
//
// Wrapped layout: ephPub(32) || nonce(12) || ciphertext-with-tag.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

const kemInfoLabel = "vault-genome-xcc-kem-v1"

// kemBindLabel domain-separates the key-binding challenge from every other
// value the system asks a TEE to quote over. The Return Path's challenges are
// 32-byte SHA-256 transcripts under their own labels; this one is a 64-byte
// SHA-512, so no quote obtained through one protocol can satisfy the other.
const kemBindLabel = "vault-genome xcc-kem-bind v1"

// RecipientKeySize is the length of an X25519 public or private key.
const RecipientKeySize = 32

// RecipientChallenge is the attestation challenge a destination TEE quotes over
// when it presents recipientPub in answer to a handshake carrying nonce:
//
//	SHA-512(label ‖ len32(recipientPub) ‖ recipientPub ‖ len32(nonce) ‖ nonce)
//
// Quoting over this value instead of the bare nonce makes every tee.Verifier's
// freshness check double as the key binding, whatever the TEE family: Evidence
// that verifies under the challenge proves a genuine TEE with the attested
// measurement committed to recipientPub for this nonce. A key swapped in
// transit changes the challenge, and the Evidence no longer verifies.
func RecipientChallenge(recipientPub, nonce []byte) []byte {
	h := sha512.New()
	h.Write([]byte(kemBindLabel))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(recipientPub)))
	h.Write(n[:])
	h.Write(recipientPub)
	binary.BigEndian.PutUint32(n[:], uint32(len(nonce)))
	h.Write(n[:])
	h.Write(nonce)
	return h.Sum(nil)
}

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

// X25519KeyWrapper encapsulates a DEK to a recipient X25519 public key.
// legacyX25519Refusal names why the legacy ECIES wrapper is unavailable
// under fips140=only: the module refuses X25519 (ADR 0030). A caller sees
// the reason, not a panic from inside crypto/ecdh.
func legacyX25519Refusal(op string) error {
	return shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
		"kms: "+op+": x25519-kem-v1 is unavailable under fips140=only (the module refuses X25519); re-encapsulate under a suite of the fips or cnsa profile on a build without enforcement", nil)
}

type X25519KeyWrapper struct{}

// NewX25519KeyWrapper returns a stateless wrapper.
func NewX25519KeyWrapper() *X25519KeyWrapper { return &X25519KeyWrapper{} }

// Wrap encapsulates plaintext to recipientPub (a 32-byte X25519 public key).
// aad is bound into the AES-GCM tag.
func (X25519KeyWrapper) Wrap(plaintext, recipientPub, aad []byte) ([]byte, error) {
	if crypto.FIPSOnly() {
		return nil, legacyX25519Refusal("Wrap")
	}
	if len(plaintext) == 0 {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.Wrap: plaintext required", nil)
	}
	curve := ecdh.X25519()
	pub, err := curve.NewPublicKey(recipientPub)
	if err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms.Wrap: invalid recipient X25519 public key", err)
	}
	eph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted, "kms.Wrap: ephemeral key generation failed", err)
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, shared_errors.Integrity(shared_errors.CodeFieldValueInvalid, "kms.Wrap: ECDH failed", err)
	}
	key, err := deriveKEMKey(shared, eph.PublicKey().Bytes(), recipientPub)
	if err != nil {
		return nil, err
	}
	ct, err := aeadSeal(key, plaintext, aad)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(eph.PublicKey().Bytes())+len(ct))
	out = append(out, eph.PublicKey().Bytes()...)
	out = append(out, ct...)
	return out, nil
}

// X25519KeyUnwrapper is the destination-side counterpart.
type X25519KeyUnwrapper struct{}

// NewX25519KeyUnwrapper returns a stateless unwrapper.
func NewX25519KeyUnwrapper() *X25519KeyUnwrapper { return &X25519KeyUnwrapper{} }

// Unwrap recovers plaintext using recipientPriv (a 32-byte X25519 private key),
// which exists only inside the destination TEE, for one handshake.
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

// aeadSeal is AES-256-GCM with the nonce generated inside the module
// (ADR 0030); the output is nonce ‖ ciphertext ‖ tag, the shape the
// legacy wrapper always wrote.
func aeadSeal(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms: aes init failed", err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms: gcm init failed", err)
	}
	return gcm.Seal(nil, nil, plaintext, aad), nil
}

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
