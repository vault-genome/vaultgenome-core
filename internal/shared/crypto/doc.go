// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package crypto holds the cryptographic primitives the platform signs,
// seals and hashes with: the signature suites, AES-256-GCM, SHA-256,
// HMAC, HKDF, and the canonical JSON a signature or a hash is taken over.
//
// The choices are narrow. There are three signature suites: ed25519,
// ecdsa-p384-sha384 and ml-dsa-87 (ADR 0031). A signed record names its
// own, and a record of a suite this build does not know is refused.
// Material is sealed with AES-256-GCM alone, under a nonce of twelve
// bytes (R-10, docs/doctrine/README.md). Nothing falls back to another
// algorithm in silence. The KEM suites a key crosses clouds under are in
// internal/vault/kms (ADR 0029).
//
// Every primitive is the standard library's, and so the cryptographic
// module's in a FIPS build (ADR 0030). None is written here.
package crypto
