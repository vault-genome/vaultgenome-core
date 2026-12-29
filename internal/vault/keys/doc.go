// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package keys holds the keys of a process in its memory: the signing
// keys under which the authority's records and the audit events stand,
// each of its own suite (ADR 0031), and the AES-256-GCM keys that seal
// what is disclosed.
//
// What it guarantees:
//
//   - A key serves the Purpose it was registered for and no other. The
//     store refuses another use with an Integrity error.
//   - No method gives out a private key or a sealing key: a caller gets
//     the signature, the ciphertext or the public half.
//   - A KeyID that is taken is refused; no key is replaced in silence.
//   - Zeroize wipes every key.
//
// The store keeps nothing on disk. Its owner registers what it has read
// or received: cmd/sagvd and cmd/acp-compute read key files, plain or
// sealed to the host (ADR 0023), and cmd/acp-bootstrap registers the
// keys that are released to it (ADR 0006).
package keys
