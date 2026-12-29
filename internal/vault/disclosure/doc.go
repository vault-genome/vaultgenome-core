// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package disclosure releases the components of an AI Genome to a compute
// worker one at a time: Staged Disclosure, stage 4 of the nine-stage flow
// (ADR 0015).
//
// What it guarantees:
//
//   - The components of a session go out in order. SequenceIndex begins at
//     0 and has no gaps, and a refused emission does not move it.
//   - A component leaves this package only sealed with AES-256-GCM. The
//     associated data names the session, the component, its index, the
//     policy version and the recipient key. The caller's plaintext is wiped
//     before the call returns, refused or not.
//   - Nothing is released in a session that has expired, or that was issued
//     under another policy than the active one (R-7).
//   - The authority's key signs every message, and its
//     DISCLOSURE_AUTHORIZED event is on the audit log before the caller has
//     the message.
//
// StagedIssuer seals and signs one message. StagedSequencer runs it over
// the components of a job and writes their events; the flow in
// /internal/vault/orchestration drives it.
//
// The doctrine tests (/test/doctrine, invariants 4 and 7) hold that a
// message names one component, and that this package imports nothing that
// writes to a file, to the network or to a log.
package disclosure
