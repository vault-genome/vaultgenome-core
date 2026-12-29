// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package session issues, keeps and ends TrustedSessions, stage 3 of the
// nine-stage flow (ADR 0015). A session is a SessionObject under the
// authority's signature. Its SessionID stands on every disclosure, manifest,
// candidate, validation, decision and audit event of its flow.
//
// What it guarantees:
//
//   - A session keeps the policy version it was issued under (R-7,
//     docs/doctrine/README.md).
//   - It ends at ExpiresAt, and an invalidated session never becomes active
//     again.
//   - Every state it can be in is signed.
//
// An incident and an aborted flow invalidate their session
// (internal/vault/orchestration). Sessions are in memory only, so none
// outlives the process.
package session
