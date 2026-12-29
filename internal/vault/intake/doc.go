// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package intake is the entry point for RecoveryRequest objects into the
// vault — stage 1 of the nine-stage flow. It performs the first shape and
// identity checks and hands admitted requests to /internal/vault/trust for
// authority evaluation.
//
// Intake is not authority. It decides only whether a request is
// well-formed enough to present to trust. It rejects on structural grounds
// (malformed, duplicate) and never on continuity-policy grounds, which are
// trust's. internal/vault/orchestration records REQUEST_RECEIVED for every
// request intake admits, before the request goes on to trust (ADR 0015).
package intake
