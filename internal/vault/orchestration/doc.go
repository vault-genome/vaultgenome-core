// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package orchestration runs the nine stages of a gate job: request,
// trust, session, disclosure, delegated external compute, return,
// validation, release, audit (ADR 0015). An Authority starts a Flow for
// each request. The Flow drives the packages that decide (intake, trust,
// session, disclosure, validation, incident) in the order that
// TransitionTable allows.
//
// What it guarantees:
//
//   - A decision is on the audit log before it takes effect. A log that
//     does not take the record stops the stage: the caller has the error,
//     and nothing has changed (invariant #8).
//   - An answer is released only after a validation that passed. A flow
//     that goes to the decision without one can only be refused (invariant
//     #5).
//   - The operator's stop list is asked at trust, before the disclosure
//     and before a release (ADR 0010).
//   - A flow that cannot reach its decision is aborted: its session is
//     invalidated on the record, and a failure of integrity is recorded as
//     an incident (R-15, docs/doctrine/README.md).
//
// It is configured with AuthorityOptions.
package orchestration
