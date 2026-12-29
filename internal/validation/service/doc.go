// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package service runs a validation: it runs the six operational checks, puts
// the verdicts of the three dimensions (operational, semantic, behavioral) on
// the audit log, aggregates them and returns the ValidationResult.
//
// The semantic and the behavioral verdict are the equivalence gate's: it holds
// the model's outputs to the genome's sealed references. The caller supplies
// both (ValidateInputs.Verdicts). The operational verdict is this service's
// own, by internal/validation/operational.
//
// Validation precedes release (invariant 5, ADR 0004). A flow asks for a
// validation before it decides (internal/vault/orchestration), and its
// ReleaseDecision names the ValidationResult it stands on.
//
// What one validation does:
//
//   - A request that lacks one of the two supplied verdicts is refused, and
//     nothing is on the log.
//   - VALIDATION_STARTED is appended before any check runs.
//   - The operational dimension runs first. Where it fails, the other two
//     are skipped: they get no event and no place in the result.
//   - Aggregate makes the overall verdict of the three.
//   - VALIDATION_COMPLETED is appended after the result is fully
//     constructed and before it is surfaced to the caller.
//   - result.Validate() runs as a post-condition so malformed verdicts
//     cannot escape the Service.
package service
