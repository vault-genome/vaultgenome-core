// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package operational judges the Operational dimension of a validation: is
// the context the candidate was made in still the one the authority granted?
//
// Six checks, and every one of them has to pass:
//
//	op.attestation_valid   — the attestation's outcome is allow, and its
//	                         signature verifies
//	op.attestation_ttl     — the attestation is within its TTL
//	op.session_valid       — the session is active, has not expired and is
//	                         the manifest's, and its signature verifies
//	op.manifest_integrity  — the manifest's signature verifies
//	op.tamper_absent       — no tampering was signalled during the session
//	op.policy_alignment    — the policy in force is the one the session was
//	                         opened under (R-7, docs/doctrine/README.md)
//
// All six always run, so that the record names every one that failed. Where
// one failed, the validation service skips the verdicts of the other two
// dimensions (internal/validation/service).
package operational
