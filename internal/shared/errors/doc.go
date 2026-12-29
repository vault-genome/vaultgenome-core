// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package errors defines the classified errors of the platform. Each has a
// category, a stable code and a message:
//
//   - Structural: a malformed contract, a wrong schema version.
//   - Authority: the authority denied it (trust, policy, session).
//   - Operational: it could not be done (a deadline, a closed store).
//   - Integrity: a signature, a hash or a chain does not verify.
//   - Incident: a sign of tampering or of an adversary.
//
// The category decides more than the words. A flow that ends with an
// Integrity or an Incident error is on the audit log as an incident
// (internal/vault/orchestration), and a client is answered by it. An
// integrity failure that is called structural hides what happened.
//
// # Message and cause
//
// A classified error prints itself as "category[code]: message: cause".
// The message says what failed, in the caller's terms; the cause is left
// to the error, which prints it after the message. A message that carries
// the cause as well — formatted into it, through its Error(), or in a
// variable built from it — says everything twice: the package's tests walk
// the module and refuse such a caller (callers_test.go), and Semgrep rule
// vg-error-cause-twice marks one in review.
package errors
