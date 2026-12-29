// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors

import (
	stderrors "errors"
	"fmt"
)

// Category is the class of an error. A flow that ends with an Integrity or
// an Incident error is recorded as an incident.
type Category uint8

const (
	// CategoryUnknown is what CategoryOf says of an error that is not
	// classified.
	CategoryUnknown Category = 0

	// CategoryStructural — malformed contract, wrong schema version,
	// missing required field. Not a security event.
	CategoryStructural Category = 1

	// CategoryAuthority — authority denied a request. A deny/restrict
	// AttestationResult, a revoked session, a policy miss. Recoverable;
	// caller surfaces to user with the Reason code.
	CategoryAuthority Category = 2

	// CategoryOperational — the operation could not be done: a deadline
	// passed, a resource is gone, a limit is reached, a check of the
	// operational dimension failed.
	CategoryOperational Category = 3

	// CategoryIntegrity — cryptographic or audit-chain integrity
	// violation. Signature fails, hash mismatch, chain gap detected. This
	// is always a critical signal.
	CategoryIntegrity Category = 4

	// CategoryIncident — a sign of tampering or of an adversary.
	CategoryIncident Category = 5
)

// String returns a stable, lowercase identifier for the category.
func (c Category) String() string {
	switch c {
	case CategoryStructural:
		return "structural"
	case CategoryAuthority:
		return "authority"
	case CategoryOperational:
		return "operational"
	case CategoryIntegrity:
		return "integrity"
	case CategoryIncident:
		return "incident"
	default:
		return "unknown"
	}
}

// Error is the common interface of every classified error in this package.
// It exposes the category and a stable machine-readable code alongside the
// human-readable message.
type Error interface {
	error
	Category() Category
	Code() string
	Unwrap() error
}

// classifiedError is the concrete implementation. It is unexported so all
// construction goes through the category-specific constructors.
type classifiedError struct {
	cat   Category
	code  string
	msg   string
	cause error
}

func (e *classifiedError) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("%s[%s]: %s: %v", e.cat, e.code, e.msg, e.cause)
	}
	return fmt.Sprintf("%s[%s]: %s", e.cat, e.code, e.msg)
}

func (e *classifiedError) Category() Category { return e.cat }
func (e *classifiedError) Code() string       { return e.code }
func (e *classifiedError) Unwrap() error      { return e.cause }

// Structural constructs a structural error.
func Structural(code, msg string, cause error) Error {
	return &classifiedError{cat: CategoryStructural, code: code, msg: msg, cause: cause}
}

// Authority constructs an authority error.
func Authority(code, msg string, cause error) Error {
	return &classifiedError{cat: CategoryAuthority, code: code, msg: msg, cause: cause}
}

// Operational constructs an operational error.
func Operational(code, msg string, cause error) Error {
	return &classifiedError{cat: CategoryOperational, code: code, msg: msg, cause: cause}
}

// Integrity constructs an integrity error. These are always critical.
func Integrity(code, msg string, cause error) Error {
	return &classifiedError{cat: CategoryIntegrity, code: code, msg: msg, cause: cause}
}

// Incident constructs an incident error. The flow it ends is recorded as
// an incident (internal/vault/orchestration).
func Incident(code, msg string, cause error) Error {
	return &classifiedError{cat: CategoryIncident, code: code, msg: msg, cause: cause}
}

// ---- classification helpers -------------------------------------------------

// CategoryOf returns the Category of err if it is a classified Error,
// otherwise CategoryUnknown.
func CategoryOf(err error) Category {
	var e Error
	if stderrors.As(err, &e) {
		return e.Category()
	}
	return CategoryUnknown
}

// Is reports whether err has the given category in its cause chain.
func Is(err error, cat Category) bool {
	var e Error
	if stderrors.As(err, &e) {
		return e.Category() == cat
	}
	return false
}

// CodeOf returns the stable code of err, or the empty string if err is
// not classified.
func CodeOf(err error) string {
	var e Error
	if stderrors.As(err, &e) {
		return e.Code()
	}
	return ""
}

// ---- stable code constants --------------------------------------------------

// Code constants are NOT exhaustive — packages define their own codes in
// their own namespace — but the following are shared across the platform.
const (
	CodeSchemaVersionUnsupported = "schema_version_unsupported"
	CodeRequiredFieldMissing     = "required_field_missing"
	CodeFieldValueInvalid        = "field_value_invalid"
	CodeCrossFieldInconsistent   = "cross_field_inconsistent"

	CodeSessionExpired     = "session_expired"
	CodeSessionInvalidated = "session_invalidated"
	CodeAttestationExpired = "attestation_expired"
	CodeAttestationDenied  = "attestation_denied"
	CodePolicyDrifted      = "policy_drifted"

	CodeSignatureInvalid = "signature_invalid"

	// CodeIssuerFinalized: an issuer of disclosures
	// (internal/vault/disclosure) refused an emission because Finalize was
	// called on it. Operational category.
	CodeIssuerFinalized = "issuer_finalized"

	// CodeResourceExhausted: the operation needs something that is gone or
	// used up. Operational category. Among others, an audit store answers
	// so after Close, a worker whose context is cancelled, and a
	// destination that has answered as many handshakes as it may. A caller
	// tells the cases apart by the sentinel error the package documents,
	// with errors.Is (store.ErrStoreClosed).
	CodeResourceExhausted = "resource_exhausted"
)
