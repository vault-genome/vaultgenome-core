// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package ids

// ---- recovery / admission ---------------------------------------------------

// RequestID identifies a single RecoveryRequest.
type RequestID string

func (v RequestID) String() string { return string(v) }
func (v RequestID) IsZero() bool   { return v == "" }

// AttestationID identifies a single AttestationResult produced by Trust
// Admission.
type AttestationID string

func (v AttestationID) String() string { return string(v) }
func (v AttestationID) IsZero() bool   { return v == "" }

// ---- session / genome ------------------------------------------------------

// SessionID identifies a TrustedSession.
type SessionID string

func (v SessionID) String() string { return string(v) }
func (v SessionID) IsZero() bool   { return v == "" }

// GenomeID identifies the AI Genome being addressed. Never contains
// genome material.
type GenomeID string

func (v GenomeID) String() string { return string(v) }
func (v GenomeID) IsZero() bool   { return v == "" }

// ComponentID identifies one component within an AI Genome.
type ComponentID string

func (v ComponentID) String() string { return string(v) }
func (v ComponentID) IsZero() bool   { return v == "" }

// ---- disclosure / compute --------------------------------------------------

// DisclosureID identifies a single DisclosureMessage.
type DisclosureID string

func (v DisclosureID) String() string { return string(v) }
func (v DisclosureID) IsZero() bool   { return v == "" }

// ManifestID identifies a ReconstructionJobManifest.
type ManifestID string

func (v ManifestID) String() string { return string(v) }
func (v ManifestID) IsZero() bool   { return v == "" }

// ---- validation / release --------------------------------------------------

// ValidationResultID identifies a ValidationResult.
type ValidationResultID string

func (v ValidationResultID) String() string { return string(v) }
func (v ValidationResultID) IsZero() bool   { return v == "" }

// DecisionID identifies a ReleaseDecision.
type DecisionID string

func (v DecisionID) String() string { return string(v) }
func (v DecisionID) IsZero() bool   { return v == "" }

// ---- audit -----------------------------------------------------------------

// AuditEventID identifies an AuditEvent in the hash-chained log.
type AuditEventID string

func (v AuditEventID) String() string { return string(v) }
func (v AuditEventID) IsZero() bool   { return v == "" }

// ---- key material ----------------------------------------------------------

// KeyID identifies a signing or sealing key held by the vault. It is
// opaque to all callers except /internal/vault/keys and /internal/shared/tee.
type KeyID string

func (v KeyID) String() string { return string(v) }
func (v KeyID) IsZero() bool   { return v == "" }

// PolicyVersion identifies a specific revision of the active Policy. It
// is not an ID in the same sense as the above — two artifacts legitimately
// share a PolicyVersion — but it carries the same typed-string discipline.
type PolicyVersion string

func (v PolicyVersion) String() string { return string(v) }
func (v PolicyVersion) IsZero() bool   { return v == "" }
