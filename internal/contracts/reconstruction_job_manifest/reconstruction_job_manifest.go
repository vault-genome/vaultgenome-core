// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package reconstruction_job_manifest defines the ReconstructionJobManifest
// canonical contract: the description of one bounded job for a compute
// worker.
//
// The worker has no authority over the genome. The manifest says what the
// job may use and what may come back: the disclosures, the key they are
// sealed to, the kind of output, its largest size, and the deadline. The
// worker is told so in the JobRequest that cmd/sagvd makes from it. The
// worker opens the disclosures with its own key; nobody else can.
//
// The authority signs the manifest and binds it to one session. The
// operational check op.manifest_integrity verifies that signature again
// before a release.
package reconstruction_job_manifest

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	SchemaVersionMin     uint16 = 1
	SchemaVersionMax     uint16 = 1
	SchemaVersionCurrent uint16 = 1
)

// OutputKind enumerates the admissible shapes of a CandidateOutput. A new
// one comes with a new schema version.
type OutputKind string

const (
	OutputKindBytesFixedLength OutputKind = "bytes/fixed-length"
	OutputKindTokensStream     OutputKind = "tokens/stream"
)

// ReconstructionJobManifest describes one delegated compute job.
type ReconstructionJobManifest struct {
	SchemaVersion uint16            `json:"schema_version"`
	ManifestID    ids.ManifestID    `json:"manifest_id"`
	SessionID     ids.SessionID     `json:"session_id"`
	GenomeID      ids.GenomeID      `json:"genome_id"`
	PolicyVersion ids.PolicyVersion `json:"policy_version"`

	// DisclosureIDs are the staged disclosures this job uses, in order.
	// Must be non-empty and contain no duplicates.
	DisclosureIDs []ids.DisclosureID `json:"disclosure_ids"`

	// ExpectedOutputKind names the shape of the acceptable CandidateOutput.
	ExpectedOutputKind OutputKind `json:"expected_output_kind"`

	// ExpectedOutputMaxBytes is the most bytes a candidate may have. The
	// authority refuses one that has more. Must be > 0.
	ExpectedOutputMaxBytes uint64 `json:"expected_output_max_bytes"`

	// RecipientKeyID names the worker's key the disclosures are sealed to.
	RecipientKeyID ids.KeyID `json:"recipient_key_id"`

	// Deadline is the latest moment at which the worker may return a
	// CandidateOutput. The worker refuses a job that is past it, and the
	// authority does not wait longer. Must be strictly after IssuedAt.
	Deadline time.Time `json:"deadline"`

	IssuedAt     time.Time `json:"issued_at"`
	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature"`
}
