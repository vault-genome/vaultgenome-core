// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package returnpath

import (
	"time"

	rjm "github.com/vault-genome/vaultgenome-core/internal/contracts/reconstruction_job_manifest"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// CandidateOutput is what the compute worker hands back over the Return Path.
// It is a proposal, not a released artifact: the worker decides nothing, and
// the authority holds each field to the job it issued before anything is
// released.
//
//   - ManifestID and SessionID pin the output to one authorized job. The
//     authority refuses an output that names another.
//
//   - OutputKind has to be the manifest's ExpectedOutputKind.
//
//   - Bytes may be no longer than the manifest's ExpectedOutputMaxBytes. The
//     authority refuses a longer output before it is validated, so that a
//     misbehaving worker cannot fill the memory of the validation.
//
//   - ProducedAt is the worker's word for when the output was ready. It goes
//     on the audit log. The deadline does not rest on it: the authority holds
//     a late answer to the lifetime of the job's session and attestation.
//
// The worker's Reconstructor returns this shape, and package server makes it
// from the signed frame that came over the wire
// (transport.CandidateOutputFrame); it has no serialized form of its own. It
// does not change by itself, as the Reconstructor does not (R-11,
// docs/doctrine/README.md).
type CandidateOutput struct {
	// ManifestID is the ReconstructionJobManifest.ManifestID this
	// candidate satisfies. Required; empty ManifestID is a structural
	// protocol violation.
	ManifestID ids.ManifestID

	// SessionID is the TrustedSession.SessionID under which the job
	// was authorized. Required; must equal the manifest's SessionID.
	SessionID ids.SessionID

	// OutputKind echoes the manifest's ExpectedOutputKind so the
	// vault-side handler can check the shape without looking the
	// manifest up again.
	OutputKind rjm.OutputKind

	// Bytes is the worker's proposed reconstruction. Bounded by the
	// manifest's ExpectedOutputMaxBytes; an empty Bytes slice is a
	// protocol violation (the worker must either produce output or
	// return an error, never an empty "success").
	Bytes []byte

	// ProducedAt is when the worker finished computing this candidate, by
	// the worker's clock.
	ProducedAt time.Time
}
