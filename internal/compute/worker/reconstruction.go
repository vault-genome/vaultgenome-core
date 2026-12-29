// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package worker

import (
	"context"

	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath"
	rjm "github.com/vault-genome/vaultgenome-core/internal/contracts/reconstruction_job_manifest"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// Reconstructor computes a job's output from its components. The Return
// Path's client calls it and knows no concrete type. The interface does
// not change by itself (R-11, docs/doctrine/README.md).
//
// # Contract
//
// Reconstruct receives the manifest describing the job and the already-
// unsealed component materials. It must:
//
//  1. Return a CandidateOutput whose ManifestID, SessionID, and
//     OutputKind match the manifest exactly.
//
//  2. Honor the manifest's ExpectedOutputMaxBytes; a produced output
//     that would exceed the bound is an operational fault and must be
//     rejected before it is handed back.
//
//  3. Populate ProducedAt via the injected Clock, never from time.Now().
//
//  4. Refuse empty component lists Structurally (a job with nothing to
//     reconstruct is malformed on the issuance side).
//
//  5. Refuse duplicate ComponentIDs Structurally.
//
// A conforming Reconstructor is pure in its output: on one runtime the
// same (manifest, components) gives byte-identical CandidateOutput.Bytes
// each time. ProducedAt is the one value of the return that may differ.
type Reconstructor interface {
	Reconstruct(
		ctx context.Context,
		manifest rjm.ReconstructionJobManifest,
		components []ComponentMaterial,
	) (returnpath.CandidateOutput, error)
}

// ComponentMaterial is one component of a job, unsealed. The Return
// Path's client opens the sealed material of the JobRequest and hands
// the slice to the Reconstructor in the order it came in. The shape is
// held with the interface's (R-11).
type ComponentMaterial struct {
	// ComponentID tells the component from the others of its job. The
	// Return Path's client derives it, for the wire carries none.
	ComponentID ids.ComponentID

	// SequenceIndex is the component's place in the job: the order in
	// which the authority disclosed the components to the session.
	SequenceIndex uint32

	// Plaintext is the component material AFTER unseal. Treated as
	// opaque bytes by the Reconstructor.
	Plaintext []byte
}
