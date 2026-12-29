// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package workertest holds a worker.Reconstructor without a model, for the
// tests that take a job from end to end (internal/compute/returnpath,
// cmd/acp-compute). Only tests import it.
package workertest

import (
	"context"
	"encoding/binary"
	"sort"

	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath"
	"github.com/vault-genome/vaultgenome-core/internal/compute/worker"
	rjm "github.com/vault-genome/vaultgenome-core/internal/contracts/reconstruction_job_manifest"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// Reconstructor answers a job without a model. Its answer is a digest of the
// manifest's identity and of every component, expanded to
// ExpectedOutputMaxBytes: the same job gets the same bytes each time, and
// another job, or a component with one bit changed, gets others.
type Reconstructor struct {
	clock shared_time.Clock
}

var _ worker.Reconstructor = (*Reconstructor)(nil)

// New builds a Reconstructor whose answers are dated by clock. A nil clock is
// refused.
func New(clock shared_time.Clock) (*Reconstructor, error) {
	if clock == nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"workertest: a Reconstructor needs a clock",
			nil,
		)
	}
	return &Reconstructor{clock: clock}, nil
}

// Reconstruct answers the job. It keeps the contract of worker.Reconstructor:
// a malformed job is refused as CategoryStructural, a context that is over
// already as CategoryOperational.
func (r *Reconstructor) Reconstruct(
	ctx context.Context,
	manifest rjm.ReconstructionJobManifest,
	components []worker.ComponentMaterial,
) (returnpath.CandidateOutput, error) {
	var zero returnpath.CandidateOutput

	if err := ctx.Err(); err != nil {
		return zero, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			"workertest: context already done at Reconstruct entry",
			err,
		)
	}

	if manifest.ManifestID.IsZero() {
		return zero, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"workertest: manifest.ManifestID is empty", nil)
	}
	if manifest.SessionID.IsZero() {
		return zero, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"workertest: manifest.SessionID is empty", nil)
	}
	if manifest.ExpectedOutputMaxBytes == 0 {
		return zero, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"workertest: manifest.ExpectedOutputMaxBytes must be > 0", nil)
	}
	if len(components) == 0 {
		return zero, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"workertest: at least one component material required", nil)
	}

	seen := make(map[ids.ComponentID]struct{}, len(components))
	for _, c := range components {
		if c.ComponentID.IsZero() {
			return zero, shared_errors.Structural(
				shared_errors.CodeRequiredFieldMissing,
				"workertest: ComponentMaterial.ComponentID is empty", nil)
		}
		if _, dup := seen[c.ComponentID]; dup {
			return zero, shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				"workertest: duplicate ComponentID in components", nil)
		}
		seen[c.ComponentID] = struct{}{}
	}

	// The order of the slice does not count: SequenceIndex is the
	// component's place in the job.
	sorted := append([]worker.ComponentMaterial(nil), components...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].SequenceIndex != sorted[j].SequenceIndex {
			return sorted[i].SequenceIndex < sorted[j].SequenceIndex
		}
		return sorted[i].ComponentID < sorted[j].ComponentID
	})

	seed := digestInputs(manifest, sorted)

	out := expandDigest(seed, manifest.ExpectedOutputMaxBytes)

	return returnpath.CandidateOutput{
		ManifestID: manifest.ManifestID,
		SessionID:  manifest.SessionID,
		OutputKind: manifest.ExpectedOutputKind,
		Bytes:      out,
		ProducedAt: r.clock.Now(),
	}, nil
}

// digestInputs is the SHA-256 over what makes a job: the manifest's
// identity, and each component's place, name and digest. Every field
// stands behind its length, so no two jobs give the same bytes.
func digestInputs(manifest rjm.ReconstructionJobManifest, components []worker.ComponentMaterial) [crypto.HashSize]byte {
	var buf []byte
	buf = appendLP(buf, []byte(manifest.ManifestID))
	buf = appendLP(buf, []byte(manifest.SessionID))
	buf = appendLP(buf, []byte(manifest.GenomeID))
	buf = appendLP(buf, []byte(manifest.ExpectedOutputKind))

	var nlen [8]byte
	binary.BigEndian.PutUint64(nlen[:], uint64(len(components)))
	buf = append(buf, nlen[:]...)

	for _, c := range components {
		var seq [4]byte
		binary.BigEndian.PutUint32(seq[:], c.SequenceIndex)
		buf = append(buf, seq[:]...)
		buf = appendLP(buf, []byte(c.ComponentID))
		pt := crypto.SHA256(c.Plaintext)
		buf = appendLP(buf, pt[:])
	}
	return crypto.SHA256(buf)
}

// appendLP appends a 4-byte big-endian length prefix followed by b.
func appendLP(dst []byte, b []byte) []byte {
	var ln [4]byte
	binary.BigEndian.PutUint32(ln[:], uint32(len(b)))
	dst = append(dst, ln[:]...)
	dst = append(dst, b...)
	return dst
}

// expandDigest is n bytes of SHA-256(seed ‖ counter), counter by counter.
func expandDigest(seed [crypto.HashSize]byte, n uint64) []byte {
	out := make([]byte, 0, n)
	var counter uint64
	var ctrBuf [8]byte
	for uint64(len(out)) < n {
		binary.BigEndian.PutUint64(ctrBuf[:], counter)
		block := crypto.SHA256(append(append([]byte(nil), seed[:]...), ctrBuf[:]...))
		remaining := n - uint64(len(out))
		if remaining >= uint64(len(block)) {
			out = append(out, block[:]...)
		} else {
			out = append(out, block[:remaining]...)
		}
		counter++
	}
	return out
}
