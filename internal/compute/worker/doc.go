// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package worker computes a job's output on the compute worker
// (cmd/acp-compute). The Return Path's client opens the job's components and
// hands them to a Reconstructor, which returns a CandidateOutput.
//
// The worker decides nothing. The package imports no package of the vault, and
// the authority judges what it returns.
//
// # The genome's backend
//
// GenomeReconstructor is the backend cmd/acp-compute builds. A gate job's
// components carry the model side of a sealed genome (genome.json, the LoRA
// adapter, the fixtures' prompts) behind a descriptor
// (internal/genome/gatejob). The reconstructor checks every file against the
// descriptor, hands them to the vg_genome door (workers/genome) on stdin, and
// returns the door's outputs, the restored model's logits at the reference
// tokens, as the candidate. The base model is public and read from the
// worker's disk; the adapter stays in memory. The authority judges the outputs
// against the sealed references with the equivalence gate (ADR 0013, ADR
// 0020).
//
// # The interface
//
// The daemon and the Return Path's client know a backend by the Reconstructor
// interface alone. Its shape does not change by itself (R-11,
// docs/doctrine/README.md), and frozen_test.go holds it.
package worker
