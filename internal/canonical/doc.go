// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package canonical is one transformer block in two deterministic kernels, in
// Go and with no BLAS beneath them: one in float64, one in integers. acp-demo
// and the tests of the determinism ladder run them
// (internal/validation/reconstruction, ADR 0008). A job's own integer door is
// the worker's (workers/genome, ADR 0020).
//
// # The problem it solves
//
// A genome recomputed with a stock BLAS is byte-identical across CPUs only
// under a pinned version of it. Another build, such as a newer numpy wheel,
// changes the bytes (docs/testing/cross-hardware-determinism.md). The
// equivalence gate detects that drift, but detecting it does not bring the
// model up. A kernel that stands on no external BLAS does not drift with one.
//
// # Determinism ladder
//
// The package implements two rungs of increasing portability guarantee:
//
//   - Rung 2 — float64 reference kernel (kernel.go). Pure Go, single-threaded,
//     fixed ascending-index reduction order, no BLAS. Bit-identical run to run
//     on one CPU architecture within a pinned Go toolchain. It is NOT
//     byte-identical across architectures: the compiler fuses x*y + z into one
//     rounding where the machine has the instruction for it, and math.Exp has
//     its own assembly on several of them. So this is a self-contained
//     deterministic REFERENCE, not the production cross-accelerator float
//     path. Byte-identical float across heterogeneous CPUs and GPUs needs
//     correctly rounded operations and a fixed reduction order, which is what
//     RepDL and ReproBLAS are for; see docs/prior-art-and-attribution.md.
//
//   - Rung 3 — fixed-point path. Integer arithmetic is byte-portable BY
//     CONSTRUCTION: the same integer program yields the same bytes on any
//     platform, under any BLAS, at any thread count. The only portability risk
//     is overflow: products accumulate in int64 and saturate to int32.
//     fixedpoint_block.go holds a FULLY INTEGER transformer block — integer
//     GEMM, i-BERT-style integer exp/softmax, and integer isqrt/LayerNorm,
//     with no float arithmetic in the hot path. It is only approximately equal
//     to the original float64 model (quantization error, measured at ~3.6e-3
//     abs / ~1.2% rel), which is precisely what the gate's EQUIVALENT verdict
//     certifies.
//
// The two rungs compose with the gate: rung 2 targets EXACT (byte-identical)
// on a pinned and attested runtime; rung 3 guarantees that the reconstruction
// agrees with itself across hardware, and relies on the gate to certify
// EQUIVALENT against the original.
package canonical
