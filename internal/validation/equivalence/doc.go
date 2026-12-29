// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package equivalence is the numerical reconstruction-fidelity gate. After a
// genome is restored on a (possibly different) machine, the destination re-runs
// a sealed set of reference fixtures (input id -> expected output tensor) and
// this gate decides whether the reconstructed model may go live:
//
//   - EXACT      every reference output is byte-identical to the sealed expected
//     output (highest assurance: a pinned/deterministic runtime held, so the
//     recomputation reproduced the original bit-for-bit).
//   - EQUIVALENT every output matches within tolerance (allclose:
//     |a-e| <= Atol + Rtol*|e|) but not all byte-identical — the attested
//     functional-equivalence mode used when byte-exactness is not guaranteed
//     across CPU architecture, BLAS build, or dtype-promotion path.
//   - FAIL any reference output is outside tolerance — fail-closed: the
//     reconstruction is blocked (tampering, a wrong genome, or a broken
//     runtime). No model comes up that the gate did not pass.
//
// The verdict is bound to the exact fixture set (SHA-256 FixturesHash,
// order-independent), and the release authority signs it under its own
// signature suite (ADR 0031).
//
// # Why values and not hashes
//
// The gate answers one question: is this the same genome, recomputed on
// hardware that may differ? A comparison of response hashes cannot answer it.
// One different last bit in one float changes the whole hash, so a faithful
// reconstruction on other hardware would look like a different model. The
// cross-hardware determinism experiments show this: byte-identical output
// holds only under a pinned and attested runtime, and breaks under BLAS
// build/version drift and mixed-dtype promotion. The gate therefore compares the
// tensor values under a tolerance: a correct failover that is not bit-identical
// still comes up, and a wrong one is blocked. See
// docs/adr/0008-equivalence-gate.md.
package equivalence
