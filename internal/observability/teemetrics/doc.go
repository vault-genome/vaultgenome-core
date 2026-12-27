// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package teemetrics instruments TEE Producer / Verifier
// implementations with Prometheus-format counters + histograms.
//
// Daemons that want metrics call New(registry) once at startup and
// then wrap each constructed adapter:
//
//	rec := teemetrics.New(registry)
//	producer := rec.WrapProducer(string(provider), rawProducer)
//	verifier := rec.WrapVerifier(string(provider), rawVerifier)
//
// The wrappers preserve every method's existing semantics — same
// inputs, same outputs, same error categories — and emit:
//
//   - vg_tee_attestation_total{provider, role, result}: count of
//     Quote (role=produce) and Verify (role=verify) calls split by
//     success / error; provider is the family of what was attested —
//     the daemon's own for produce, the peer's for verify.
//   - vg_tee_attestation_duration_seconds{provider, role}: latency
//     distribution per call. Useful for SLO setting and detecting
//     when MAA / KMS / DCAP-collateral fetches start regressing.
//   - vg_tee_capability_total{provider, available}: the family the
//     daemon attests as, counted once by RecordCapability at startup.
//
// All metrics are low-cardinality: provider is one of tee.AllProviders
// ("simulated", "aws-nitro", …), role produce|verify, result
// success|error.
//
// # Why a wrapper, not in-adapter instrumentation
//
// Wrapping keeps the TEE adapters' own code path metrics-free. Tests
// that build adapters directly (without a Recorder) keep working.
// Daemons that DO want metrics opt in by wrapping. The wrap pattern
// also means new metrics can be added without modifying adapter code.
package teemetrics
