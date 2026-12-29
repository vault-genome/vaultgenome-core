// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: Apache-2.0

// Package teeconformance is the public conformance test harness for any
// Trusted Execution Environment (TEE) backend that wants to claim
// compatibility with the Vault Genome [Producer / Verifier / Sealer] interface
// contract (ADR 0001).
//
// # Why this exists
//
// Vault Genome has adapters of its own (ADR 0002): AWS Nitro Enclaves, AMD
// SEV-SNP on AWS, Azure and Google Cloud, Intel TDX on Google Cloud, Azure's
// confidential GPU machines, and a simulator in software. This suite is the
// executable definition of the interface they satisfy.
//
// Whoever has other hardware (a security researcher, its vendor, a team that
// runs Vault Genome on a processor without an adapter here) can write an
// adapter against the interfaces in this package, run the suite, and know
// whether it behaves as the contract asks. Passing the suite is the only
// concrete claim of compatibility this project endorses.
//
// # How to use
//
// Implement the [Producer], [Verifier], and [Sealer] interfaces in
// your own package. Then in a Go test:
//
//	import "github.com/vault-genome/vaultgenome-core/pkg/teeconformance"
//
//	func TestMyAdapter_Conformance(t *testing.T) {
//	    teeconformance.RunProducerVerifierContract(t, func(t teeconformance.Tester) (teeconformance.Producer, teeconformance.Verifier) {
//	        // ... build a fresh producer + verifier pair for each subtest
//	        return myProducer, myVerifier
//	    })
//	    teeconformance.RunSealerContract(t, func(t teeconformance.Tester) (teeconformance.Sealer, func(t teeconformance.Tester) teeconformance.Sealer) {
//	        // ... build a fresh sealer + a "rebuild" closure that returns
//	        //     a sealer with the *same* identity (sealing key) so
//	        //     cross-instance unsealing can be exercised
//	        return mySealer, rebuildSealer
//	    })
//	}
//
// The factory closure pattern keeps each sub-test isolated — no shared
// state between cases, so a bug in case N+1 is not masked by case N.
//
// # What the contract guarantees
//
// Passing the suite proves that your adapter satisfies the frozen contract:
//
//   - Round-trip: every Quote can be Verified back to the producer's
//     Measurement, carried whole (32, 48 or 64 bytes).
//   - Replay protection: a fresh nonce is rejected if it doesn't match
//     the one bound into the evidence.
//   - Tamper rejection: a flipped byte in the signature region MUST
//     fail Verify.
//   - Nonce floor: producers and verifiers MUST reject nonces shorter
//     than NonceMinBytes (16 bytes / 128-bit RFC 9334 §10.1 floor).
//   - AAD binding: sealed material MUST not unseal under tampered AAD.
//   - Distinct nonce per seal: sealing the same plaintext + AAD twice
//     MUST produce distinct ciphertext (no AES-GCM nonce reuse).
//   - Truncation rejection: dropping the last byte of a sealed blob
//     MUST cause unseal to fail.
//
// Things the suite does NOT prove:
//
//   - Side-channel resistance of the underlying primitives.
//   - Correctness of the wire format the evidence happens to use.
//     Tests operate on opaque bytes; if your evidence is a CBOR
//     COSE_Sign1 doc and you mis-encode field 5, this suite won't
//     catch it. Wire-format conformance is a separate concern.
//   - Performance characteristics. Benchmarks live in your own
//     package; the conformance suite only checks correctness.
//
// # Versioning
//
// The interfaces are frozen (ADR 0001), and so is the test surface: it does
// not change from one release of the module to the next, and an adapter that
// conforms goes on conforming. A Measurement is a byte slice of 32, 48 or 64
// bytes, as long as the hardware reports it (ADR 0007).
package teeconformance
