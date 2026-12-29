// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tee attests and seals with trusted execution environments (TEEs): a
// machine proves what it runs, another machine checks the proof, and a host
// seals the secrets it keeps.
//
// # Interfaces
//
// A Producer asks the hardware for Evidence over a challenger's Nonce. A
// Verifier checks Evidence and returns the Measurement it attests to. A
// Sealer encrypts a secret so that it opens only where the TEE's key, or the
// host's TPM, allows. The three interfaces do not change without a new
// decision (ADR 0001).
//
// Provider names a family of TEE. Each family has a constructor of its
// producer, and BuildVerifier makes the verifier of any (ADR 0002). The
// families are SEV-SNP on Google Cloud, alone or with the vTPM's quote of the
// boot; SEV-SNP on Azure, with an NVIDIA H100 or without; SEV-SNP on Amazon
// EC2; TDX on Google Cloud; AWS Nitro Enclaves; and a TEE simulated in
// software, for development and tests.
//
// # Guarantees
//
//   - Verify accepts Evidence only when its signature leads to a vendor's root
//     in the binary (ADR 0024) or to a key the operator pins, when it answers
//     the challenger's nonce, and when its measurement is one the operator
//     named.
//   - A nonce shorter than NonceMinBytes is refused where Evidence is made and
//     where it is checked.
//   - A measurement is carried and compared whole (ADR 0007).
//
// # Configuration
//
// A daemon names its own family in tee.provider, or "auto" to take it from
// the host (ResolveAuto, ADR 0025), and its sealer in tee.sealer
// (SealerKindForProvider). The two daemons of the Return Path name the peer
// they accept in tee.peer. A release authority and a custodian accept several
// families, which they read from a registry file (LoadRegistrySpecs).
package tee
