// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Command acp-bootstrap is the destination daemon: the machine that a genome's
// key is released to. It proves its TEE to whoever releases the key, takes the
// key encapsulated to it, opens the genome where it lies, proves the restored
// model, and signs a receipt of the restore.
//
// # Key release
//
// The other side is `sagvd crosscloud-restore` or `sagvd failover` (ADR 0006,
// 0012):
//
//	[ source: sagvd + Coordinator ]  --TLS 1.3-->  [ destination: acp-bootstrap ]
//
// Every handshake gets a fresh key pair under the KEM suite the two sides
// settle on: the first of the source's preferences that this daemon's profile
// accepts (crypto.profile: general, fips or cnsa; ADR 0029). The Evidence the
// daemon returns is quoted over a challenge that binds that key and its suite
// to the source's nonce, and each DEK in the matching token is encapsulated to
// the key (ADR 0009). The private key never leaves process memory, opens one
// token, and expires after five minutes.
//
// # Configuration
//
// One JSON file, named by -config. cmd/acp-bootstrap/config.go describes every
// field, and a field it does not know is refused. The sections:
//
//   - http: the listener of the endpoints. Off loopback it must speak TLS,
//     which is 1.3 only, and callers must present a client certificate or a
//     bearer token; Validate refuses anything weaker before the daemon binds
//   - tee: the TEE this host attests with (ADR 0018, 0019, 0021, 0036, 0037,
//     0038) and what seals its key files (ADR 0023, 0025)
//   - source_authority: the one authority that releases keys to this machine,
//     by its public key (`sagvd identity` prints it)
//   - custody: in its place, the operator's failover policy that names
//     custodians. A key then comes in their shares, and is assembled here (ADR
//     0042)
//   - genome: the sealed bundles, where they are restored, and the gate that
//     proves the restored model (ADR 0011); after_restore, the command that
//     goes on (ADR 0041); or ring, for a server of a fleet (ADR 0044, 0045).
//     Without it the daemon only receives keys
//   - crypto: the cryptographic profile (ADR 0029, 0031)
//   - health: the listener of /healthz and /readyz
//   - log: level and format
//
// `acp-bootstrap help` lists the endpoints.
//
// # Commands
//
// identity prints what a source operator pins for this destination, without
// opening a listener: the TEE family, the measurement, the attestation key of
// a simulated TEE, the profile and its suites. seal-keys seals this host's key
// files to its TEE.
//
// docs/operator/06_cross_cloud_restore.md is the operator's guide.
package main
