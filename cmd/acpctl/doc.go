// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package main (cmd/acpctl) is the operator's command-line tool.
//
// acpctl is no authority. It reads an audit log, seals and opens genomes,
// keeps a running model sealed, signs the operator's stop lists and failover
// policies, makes the passes of the consoles, and sets a deployment up. The
// daemons take their decisions themselves, and verify each list and policy
// under the operator's key that their own configurations name.
//
// # Commands
//
//   - status, audit query|verify, lineage: read an audit log, its closed
//     segments and then the live file (ADR 0027), read-only. verify replays
//     every hash and signature from the first event and checks each archive
//     against the record that closed it.
//   - genome seal|open|verify|inspect|chain|lineage|gate: seal a model or a
//     directory into a bundle (its key to --key-out, escrowed with
//     --escrow-to, or split into shares among custodians with --custodian-key
//     and --threshold, ADR 0042), restore it all or nothing, check it.
//   - stop keygen|issue|verify: the operator's signed stop list (ADR 0010).
//   - escrow keygen|recovery-keygen|recover: the operator's side of escrow
//     custody (ADR 0016). Every key is under a KEM suite, --suite (ADR 0029).
//     keygen writes a plaintext escrow key, for the simulated TEE only. A
//     hardware release host makes its own sealed key with `sagvd
//     escrow-provision`, wrapped to the recovery key that recovery-keygen
//     makes; recover opens that envelope off the host for `sagvd
//     escrow-provision -stdin` on a new one.
//   - sentinel keygen|identity|seal-key|arm|rearm|watch: on the primary, keep
//     a running model's state sealed generation by generation. Each key goes
//     to the release authority (--escrow-to), or in shares to the custodians
//     the operator's policy names (--policy, ADR 0042), each share to the key
//     its custodian named in its word. Every record is attested with the
//     primary's TEE (--tee, ADR 0017), and a tripwire that fires is reported
//     (ADR 0012). arm puts on record what the tripwires were armed with (ADR
//     0043), and identity prints what the operator pins.
//   - failover issue|verify: the operator's signed failover policy: the
//     sentinel's key, the primary's TEE, the one standby or the fleet of
//     servers (ADR 0044), the triggers, the grace on `stopped`, the quarantine
//     and the required gate. In place of the one release authority it can name
//     the custodians, their threshold, their reserve, how many generations'
//     shares each keeps, how long a decision of theirs is open, and how long
//     one of them goes unheard before the others hold it lost (--custodian,
//     --threshold, --reserve, --retain-generations, --decision-life,
//     --lost-after, ADR 0042).
//   - console invite: a pass, the single-use file a person opens in vgconsole
//     (ADR 0039).
//   - console fleet-pass: the pass of a fleet, which its operator opens in
//     vgconsole to watch the fleet and to stop it (ADR 0046).
//   - provision, provision authority|join|pin-worker: one command stands up a
//     deployment. The release's acp-keygen writes the key material, both
//     daemons' configurations are written for the family named, each daemon's
//     identity is read and pinned on the other side, the operator's token and
//     audit key are kept, and each daemon's key files are sealed.
//     provision.json says what was done (ADR 0028).
//   - tee fetch-amd-chain: the ASK+ARK chain of an AMD product line, or of
//     several in one file, from AMD KDS, verified against the roots this build
//     pins (ADR 0024), written for the daemons' amd_cert_chain_path.
//   - tee prefetch|cache-status: a host that will have no route to the vendors
//     fills its peer verifier's caches while it has one (the VCEK of its chip
//     from AMD KDS, the TCB info and QE identity of its platform from Intel
//     PCS), and reads what they hold and until when.
//   - attest nitro: a captured AWS Nitro attestation document, audited offline
//     with the daemons' verifier (ADR 0035).
package main
