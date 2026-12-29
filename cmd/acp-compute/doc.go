// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package main (cmd/acp-compute) is the worker daemon: the external compute
// that restores a sealed genome's model and answers the genome's prompts, for
// the authority to judge.
//
// The worker decides nothing. Its only product is a CandidateOutput, signed
// under its own key: it admits nobody, discloses nothing and releases nothing.
// It imports no package under internal/vault but keys, the store of its own
// signing and session-sealing keys. docs/doctrine/terminology.md defines the
// terms.
//
// # A job
//
// The daemon dials sagvd at vault.address, over TCP or over mTLS 1.3, and the
// two attest to each other in the Return Path handshake
// (internal/compute/returnpath/transport). It then waits for one JobRequest: a
// signed manifest and the sealed components of a genome, which are its
// description, its LoRA adapter and the prompts of its fixtures. It opens them
// with the session-sealing key and hands them to the door, the command of
// genome.door.command:
//
//	python3 -m vg_genome door --stdin-genome --base BASE_DIR
//
// The door restores the model in memory over the public base model on this
// host and answers the prompts (internal/compute/worker.GenomeReconstructor,
// ADR 0013). The answers are the candidate. Nothing of the genome is written
// to this host's disk. sagvd holds the candidate to the sealed references.
//
// A session serves one job. The daemon runs one session at a time: after a job
// it waits runtime.idle_between_jobs_ms and dials again, and after a failure
// it waits a time that doubles up to runtime.dial_backoff_max_ms. Several
// workers serve one authority side by side (sagvd's runtime.max_sessions).
//
// # Configuration
//
// One JSON file, named by -config. cmd/acp-compute/config.go describes every
// field, and a field it does not know is refused. The sections:
//
//   - vault: the address of sagvd's Return Path listener, and the mTLS client
//     material; sagvd takes plain TCP on a loopback listener only
//   - tee: the TEE this host attests with and what seals its key files (ADR
//     0023, 0025); in tee.peer the vault's TEE: its family, its measurement
//     and what its Evidence is held to (ADR 0018, 0019, 0033, 0037, 0038)
//   - keys: worker_signing signs the candidate, under the suite it names (ADR
//     0031); session_sealing, which sagvd has too, opens what is disclosed
//   - genome: the door, its environment and the bound on one run of it
//   - runtime: the timeouts of a handshake and of a session, the waits between
//     dials
//   - health: the listener of /healthz, /readyz and /metrics
//   - log: level and format
//
// # HTTP
//
// /healthz answers 200 while the process is alive, and /readyz once the first
// job has succeeded. /metrics is in the Prometheus text format;
// docs/operator/04_observability.md lists what is counted.
//
// # Stopping
//
// SIGINT and SIGTERM end the session: its connection is closed, and a job in
// flight is given up. Then /healthz and /readyz answer 503, the HTTP server
// closes, and the keys in memory are zeroized.
//
// # Commands
//
// identity prints what sagvd pins for this worker. seal-keys seals this host's
// key files to its TEE. `acp-compute help` describes them.
package main
