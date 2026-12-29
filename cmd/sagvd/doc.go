// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package main (cmd/sagvd) is the Secure AI Genome Vault Daemon: the authority
// that decides whether a sealed genome is restored, on which machine, and
// whether what came back is the model that was sealed.
//
// Trust admission, the session, staged disclosure, validation and release are
// decided in internal/vault, and this program drives them. The tests in
// test/doctrine hold the tree to that: no other package under internal imports
// the packages that decide.
//
// # A job
//
// An operator names a sealed genome of genome.bundle_dir in POST /v1/jobs. A
// worker (acp-compute) dials vault.listen_address, and the two attest to each
// other. The daemon carries the job through the nine stages of ADR 0015
// (internal/vault/orchestration):
//
//  1. Recovery request: the request is admitted, once for its request_id.
//  2. Trust admission: the policy profile, the operator's stop list and the
//     worker's attested measurement decide.
//  3. Trusted session: it is issued for this job.
//  4. Staged disclosure: the genome is opened with its key, and its model side
//     goes to the session, one signed and sealed envelope for each component.
//     The references that judge the answer stay here.
//  5. Delegated compute: a signed manifest and the disclosures are the
//     worker's JobRequest.
//  6. Return path: the answer's signature, manifest, kind and size are
//     checked.
//  7. Validation: the answer is held to the references by top-1 agreement and
//     by the equivalence gate (ADR 0008, 0013, 0020), and six operational
//     checks read the job's own artifacts.
//  8. Release decision: it is signed. A refusal is a signed decision too.
//  9. Audit: the log's tip seals the flow.
//
// Every decision is on audit.log_path before it takes effect (ADR 0014). A log
// that cannot take a record stops the job.
//
// The daemon serves runtime.max_sessions workers at a time, one unless set.
// With queue.path the jobs are on disk: a restart takes up again what was
// accepted and not finished (ADR 0026).
//
// # Configuration
//
// One JSON file, named by -config. cmd/sagvd/config.go describes every field,
// and a field it does not know is refused. The sections:
//
//   - vault: the Return Path listener for workers and its mTLS, which is
//     required off loopback
//   - http_api: the operator REST API and its bearer token, which is required
//     off loopback
//   - tee: the TEE this host attests with and what seals its key files (ADR
//     0023, 0025); in tee.peer the worker's TEE: its family, its measurement
//     and what its Evidence is held to (ADR 0018, 0019, 0033, 0037, 0038)
//   - keys: authority_signing signs the authority's artifacts, audit_signing
//     the audit logs; session_sealing, which the worker has too, seals what is
//     disclosed
//   - crypto: the cryptographic profile, which names the KEM and signature
//     suites written and accepted (ADR 0029, 0031)
//   - workers: the registry of the workers' signing keys
//   - genome: the directory of sealed genomes, the escrow key that opens their
//     keys (ADR 0016, 0022) and the gate's tolerance; without bundle_dir the
//     REST API accepts no job
//   - audit: the Return Path audit log and its closed segments (ADR 0014,
//     0027); required with genome.bundle_dir
//   - queue: the job store and its bounds (ADR 0026, 0027)
//   - operator_stop: the operator's signed stop list, read at every admission
//     (ADR 0010)
//   - console: the listener of people's consoles (ADR 0039)
//   - runtime: timeouts, sessions at a time, the size of a genome, the age of
//     a worker's Evidence
//   - health: the listener of /healthz, /readyz and /metrics
//   - log: level and format
//   - crosscloud: key release to a machine in another cloud, for the commands
//     below
//
// # HTTP
//
// docs/reference/api.md describes POST /v1/jobs and GET /v1/jobs/{id}, and
// docs/operator/04_observability.md the metrics. A job is counted before it is
// seen finished: whoever reads a finished job finds it in the metrics.
//
// # Stopping
//
// SIGINT and SIGTERM close the Return Path listener and the open sessions. A
// job in flight fails on the record; a queued one waits in queue.path for the
// next start. Then /healthz and /readyz answer 503, the HTTP servers close,
// and the keys in memory are zeroized.
//
// # Commands
//
// identity prints what other hosts pin. escrow-provision and seal-keys seal
// this host's keys to its TEE. crosscloud-restore, crosscloud-confirm and
// failover release a genome's key to an attested machine and confirm what it
// restored (ADR 0006, 0011, 0012, 0041, 0042, 0044). `sagvd help` describes
// them.
package main
