# Operator triage table

When an alert fires or a release gets stuck, the on-call operator walks down
this table from top to bottom. Each row maps an observable signal (log line,
metric, HTTP status, command report, audit event) to the class of incident,
the immediate response, and the escalation path.

The first table covers what the shipped binaries emit. The second covers codes
that appear only when the library flow runs (the tests and `make demo`); no
deployment produces them today.

## Signals from the shipped binaries

| Severity | Symptom (observable) | Source surface | Class | Immediate action | Escalation | Reference |
|---|---|---|---|---|---|---|
| **CRIT** | `acpctl audit verify` reports `audit chain BROKEN` (exit 4), or `sagvd crosscloud-restore` / `crosscloud-confirm` stops with "the stored audit log does not verify; refusing to extend it" | acpctl; sagvd stderr | Integrity | Run no releases (sagvd refuses them anyway). Copy the log file off the host. Do not edit it. | SecOps lead | [DR scenario 6](runbooks/disaster_recovery.md#scenario-6-audit-log-corruption-or-tampering-detected); `internal/audit/chain` |
| **CRIT** | `acpctl audit verify` reports fewer events, or a different tip, than the latest kept `crosscloud-restore` / `crosscloud-confirm` report | acpctl + kept reports | Integrity | Treat as truncation or replacement of the log: as above | SecOps lead | 04 §2.2 |
| **CRIT** | A destination logs `crosscloud token accepted` for a `request_id` that has no `KEY_RELEASE_AUTHORIZED` event in the source's audit log | acp-bootstrap log; `acpctl audit query --kind KEY_RELEASE_AUTHORIZED --json` | Authority | Suspect the authority signing key. Stop the destination's listener until it pins a new key. | SecOps lead → CISO | [DR scenario 1](runbooks/disaster_recovery.md#scenario-1-authority-signing-key-compromised) |
| **HIGH** | Unexpected `crosscloud-restore` refusal with `error.category: integrity` | command report; audit log (`KEY_RELEASE_DENIED`) | Integrity | Possible impersonation: re-check the identities each side pinned. No key was released. | SecOps lead | 06 "When a release is refused" |
| **HIGH** | `sagvd worker signature verification failed` (with `worker_kid`) | sagvd log | Integrity | Compare `worker_kid` with `workers.registry_path`. If the worker is suspect, remove its entry and restart sagvd. | SecOps + the worker fleet owner | [DR scenario 8](runbooks/disaster_recovery.md#scenario-8-worker-compromise-acp-compute-identity-mismatch) |
| **HIGH** | `sagvd integrity failure on wire`, or `integrity failure on wire` on the worker | sagvd / acp-compute log | Integrity | Investigate the network path between the two; check the mTLS material | SRE lead | `internal/compute/returnpath` |
| **HIGH** | `crosscloud-confirm` refused (`integrity`, or `authority` for a key not released under that decision) | command report | Integrity | Nothing was recorded. Do not re-run blindly: compare the destination's restore with the operator's bundle. | Release owner | 06 "Confirming the restore" |
| **HIGH** | `this custodian could not make its answer to another; to that one it does not answer, and is held lost in time` (`err`) | sagvd log, on a custodian | Operational | Its TEE made no report, or its key did not sign: `err` says which. Once `custody.lost_seconds` of the policy have passed (5 minutes unless it says otherwise), the other custodians hold it lost, and a machine of the reserve takes its place. Look at the TEE's device on this machine: nothing has to be started again once it answers. | SRE lead | `internal/vault/redeal/hearing/http.go` |
| **HIGH** | `a compromise report is there that this custodian cannot tell of: it chooses that server for no move` (`server`, `reason`) | sagvd log, on a custodian of a fleet | Integrity | A sentinel may have reported an intrusion on that server. `reason` says why it is not known: the file does not read (its owner, its mode, the disk), or the chip's maker does not answer. Put the first right; the second is asked again by itself. Take the server for one with an intrusion until the log says that this custodian can tell again. | SecOps lead | ADR 0044, decision 6 |
| **HIGH** | `the model has not stopped: what a process of it started goes on, though the hand kills it` (`process`, `left`, `pids`) | acp-bootstrap log, on a fleet's server | Operational | The system ends no process while that waits for a device or a disk: state `D` in `ps -o pid,stat,wchan:30,args -p <pids>`. The daemon starts no model on the server before the process has ended. If it does not end, restart the machine. | SRE lead | ADR 0045, decision 1 |
| **HIGH** | `the model may not have stopped: the hand cannot list what its guard has left` (`process`, `err`) | acp-bootstrap log, on a fleet's server | Operational | The daemon reads the processes of the machine in `/proc`: give it that back. Then look for what the model left running (`ps -eo pid,ppid,stat,lstart,args`), and end it. | SRE lead | ADR 0045, decision 1 |
| **HIGH** | `the ring's hand cannot run the turn this server is in` (`err`) | acp-bootstrap log, on a fleet's server | Operational | The model does not run on this server. Where a move brought it, the genome goes on to another server by itself. On the server that the policy takes the ring up on, nothing runs before the daemon is started again. `err` says what is in the way: no room for one more copy of the model beside `genome.ring.model_dir`, say, or a file that does not read. | SRE lead | ADR 0045, decision 1 |
| **HIGH** | `the ring's hand did not run` (`turn`, `err`) | acp-bootstrap log, on a fleet's server | Operational | As where the hand cannot run the turn (above): the model does not run on this server, and what a move brought here goes on to another. `err` says what is in the way. `prctl` is the kernel, or a filter of system calls over the service, that does not let the daemon take in the processes a model leaves behind. No turn can run on this server while that stands. | SRE lead | ADR 0045, decision 1 |
| **MED** | `which turn the ring's hand is to run cannot be read here: what runs goes on, and nothing else starts` (`err`) | acp-bootstrap log, on a fleet's server | Operational | A model that runs on this server goes on. One that a move brings here does not start. `err` names the turn's directory in `genome.restore_dir` that does not read: put its owner, its mode or the disk right. The server looks again by itself, and says `this is over` (`what`) then. Do not start the daemon again before that: it stops the model, and does not come up where the latest turn here does not read. | SRE lead | `internal/bootstrap/fleet/hand.go` |
| **MED** | `sagvd TLS handshake failed`; `sagvd_handshake_failures_total{phase="tls"}` rising | sagvd log, `/metrics` | By `code` in the log line | For `tls_handshake_failed` — the authority's TLS refused the peer — check the worker's client certificate, the CA bundle and TLS 1.3 support. A code `peer_disconnected` is a peer that hung up before TLS was done (a probe of the port, a worker's dial loop, its stop), and `deadline_exceeded` one that did not finish within `runtime.handshake_timeout_seconds`: nothing was decided about the peer, and the audit record says so by its code and category | Worker fleet owner | `cmd/sagvd/daemon.go` |
| **MED** | `sagvd return-path handshake failed`; `sagvd_handshake_failures_total{phase="handshake"}` rising | sagvd log, `/metrics` | By `code` in the log line | For an Evidence mismatch, check the TEE pins on both sides (`tee.peer.*`, `tee.workload_descriptor`). A code `peer_disconnected` is the peer hanging up mid-handshake (its dial loop, its stop, a network cut): nothing was evaluated, the retry is the peer's — look at the worker's log; `transport_failure` is another I/O failure on the connection | Worker fleet owner | 01 §4 |
| **MED** | `GET /v1/jobs/{id}` shows `"status": "failed"` | sagvd REST API; `sagvd job failed` log line | By `error.category` | Read `error.code` and `error.message` | Workflow owner | `cmd/sagvd/job_queue.go` |
| **MED** | `sagvd console: this machine could not do what it was asked` (`code`, `err`) | sagvd log | Operational | A person at the console was refused for a fault of this host: `err` names the file, the disk or the log. Put that right. They press again; the window of a fleet asks again by itself. As a `WARN` it is an audit log that another act has for a while: nothing is to be done. | None unless it repeats | `cmd/sagvd/console_door.go` |
| **LOW** | `sagvd console: a power cut may undo what was written` (`err`) | sagvd log | Operational | A list of people, a pass, a stop list or the note of a stop that is not on the record yet is in its place, and is gone by. The disk did not say that it keeps it there: `err` names the directory. Look at its mode and at the disk. After a power cut look whether the file is still as it was. | None unless it repeats | `internal/shared/durable/durable.go` |
| **MED** | `this custodian could not give another what it asked for` (`what`, `err`) | sagvd log, on a custodian | Operational | A file under `crosscloud.custody.keys_dir` or `redealings_dir` does not read, or the disk does not take one: most often its owner or its mode. Or, for `its offer in a re-dealing`, the TEE made no report or the signing key did not sign; or, for `its board`, its audit log or its copy of the primary's outbox did not read. `err` says which. The machine that asked goes on to the next custodian, or asks again. Put it right: nothing has to be started again. As a `WARN` it is an audit log that an act has just now: it passes. | Operator | `cmd/sagvd/custodian_host.go` |
| **MED** | `sagvd gate job refused: this host cannot read what it names` (`err`) | sagvd log | Operational | The bundle, its key file or its envelope is in `genome.bundle_dir`, and closed to the daemon: most often its owner or its mode. Submit the job again once it is readable. | Workflow owner | `cmd/sagvd/genome_job.go` |
| **MED** | `a genome bundle cannot be read here; it is looked at again` (`path`, `err`) | acp-bootstrap log | Operational | The daemon cannot open a file in `genome.bundle_dir`, or the directory. While that stands the genome is not restored here: a key that comes for it waits. Most often it is the owner or the mode of what was copied in; else the disk. Put it right: nothing has to be started again. The daemon looks when it starts, and once a minute. | Operator | `internal/bootstrap/restorer/restorer.go` |
| **MED** | `the move of the turn the view shows cannot be taken` (`err`) | acp-bootstrap log, on a fleet's server | Operational | No genome can come to this server in the turn the ring is in; the custodians choose another. `err` names what does not read or cannot be made: the turn's directory in `genome.restore_dir`, or the one for its copy of the chain. Put its owner, its mode or the disk right: the server tries again by itself, and says `this is over` (`what`) then. | SRE lead | `internal/bootstrap/fleet/server.go` |
| **MED** | `what a restore gave here whose move did not go on cannot be destroyed` (`err`) | acp-bootstrap log, on a fleet's server | Operational | A move to this server came to nothing, and the model it brought may still be on its disk. `err` names what does not read or cannot be removed: put its owner, its mode or the disk right. The server tries again by itself, and says `this is over` (`what`) then. Where a turn does not read, what the turns before it gave stays as long: the model may be that turn's as well. | SRE lead | ADR 0045, decision 7 |
| **MED** | `a model that was here before a move cannot be removed: it stays beside the model's directory` (`err`) | acp-bootstrap log, on a fleet's server | Operational | The move went on, and the model it brought runs. The one before it lies beside `genome.ring.model_dir`, under that name with `.ring-was` or `.ring-was-<n>` after it, and it is a genome in the clear. `err` names what the daemon may not remove: a file of another user's, or a disk mounted in it. Give it to the daemon's user, unmount the disk, or remove the directory by hand. The server tries again at each look, and says `this is over` (`what`) then. | SRE lead | `internal/bootstrap/fleet/hand.go` |
| **MED** | `the sentinel did not end when stopped` (`grace`) | acp-bootstrap log, on a fleet's server | Operational | The model has stopped. The sentinel that ran beside it hangs in a call to the disk, most often: look for the disk that does not answer, of `genome.ring.model_dir` or `genome.ring.chains_dir`. If it stays so, restart the machine. | SRE lead | `internal/bootstrap/hand/hand.go` |
| **MED** | `a turn that is over does not read here: it is taken for one that a key was assembled here in` (`err`) | acp-bootstrap log, on a fleet's server | Operational | The server takes no share of a genome's key that is released in a turn before that one. `err` names the turn's directory in `genome.restore_dir`. It is of the ring before the last move here, or of one before this ring; where this ring is not that far yet, no genome comes to this server. Put its owner, its mode or the disk right: the server reads it again by itself, and says `this is over` (`what`) then. | SRE lead | ADR 0044, decision 2 |
| **MED** | `a restore here keeps no end of the decision its key came under: it is not closed` (`turn`, `key_id`); `the end of the decisions a restore here came under does not read` (`key_id`, `err`) | acp-bootstrap log, on a fleet's server | Operational | The file `<key_id>.ends.json` beside that restore, in `turn-<turn>` of `genome.restore_dir`, is gone, or does not read: the server does not know when what it restored is to go, and keeps it. Once the ring is past turn `turn`, and went to another server, write the file anew, with a time that is over: `{"key_id": "<key_id>", "ends_at": "2026-12-28T04:00:00Z"}`. At its next look the server closes the restore, with all that it gave: the restored tree, the model's copy of it, and the outbox of the turn after. Remove none of them by hand: with the tree gone nothing knows of the others. | SRE lead | ADR 0045, decision 7 |
| **MED** | `crosscloud-restore` refused with `authority` | command report; audit log | Authority | Intended when an operator stop or the allow-list refuses; lift only with a new list or allow-list version | Release owner | 06 "The operator stop" |
| **LOW** | `POST /v1/jobs` returns 401 (`auth_missing`, `auth_invalid`) | sagvd REST API | Authority | Check the client's bearer token against `http_api.bearer_token_file` | None unless persistent | `cmd/sagvd/http_api.go` |
| **LOW** | `POST /v1/jobs` returns 400, 403, 413, 429 or 503 | sagvd REST API | Structural / Authority / Operational | Fix the request or the vault: `genome.bundle` must name a bundle in `genome.bundle_dir` (400 `genome_not_found`; the message tells a file that is not there from one that the daemon cannot read); its key file or escrow envelope must open it (403 `genome_key_invalid`); the model side must fit `runtime.max_payload_bytes` (413 `genome_too_large`); `deadline_seconds_from_now` ≤ `runtime.default_job_deadline_seconds`; 429 `queue_full` means that as many jobs wait as `queue.max_waiting` lets wait: submit again once some are done, or serve more sessions at once (`runtime.max_sessions`); 503 `gate_jobs_disabled` means `genome.bundle_dir` is not configured | None | `cmd/sagvd/http_api.go`, `genome_job.go` |
| **MEDIUM** | `sagvd gate refused the restored model` (`level: FAIL`, job `error.code: gate_failed`) | sagvd log / `GET /v1/jobs/{id}` | Operational | The worker restored a model that misses the sealed references at every door. Read `gate.attempts`; check the worker's base model against the genome's manifest (`vg_genome verify-base`), its torch build, and whether the genome was resealed. A `door_failed` reject names the door's own error | Worker fleet owner | ADR 0013, `cmd/sagvd/genome_job.go` |
| **HIGH** | `gate_output_invalid` (`level: ERROR`) on a job | sagvd log | Integrity | The signed answer is not an answer to the job — another genome's, or unreadable. Treat the worker as suspect (DR scenario 8) | SecOps | `cmd/sagvd/genome_job.go` |
| **LOW** | `return-path cycle failed` repeating on the worker | acp-compute log | Operational | The worker retries with exponential backoff (`runtime.dial_backoff_initial_ms` up to `dial_backoff_max_ms`). Check sagvd `/readyz` and the network path. | None unless it lasts > 5 min | `cmd/acp-compute/daemon.go` |
| **LOW** | `crosscloud-restore` refused with `operational` | command report | Operational | Check the destination's listener, certificates and bearer token, then run it again; a new handshake mints a new key. If it repeats, read the destination's `crosscloud handshake rejected` or `crosscloud token rejected` log line. | None unless it repeats | 06 |
| **INFO** | `/readyz` returns 503 `not ready` | health listener | Operational | Expected until the Return Path listener is bound, and during shutdown | None unless it lasts > 60 s | `internal/observability/health` |

sagvd's REST API error statuses are 400, 401, 404, 405, 413 and 500; it has no
rate limiting. No component sends Return Path heartbeat frames (sagvd skips
any it receives), so a missing heartbeat is not a signal.

## Signals from the library flow (tests and `make demo` only)

| Symptom | Where it appears | Meaning |
|---|---|---|
| `INCIDENT_DETECTED` with payload `"severity": "critical"` | release-side audit chain | The incident module handled `attestation_failure`: session invalidated, keys zeroized (03 §1) |
| `op.attestation_valid` / `op.attestation_ttl` in a ValidationResult finding | release-side ValidationResult | Attestation outcome not `allow`, bad signature, or expired (03 §1) |
| `op.tamper_absent` | release-side ValidationResult | A tamper signal was raised for the session (03 §2, §4) |
| `op.policy_alignment` | release-side ValidationResult | Session policy version differs from the active one (03 §2) |
| `reassembly_sealed_open_failed` | receive-side Reassembler | AAD drift or ciphertext tamper (02 §7.9) |
| `reassembly_component_hash_mismatch` after a tier-1 wire-hash pass | receive-side Reassembler | Suspect release-side forgery re-sealed under the correct AAD (02 §7.1) |
| `reassembly_genome_id_round_trip_mismatch` | receive-side Reassembler | The AGD's GenomeID does not match its content (02 §7.6) |
| `bootstrap.agreement.disclosure_order_mismatch` | receive-side Orchestrator | The release side reordered disclosures (02 §7.2) |
| `op.recv.*` finding | receive-side ValidationResult | A receive-side operational sub-check failed (02 §7.7) |

## Severity definitions

- **CRIT**: page within 15 minutes; potential active tamper or
  authority-grade failure. The audit log MUST be copied off the host before
  any remediation.
- **HIGH**: page within 1 hour; integrity guarantees may be at risk
  but not actively breached.
- **MED**: ticket within the same business day; service-level issue
  but no integrity or authority concern.
- **LOW**: ticket within 48 hours; transient or expected operational
  event.
- **INFO**: log only; not actionable on its own.

## Audit-log snapshot (always)

Before any remediation that touches key files or the audit log, the operator
MUST snapshot the log: copy `crosscloud.audit_log_path` off the host, and keep
the output of `acpctl audit verify --audit <copy> --audit-pubkey <audit.pem>
--audit-kid <kid> --json` (event count and tip) with it. This is procedure,
not something CI enforces.

## Cross-reference

The table above pairs with:

- [06_cross_cloud_restore.md](06_cross_cloud_restore.md) — "When a release is refused"
- [runbooks/disaster_recovery.md](runbooks/disaster_recovery.md)
- `internal/shared/errors/errors.go` — canonical error categories and codes
- `internal/contracts/audit_event/audit_event.go` — full `AuditEvent.Kind` enum

---

_Document history: 2026-09-14 — checked line by line against the code; commands and names the binaries do not have were removed._
