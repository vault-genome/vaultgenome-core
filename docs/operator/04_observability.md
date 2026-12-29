# Observability

How to prove, afterwards, what happened, and what to watch while the programs
run.

## 1. What there is to look at

| What | Where | What protects it |
| - | - | - |
| The log of the Return Path | `audit.log_path`, with its closed segments in `audit.archive_dir`. The daemon `sagvd` writes every decision about a job there before it takes effect ([ADR 0014](../adr/0014-return-path-on-the-record-and-on-hardware.md)) | a chain of SHA-256 hashes, and a signature on every event under the key `keys.audit_signing`: Ed25519 unless another suite is set ([ADR 0031](../adr/0031-the-signature-suite.md)) |
| The log of key releases | `crosscloud.audit_log_path`, written by `sagvd crosscloud-restore`, `crosscloud-confirm` and `failover` | the same |
| The view of a gate job | `GET /v1/jobs/{id}`, under `flow`: its session, manifest, validation result and decision. It stays in `queue.path` for `queue.retain_finished_seconds`, and for good where that is not set | the authority's signature on the session, the manifest and the decision; for the validation result, the signed event `VALIDATION_COMPLETED` |
| Metrics and program logs | §4 | nothing |

## 2. The audit logs

An event has its kind, its ID, its time, the IDs of its request, session and
manifest where it has them, the hash of the event before it, its own hash, and
its signature.

| Written by | Kinds |
| - | - |
| the daemon, for a gate job ([02](02_recovery_flow.md)) | `REQUEST_RECEIVED`, `TRUST_EVALUATED`, `SESSION_ISSUED`, `SESSION_INVALIDATED`, `DISCLOSURE_AUTHORIZED`, `MANIFEST_ISSUED`, `CANDIDATE_RECEIVED`, `VALIDATION_STARTED`, `VALIDATION_DIMENSION_EVALUATED`, `VALIDATION_FINDING`, `VALIDATION_COMPLETED`, `RELEASE_DECIDED`, `INCIDENT_DETECTED`, `INCIDENT_TERMINATED` |
| the daemon, at the start of a new segment | `AUDIT_SEGMENT_CLOSED` |
| a release of keys ([06](06_cross_cloud_restore.md)) | `CROSS_CLOUD_HANDSHAKE_INITIATED`, `CROSS_CLOUD_ATTESTATION_VERIFIED`, then `KEY_RELEASE_AUTHORIZED` or `KEY_RELEASE_DENIED`, and `CROSS_CLOUD_RESTORE_COMPLETED` for a restore that was confirmed |
| `sagvd failover` ([07](07_failover.md)) | `POLICY_IN_FORCE`, `FAILOVER_DECIDED`, `CHAIN_CONTINUED` |
| a custodian ([07](07_failover.md#under-a-policy-that-names-custodians)) | those of `sagvd failover` and of a release of keys, and `KEY_SHARE_HELD`, `KEY_SHARE_DESTROYED`, `CUSTODY_FAULT`, `FAILOVER_NOT_COMPLETED`, `CUSTODIAN_LOST`, `CUSTODIAN_HEARD`, `KEY_SHARES_REDEALT`, `CUSTODY_SET_CHANGED` |
| whoever acts in the console ([10](10_console.md)) | `CONSOLE_ACTION`, in the log of the daemon or the custodian that the console is of |

Every command below reads either log. It opens the file to read, never creates
one, and takes the closed segments from `archive/` beside the file, or from
`--archive-dir`. A running `sagvd` holds its log locked, and so does a running
`crosscloud-restore`; the command gives up after 5 seconds. Stop the daemon,
wait for the release, or work on a copy.

### 2.1 Verify a log

```bash
acpctl audit verify --audit /var/lib/acp/xcc-audit.db \
  --audit-pubkey sagvd-audit.pem --audit-kid sagvd-audit --json
```

It goes through the log from its first event, and checks every hash, every
signature, and that each closed segment is the file which its successor
recorded.

| What it says | Exit | What it means |
| - | - | - |
| `"ok": true`, with `event_count`, `tip` (the hash of the last event), `signature_suite` and `segments` | 0 | the log is whole |
| the first event that does not fit, as in `event #N: prev_hash does not link to event #N-1` | 4 | the log is broken: go to [03](03_incident_response.md), §4. See first that the key and its ID are this log's, and that no older segment is missing |
| `open audit store: …` or `load: …` | 1 | the file is not there, is locked, or cannot be read |

`--audit-pubkey` takes the PEM that `sagvd identity` prints as
`audit_public_key_pem`, or the 32 bytes of an Ed25519 key. The key names the
suite, and a log signed under another one is refused. Where the oldest segments
are kept elsewhere, verify them there, and give their last tip here with
`--from-tip`. The order of the kinds within a session is not checked.

### 2.2 Compare the tip with one kept outside

A log does not show by itself that its end was cut off. Keep its length and its
tip off the host:

| Log | What to keep | Later |
| - | - | - |
| Key releases | the JSON report of every `crosscloud-restore`, `crosscloud-confirm` and `failover`: `audit_chain_length` and `audit_tip` | `event_count` and `tip` equal the last report. Where `sagvd failover` runs, the log grows between its reports, and the count is never below the last one kept |
| Return Path | each output of §2.1, and the daemon's lines `sagvd audit log open` (`events` and `tip`, at every start) and `sagvd release authorized` (`audit_tip`) | the count is never below the last one kept. A start names the `events` and `tip` that a check found while the daemon was stopped |

Fewer events, or another tip under the same count, mean that the log was cut or
replaced: go to [03](03_incident_response.md), §4. Neither check helps once the
audit key is known to somebody else. Its custody is in [01](01_preflight.md), §3.

### 2.3 Find what happened

```bash
# one job, by the request ID that POST /v1/jobs returned
acpctl audit query --audit /etc/acp/audit/returnpath-audit.db \
  --request <request_id>
# every key that was released since a day
acpctl audit query --audit /var/lib/acp/xcc-audit.db \
  --kind KEY_RELEASE_AUTHORIZED --since 2026-09-01T00:00:00Z --limit 0 --json
# one session, or one manifest, in the order of time
acpctl lineage --audit /etc/acp/audit/returnpath-audit.db --session-id <id>
acpctl lineage --audit /etc/acp/audit/returnpath-audit.db --manifest-id <id>
# how many events, from when to when, how many of each kind, and the last one
acpctl status --audit /etc/acp/audit/returnpath-audit.db
```

`audit query` also takes `--session`, `--manifest` and `--until`. It prints the
oldest hundred matches and says on stderr how many there are; `--limit 0` prints
all. Events of a key release carry the request ID of its handshake, and a
session or manifest ID only where `crosscloud-restore` was given `-session-id`
or `-manifest-id`.

## 3. A job's artifacts against the log

No command makes this check. For one session:

- the decision names the session, and a validation result that was made for it
- its `audit_event_id` is a `RELEASE_DECIDED` event of the session
- every part disclosed has a `DISCLOSURE_AUTHORIZED` event of the session, and
  their indices rise

One that does not fit is an incident ([03](03_incident_response.md)).

## 4. Metrics and program logs

`sagvd` and `acp-compute` serve three routes on `health.listen_address`
(`127.0.0.1:9091` for both unless set, so on one host give one of them another
address):

| Route | What it answers |
| - | - |
| `/healthz` | `ok` while the process runs |
| `/readyz` | `ready`: `sagvd` once it listens for workers, `acp-compute` once its first job has succeeded. Until then 503 |
| `/metrics` | the numbers below, as Prometheus reads them |

| Metric of `sagvd` | What it counts |
| - | - |
| `sagvd_http_requests_total{route,status}` | requests to the REST API |
| `sagvd_jobs_submitted_total` | jobs that `POST /v1/jobs` took |
| `sagvd_jobs_resumed_total`, `sagvd_jobs_resume_failed_total` | jobs from before a restart: taken up again, and failed on the record because they could not be ([ADR 0026](../adr/0026-the-job-queue-on-disk.md)) |
| `sagvd_jobs_completed_total{outcome}` | jobs that ended: `success`; `reject`, an operational or structural error, or a model that the gate refused; `fail`, any other |
| `sagvd_jobs_swept_total` | finished jobs whose record ran out after `queue.retain_finished_seconds` |
| `sagvd_queue_depth` | jobs that wait for a worker. From `queue.max_waiting` on, a submission is answered 429 |
| `sagvd_gate_verdicts_total{level}` | verdicts on restored models: `EXACT`, `EQUIVALENT`, `FAIL`. An answer that could not be judged gets none: its job ends with `gate_output_invalid`, as `fail` |
| `sagvd_release_decisions_total{decision}` | signed decisions: `release`; `refuse`, validation did not pass; `trust_denied` |
| `sagvd_audit_events_total{kind}` | events written to `audit.log_path` |
| `sagvd_audit_segments_closed_total` | segments moved into `audit.archive_dir` ([ADR 0027](../adr/0027-the-audit-log-in-closed-segments.md)) |
| `sagvd_audit_segment_events` | events in the open segment, which the next start verifies |
| `sagvd_sessions_opened_total` | handshakes with workers that succeeded |
| `sagvd_handshake_failures_total{phase}` | those that did not: `tls` or `handshake` |
| `sagvd_sessions_active`, `sagvd_sessions_limit` | sessions being served, and how many can be (`runtime.max_sessions`, 1 unless set) |
| `sagvd_sessions_refused_total{reason}` | `busy`: connections closed because every place stayed taken for `runtime.handshake_timeout_seconds`. The worker calls again |
| `sagvd_last_success_unix`, `sagvd_start_unix` | when the last job succeeded, and when the daemon started |
| `vg_tee_attestation_total{provider,result,role}`, `vg_tee_attestation_duration_seconds` | evidence of the Return Path, made (`produce`) and checked (`verify`), and how long it took. `provider` is the family of the chip that is attested |
| `vg_tee_capability_total{provider,available}` | 1 for the family this daemon attests as |

| Metric of `acp-compute` | What it counts |
| - | - |
| `acp_compute_jobs_total{outcome}` | jobs that ended: `success`, `reject`, `fail` |
| `acp_compute_dial_failures_total`, `acp_compute_handshake_failures_total{phase}` | calls to the authority that found nobody or failed at TLS, and those refused in the handshake |
| `acp_compute_sessions_opened_total`, `acp_compute_session_active` | sessions opened, and 1 while one is open |
| `acp_compute_last_success_unix`, `acp_compute_start_unix` | when the last job succeeded, and when the worker started |

[`deploy/grafana/`](../../deploy/grafana/) has two dashboards for the numbers of
`sagvd`. `acp-bootstrap` counts nothing; its `/healthz` and `/readyz` answer
`{"status":"ok"}` and `{"status":"ready"}`.

Every daemon writes its log to stderr and nowhere else; in a Nitro enclave
`acp-bootstrap` sends it to the parent, by `log.vsock_port`. It is JSON lines with
`time`, `level`, `msg` and, where something failed, `err`. `log.format: "text"`
gives plain lines.

## 5. When to check

| When | What | Who |
| - | - | - |
| After every `crosscloud-restore`, `crosscloud-confirm` and `failover` | keep the report off the host | administrator |
| At every [preflight](01_preflight.md) | §2.1 and §2.2 | operator |
| Every 30 days | the same, and `acpctl audit query --limit 0` over the period, against the releases that you meant to make | operator |
| After an incident | all of it | administrator |
