# The REST API of the authority

| Daemon | `sagvd`, the release authority |
| - | - |
| Listener | `http_api.listen_address`, `127.0.0.1:9080` by default |
| Authentication | `Authorization: Bearer <token>`, from `http_api.bearer_token_file` or `http_api.bearer_token`, compared in constant time |
| Routes | `POST /v1/jobs`, `GET /v1/jobs/{id}` |
| Health and metrics | `health.listen_address`, `127.0.0.1:9091` by default: `GET /healthz`, `GET /readyz`, `GET /metrics` |
| Source | `cmd/sagvd/http_api.go`, `job_queue.go`, `genome_job.go`; the shapes below are the Go types' JSON |

This is what a business integrates with: one call to ask that a sealed model comes back
on an attested worker, and one to read what happened. The operator's work, such as
sealing a genome and verifying the record, is done with `acpctl`
([command line](cli.md)). People use the [console](../operator/10_console.md).

## Before the first call

- Off loopback the daemon does not start without a bearer token of at least 32
  characters. On loopback the token is optional. The API speaks plain HTTP: put it
  behind the host's own TLS terminator, or call it from the host. The workers' listener
  is another port, with mutual TLS 1.3.
- A job needs a sealed genome in `genome.bundle_dir` on the authority's host: the
  `.genome` bundle, and its key file from `acpctl genome seal --key-out`. A bundle
  sealed with `--escrow-to` needs no key file: the authority opens the envelope
  `<bundle>.escrow` with its own escrow key.
- A job waits in the queue until a pinned `acp-compute` worker is connected and attested.

## `POST /v1/jobs`

Asks for a model to come back. The authority opens the named bundle, puts the request on
the audit log (`REQUEST_RECEIVED`), queues the job and answers 202. The body is one JSON
object of at most 64 KiB, and unknown fields are refused.

| Field | Type | Meaning |
| - | - | - |
| `genome.bundle` | string, required | the `.genome` file's name in `genome.bundle_dir` |
| `genome.key_file` | string | the key file's name there. Without it the envelope `<bundle>.escrow` is opened |
| `deadline_seconds_from_now` | integer | how long the worker has once it is given the job. `0` or nothing takes `runtime.default_job_deadline_seconds`, which is the ceiling too |
| `request_id` | string | the request's own name, `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`. Without it the authority makes `req-<hex>` |
| `policy_profile` | string | the policy asked for. The daemon serves `gate`, the default; any other is denied at the trust stage, on the record. Printable, at most 128 characters |
| `requester_identity` | string | who asks, `operator:rest` by default. Printable, at most 128 characters |
| `contour` | object of strings | the request's own context, such as a jurisdiction or a role, kept as given on the request and its audit record. At most 16 entries, each field at most 128 characters |

Response, 202:

```json
{
  "job_id": "3e58aeb8e02128bf064b888fbf42a4c0",
  "request_id": "req-aa40a2f2c3c091da",
  "state": "trust",
  "genome": {
    "bundle": "gen-0.genome",
    "key_id": "genome-dbd20acf0ff4-g0-91479fdd3087",
    "key_source": "key_file",
    "bundle_sha256": "a68da955a013398918b823f7262bd269cd5393f6789f29c8cd32fc7585ac288b",
    "payload_sha256": "sha256:dbd20acf0ff4ae033d26dd865c7aca929a9aedcf610764017c21eaf4bb331140",
    "generation": 0,
    "base": "tiny-llama",
    "base_digest": "sha256:b584112f848a9f5430ef1038a51a58413e099b7754f8aad46ec9f1b287382854",
    "files": 4,
    "bytes": 15038,
    "fixtures": 6,
    "critical": 4
  }
}
```

The example is a
[recorded run's](https://github.com/vault-genome/evidence/blob/main/runs/gcp-sev-snp/returnpath-e2e/20261017T122254Z/job-submit.json).
`state` is where the flow stands. `genome` is the bundle as the authority read it: its
digests, its base model, the files and bytes that go to the worker, and how many
fixtures the gate runs, how many of them critical. `key_source` is `key_file` or
`escrow`. Nothing in it is secret.

A refusal is `{"error":{"category","code","message"}}`:

| Status | `error.code` | When |
| - | - | - |
| 400 | `decode_body`, `trailing_data` | the body is not one JSON object of this shape |
| 400 | `required_field_missing`, `field_value_invalid` | a field is missing or breaks its rule |
| 400 | `deadline_exceeds_ceiling` | the deadline is above the ceiling |
| 400 | `genome_not_found`, `genome_invalid` | the bundle or its key is not in `genome.bundle_dir`, or cannot be read there; the bundle holds no model genome that a job can carry |
| 401 | `auth_missing`, `auth_invalid` | no `Authorization: Bearer`, or another token |
| 403 | `genome_key_invalid` | the key file or the envelope does not open the bundle, or other users can read the key file |
| 405 | `method_not_allowed` | another method; the `Allow` header names the right one |
| 409 | `intake.duplicate_request` | the `request_id` was admitted already: in the last 24 hours, among the last 4,096, since the daemon started. It keeps a request that is sent twice from running twice, and is no lasting record of what ran |
| 413 | `genome_too_large` | the genome does not fit one job (`runtime.max_payload_bytes`) |
| 429 | `queue_full` | as many jobs wait as `queue.max_waiting` lets wait. Nothing was opened or recorded; send it again once some are done |
| 500 | `bundle_dir_unavailable` | the host cannot open `genome.bundle_dir` |
| 503 | `gate_jobs_disabled` | `genome.bundle_dir` is not configured |
| 503 | `audit_unavailable` | the audit log did not take the record, and nothing is admitted without one |

## `GET /v1/jobs/{id}`

Answers 200 with the job's view, at any point of its life. The view is complete once
`completed_at` is set; until then, ask again.

| Status | `error.code` | When |
| - | - | - |
| 404 | `job_not_found` | the queue does not know this job |
| 404 | `not_found` | another path under `/v1/jobs/` |
| 500 | `job_unreadable` | the daemon cannot read what it kept of its jobs. That says nothing of whether there is such a job; the daemon's log has the reason |

The view:

| Field | Type | Meaning |
| - | - | - |
| `job_id`, `request_id` | string | as the submission returned them |
| `status` | `queued`, `running`, `succeeded` or `failed` | where the job stands |
| `state` | string | where the [flow](../operator/02_recovery_flow.md) stands, in this order: `unstarted`, `request`, `trust`, `session`, `disclosure`, `external_compute`, `return`, `validation`, `release`, `audit`, `release_authorized`; `incident_terminated` where it ended otherwise |
| `submitted_at`, `started_at`, `completed_at`, `deadline` | RFC 3339 | the queue's times |
| `manifest_id`, `session_id` | string | the job's manifest and its session on the Return Path |
| `expected_output_kind` | string | what the worker has to return: `bytes/fixed-length` |
| `genome` | object | as in the answer to the submission |
| `gate` | object | the gate's verdict, below |
| `top1` | object | whether the top-1 answers agree: `total`, `agreed`, `critical_disagreed`, `results` |
| `result` | object | on success the released output: `output_kind`, `bytes_hex`, `byte_count`, `produced_at`, `worker_signing_key_id` |
| `error` | object | on failure: `category`, `code`, `message`. The message names a file of the authority's host by its name alone; the daemon's log says where it is |
| `flow` | object | every stage, for verification: `state`, `steps`, `request`, `attestation`, `session`, `disclosures`, `manifest`, `candidate`, `validation`, `decision`, `audit_tip` |

The gate:

| Field | Meaning |
| - | - |
| `level` | `EXACT` or `EQUIVALENT` when a door opened, `FAIL` when every door refused the outputs. Where no door could judge them the job fails and has no `gate`: `error.code` is `gate_output_invalid`, and `flow.abort` names the stage |
| `door`, `rung`, `kind` | which door opened. Rung 0 is `pinned-replay`, byte for byte on the pinned runtime. Rung 1 is `native-float`, within the tolerance of `genome.gate`. Rung 2 is `fixed-point`, the integer door, byte for byte on any device ([ADR 0020](../adr/0020-the-integer-door-for-the-lora-worker.md)). `door` is the same in words: `pinned replay`, `native float`, `integer` |
| `fixtures` | how many reference fixtures were run |
| `attempts` | one for each rung tried: `rung`, `kind`, `name`, `level`, `max_abs_err`, `err`. A rung that could not judge has the level `ERROR` |
| `signed_verdict` | the passing verdict signed by the authority: `verdict`, `signature`, `signer_pub`, and `alg` under another suite than Ed25519. Absent when no door opened |
| `signer_key_id` | the ID of the authority's signing key, the one `sagvd identity` prints |

`flow.attestation` is the decision on the worker: its `outcome`, `allow` or `deny`, its
`reason`, the signing key and the signature. `flow.decision` is the release decision.
`flow.audit_tip` is the hash of the last audit event of this job. Where a flow ended
before a decision, its `abort` and `incident` say at which stage and why.

A finished job of a
[recorded run](https://github.com/vault-genome/evidence/blob/main/runs/gcp-sev-snp/returnpath-e2e/20261017T122254Z/job.json)
has `status: succeeded`, `state: release_authorized`, `gate.level: EXACT`,
`gate.door: pinned replay` and `gate.fixtures: 6`.

## Verifying what the API says

The API is a view, and the audit log is the record:

- `acpctl audit query --audit <log> --request <request_id> --limit 0` prints every event
  of the request. `acpctl audit verify --audit <log> --audit-pubkey <pem> --audit-kid <kid>`
  verifies the log under the published audit key, across closed segments, and exits 4
  where it is broken; `<kid>` is `keys.audit_signing.kid`. A running `sagvd` holds its
  log: read a copy of it, or stop the daemon first.
- `gate.signed_verdict` carries the key it is signed under, `signer_pub`. See first that
  this is the key in `authority_public_key_pem` of `sagvd identity`; then verify the
  signature (`equivalence.VerifySigned` in `internal/validation/equivalence`).
- `result.worker_signing_key_id` names the worker that `flow.attestation` is about.

## Health and metrics

`/healthz` answers `ok` while the process runs. `/readyz` answers `ready` once the
workers' listener is bound. `/metrics` is for Prometheus; the API counts itself in
`sagvd_http_requests_total{route,status}` and `sagvd_jobs_submitted_total`, and
[Observability](../operator/04_observability.md) has every name. None of the three asks
who calls: keep them on loopback.

## What the API leaves out

- It lists, cancels, streams and deletes no jobs. With `queue.path` a view outlives a
  restart and stays until `queue.retain_finished_seconds` runs out; without it a view is
  gone with the process. The audit log keeps the record
  ([ADR 0027](../adr/0027-the-audit-log-in-closed-segments.md)).
- It takes no upload. It names files on the authority's host; `acpctl genome seal` makes
  them.
- It knows no users. The token is one credential for the operator's integration;
  `requester_identity` is on the record as it was given.

## Configuration

| Key | Default | Note |
| - | - | - |
| `http_api.listen_address` | `127.0.0.1:9080` | the API |
| `http_api.bearer_token_file` / `http_api.bearer_token` | none | required off loopback, at least 32 characters |
| `health.listen_address` | `127.0.0.1:9091` | health and metrics |
| `genome.bundle_dir` | none | where `POST /v1/jobs` finds the bundles; without it there are no jobs |
| `runtime.default_job_deadline_seconds` | 60; `acpctl provision` sets 600 | the default and the ceiling of `deadline_seconds_from_now` |
| `queue.path` | none; `acpctl provision` sets it | the jobs' store on disk: a job in flight and the views outlive a restart |
| `queue.max_waiting` | 1000 | how many jobs may wait for a worker; the next is answered 429 |
| `queue.retain_finished_seconds` | 0, which keeps every job; `acpctl provision` sets 30 days | how long a finished job's view is kept; above 0 it needs `queue.path` |

## The console's listener

`console.listen_address` starts a second listener, for people's consoles
([ADR 0039](../adr/0039-the-console-a-persons-hands-verified-on-their-computer.md)):
mutual TLS 1.3, the person's Ed25519 key looked up in `console.dir/people.json`, the
server's certificate pinned by the pass. It is the console's own, and not made to
integrate with. The shapes are those of `internal/console`.

| Route | Who | What |
| - | - | - |
| `POST /v1/console/join` | any key | redeems the single-use code of a pass, and the key goes on the list. Somebody who is on it stays as they were; a server is on it for the time of the new code |
| `POST /v1/console/check` | everyone listed, a `peer` too | the state as bytes, and the chip's evidence over the challenge, the listener's certificate and the state |
| `GET /v1/console/journal?from=N` | people | up to 500 records of the live segment, as they were signed |
| `GET /v1/console/jobs/{id}` | people | a job without the model's output |
| `POST /v1/console/restore-check` | `operator`, `owner` | a gate job on the named sealed genome, or on the newest that opens here, with the `requester_identity` `person:<name>` |
| `PUT /v1/console/stop` | the holder of the stop | a stop list signed under the operator key, by the name that the state of a check gives (`stop.sign_as`). The list in force, brought again, is a 200 |
| `GET /v1/console/people` | `owner` | the people list; the state of a check has it too |
| `POST /v1/console/invites` | `owner` | a new single-use code |
| `POST /v1/console/people/remove` | `owner` | takes a person off the list |
| `POST /v1/console/move` | `owner` | carries out an order signed under the operator key: verifies the target's chip here, sends the bundle, and last the model's key, wrapped to the key that chip names |
| `PUT /v1/console/incoming/{name}` | `peer`, `owner` | one sealed file, with its hash in `X-Content-SHA256` |

What a person changes is a `CONSOLE_ACTION` event on the audit log before it takes
effect. It has their name, the key it was done under (`by_key_hex`), and the stop list
the server went by: its serial and digest (`stop_serial`, `stop_sha256`), and the name
and the SHA-256 of the key it is signed under (`stop_key_id`, `stop_key_sha256`).

A refusal is `{"code","message"}`, and names a file by its name alone. With a 500 or a
503 the fault is the server's own, and the daemon's log has the reason. A key that is
not on the list gets a 403, and so does one that is taken off it while its request is
read, or waits: nothing is done then.

| Answer | What it means, and what to do |
| - | - |
| `used_up`, to `join` | whether the code was good until now; it opens nothing any more. False for somebody who is on the list already and had not opened that pass: somebody else has. Look at the people list |
| 503 `audit_unavailable`, to any change | the record could not be written, and nothing was changed: only the sealed file of a `move` may be at the target by then, without its key. Mend the log's disk, and ask again, for a `move` with a new order |
| 403 `not_the_holder`, `list_refused`, to `stop` | another person brought the list, or its signature or its name is another. The holder signs it, by `stop.sign_as` |
| 409 `list_old`, to `stop` | its serial is not above that of the newest list the server went by. Sign the next one over that. A list that lies in the file's place and was refused for its name counts too, and its holder may bring that very one |
| 409 `list_unreadable`, to `stop` | the list in force cannot be read, and nothing is released meanwhile. Put it back, or put the next one in its place, signed with `acpctl stop issue` |
| 409 `stop_key_unreadable`, to `stop`, `people/remove`, `move` | the operator's key cannot be read, is another than the record has for this name, or is gone and the record does not have it. Restore the key file |
| 500 `list_not_written`, to `stop` | the list is on the record and in force, and its file could not be written. Mend the disk, and bring the same list again: a 200 says that the file is there |
| 409 `holder_not_removed`, to `people/remove` | this person holds the emergency stop, and stays on the list |
| 403 `order_refused`, 409 `order_used`, to `move` | the order is not one that the holder signed for this server, now; it is good for fifteen minutes and one move. Sign a new one |
| 409 `order_too_early`, to `move` | an order as old as this one may have been carried out before the server was started: the segment of the log that would say so is closed. Sign a new one in a few minutes |
| 409 `move_under_way`, to `move` | the server hands over one model at a time. Ask again when that is done |
| 409 `stopped`, `target_stopped`, to `move`, `incoming` | the emergency stop is on, or cannot be read, here or at the target. No key leaves and no file is taken until it is lifted |
| 409 `target_unproven`, `target_revoked`, to `move` | the target's chip did not prove itself, or the stop list revokes what the target runs. The model's key has not left this server |
| 502 `target_unverified`, `target_refused`, to `move` | the service of the chip's maker did not answer here, or the target did not let this server in. Nothing was handed over. The order is spent: sign a new one when the route is there |
| 502 `key_on_its_way`, to `move` | the connection broke while the key was being sent, and it may be there. To stop the model, stop both servers |
| 502 `move_failed`, to `move` | the model does not work at the target, where its sealed file may lie without its key. The old server works on, and the order is spent: sign a new one |
| `not_recorded`, to `move` | the model is there, and that is not on the record here. The release of its key is |
| 409 `already_here`, to `move`, `incoming` | a file of this name is there. The very bundle that is there without its key is taken as it is, so the next order goes on from there |

### On a machine that keeps a fleet's keys

`crosscloud.custody.console.listen_address` starts the same kind of listener in a
custodian's `sagvd failover`
([ADR 0046](../adr/0046-a-persons-console-asks-the-fleets-custodians.md)). The machine
issues its certificate itself, under the signing key that the operator's policy names
for it. The operator, whose key the policy is signed under, is an `owner` on no list.

| Route | Who | What |
| - | - | - |
| `POST /v1/console/join` | any key | redeems a pass's single-use code |
| `POST /v1/console/fleet` | every person listed; another server that is listed gets a 403 | what the machine knows of the fleet, over the asker's number, signed under its key: `vault-genome/fleet-view/v1` |
| `PUT /v1/console/stop` | the operator | a stop list signed under the operator key; 403 `not_the_holder` from anybody else. A stop takes effect first and is recorded after; a lift is recorded first. The list in force, brought again, is a 200 |
| `GET /v1/console/people`, `POST /v1/console/invites`, `POST /v1/console/people/remove` | `owner` | who is let in; a new code; a person off the list |

| Answer | What it means, and what to do |
| - | - |
| 503 `fleet_untold`, to `fleet` | the machine cannot tell of the fleet now: an act may have its log. Ask again |
| `not_recorded`, to `stop`, and in the `stop` of the view | why the audit log has not taken the stop yet. The stop is in force, and the note goes once the record has it |
| 500 `list_not_written`, to `stop` | the list is in force, and its file could not be written. Mend the disk, and bring the list again |
| 500 `stop_not_kept`, to `stop` | the stop is in force, and neither the log nor a note beside it has it: it ends with this run of the custodian, or stands by its file alone, and the message says which. The custodian goes on trying. Bring the list again to see whether it is kept |
