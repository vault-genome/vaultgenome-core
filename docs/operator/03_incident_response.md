# Incident response

What the Vault operator does when a job is refused, when an audit log does not
hold, and when somebody may have been at the machine. Find the line you see in
the [triage table](triage_table.md) first; it leads here.

## 0. Never do these

1. Never restart the Vault to clear an error. A restart can pass over a sign of
   tampering.
2. Never sign a release decision by hand. No command does it.
3. Never repair the audit log. A break in it is the signal, and a repair
   destroys the signal. No command does it.
4. Never take out a check to let a session through. The fault stays, and nobody
   sees it.

## What the record shows

| What happened | On the audit log | What comes of it |
| - | - | - |
| An answer did not pass validation | `INCIDENT_DETECTED` (`validation_hard_fail`), `SESSION_INVALIDATED`, `INCIDENT_TERMINATED` | the job is `failed` and `incident_terminated`, with the finding and the signed refusal |
| A worker's output is no answer, or the wire failed its integrity check | `INCIDENT_DETECTED` (`return_path_failure`, with the stage and the code), `SESSION_INVALIDATED` | the job is `failed` |
| A job could not reach its decision for another reason | `SESSION_INVALIDATED`, with the stage and the code | the job is `failed` |
| The operator's stop | `TRUST_EVALUATED` with `deny`, and `SESSION_INVALIDATED` where there was a session | the job is refused at trust; this is no incident |
| A key release was refused | `KEY_RELEASE_DENIED` | no key leaves ([06](06_cross_cloud_restore.md), "When a release is refused") |

`INCIDENT_DETECTED` has the scenario, the severity (`error`), the session, the
manifest, the code and its cause. `INCIDENT_TERMINATED` names it and says
whether the session was invalidated. Where a failed validation left the first
and not the second, the log stopped taking records: go to §3.

## 1. Attestation failure

The evidence of a chip does not verify, or it is too old. With real hardware
this can be a compromise or a wrong setting. With the simulated TEE it is almost
always a bug, a wrong pin or a clock.

| Where | What you see |
| - | - |
| Between `sagvd` and a worker | `sagvd return-path handshake failed`, `sagvd_handshake_failures_total{phase="handshake"}`. No session opens, and no job is given out |
| A destination of a key release | the refusal `integrity`, and `KEY_RELEASE_DENIED` ([06](06_cross_cloud_restore.md)) |
| Failover | the word of a sentinel, a custodian or a fleet's server is not taken ([07](07_failover.md)) |
| A gate job | the finding `op.attestation_valid` or `op.attestation_ttl` (§2) |

1. Compare the pins: `sagvd identity` with the `tee.peer` files of the workers,
   `acp-bootstrap identity` with the verifier registry and the allow-list of
   `sagvd`.
2. Go through [01](01_preflight.md), §4, before you try again.
3. If the second try fails as well, call the administrator. Make no third on
   that host without a review from outside.

## 2. Validation failure

The answer is not released. `GET /v1/jobs/{id}` shows the findings, and
`INCIDENT_DETECTED` in the audit log names the first. The operational checks (`op.`)
come first; where one fails, the semantic and the behavioral check are skipped.

| Finding | What it means | What to do |
| - | - | - |
| `op.session_valid` | the session is not active, has expired, is not the manifest's, or its signature fails | submit the job again; do not use the old session |
| `op.manifest_integrity` | the manifest changed after it was signed, or names the wrong key | do not issue it again: something altered it, so open an incident |
| `op.policy_alignment` | the policy version changed during the session | if you changed it, submit the job again; if nobody did, this is an incident |
| `op.tamper_absent` | tampering was reported for the session | critical: go to §4 |
| `op.attestation_valid`, `op.attestation_ttl` | the trust decision does not stand | go to §1 |
| `sem.top1_disagreement` | on a test question the restored model's first choice is not the sealed one | the model that came back is not the one that was sealed: the row `gate_failed` of the [triage table](triage_table.md) says where to look |
| `reconstruction_door_failed`, `reconstruction_no_door_opened` | its answers pass no door of the genome's gate; there is a finding for each door that was tried | the same |

## 3. The audit log cannot be written

Every decision is on the record before it takes effect, so without a log nothing
is decided:

| What you see | What has stopped |
| - | - |
| 503 `audit_unavailable` | the submission is not admitted; a job under way is ended |
| `sagvd audit segment rotation failed` | every append, until the daemon is started again |
| `crosscloud-restore` stops | no key leaves |
| `the stored audit log does not verify; refusing to extend it` | every key release, and the start of the daemon. A daemon that already runs does not verify its log again |

1. Check the disk and the files: `audit.log_path` and `audit.archive_dir` of the
   daemon, `crosscloud.audit_log_path` of the key releases.
2. Verify the log, and compare its tip with the last one that you kept
   ([04](04_observability.md), §2.1 and §2.2).
3. Release nothing until it verifies and matches. If it does not verify, follow
   scenario 6 of [disaster recovery](runbooks/disaster_recovery.md) and call the
   administrator.

## 4. Signs of tampering

A sensor outside reports it, an audit log fails its verification, or its tip is
not the one you kept. The program does not act on this by itself.

1. Do not restart the Vault.
2. Copy to a medium outside: both audit logs, the daemon's with its closed
   segments, and the output of `acpctl audit verify … --json` for each. Sign the
   copy with a key that is not the Vault's.
3. Stop the key releases and the gate jobs. Sign a list that stops everything:

   ```bash
   acpctl stop issue --key operator.seed --kid operator-1 --serial 12 --all \
     --reason "suspected tampering" --out stop.json
   ```

   Its serial is above every earlier one. Put it at both places:

   | Setting | What it stops |
   | - | - |
   | `crosscloud.operator_stop.list_path` | every later `crosscloud-restore`, and every move of `sagvd failover` |
   | `operator_stop.list_path` | the daemon's gate jobs. It is read again before a job is admitted, before a disclosure and before a release |

   A daemon without `operator_stop` in its configuration goes by no list, so
   stop the daemon (`acpctl provision` writes the setting only with
   `--console-listen`). On a server with a console, whoever holds its emergency
   stop presses it there in place of the second list. That also stops a move of
   its model ([10](10_console.md)).
4. Take the Vault off the network and end the process. On SIGTERM `sagvd` ends
   its work and wipes the keys in its memory.
5. Call the administrator, and begin a review from outside.

## 5. An unusual pattern of access

A system outside reports odd times, volumes or hours. No program here recognizes
this. Treat it as §4: a needless call costs less than a recovery that is
compromised. Write down the pattern.

## 6. After any incident

1. The audit logs and the JSON reports of the commands are the record. Keep
   them, and no informal notes in their place.
2. Write a review. Where a change had weakened one of the
   [product's rules](../doctrine/README.md), the review names the rule, and
   either restores it or changes it by a [decision record](../adr/README.md).
3. Add the check that would have found the incident sooner to your preflight
   list.
4. Release no key and submit no work until [the preflight](01_preflight.md)
   passes.
