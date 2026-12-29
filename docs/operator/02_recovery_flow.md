# Recovery flow: the nine stages

What `sagvd` does with a gate job, stage by stage: what each stage checks, and
what it leaves on the record.

`POST /v1/jobs` starts the flow. `GET /v1/jobs/{id}` shows its state, its stages
and its signed artifacts ([the API](../reference/api.md)), and
`acpctl audit query --request <request_id>` prints its record. Every step is on
the audit log of the Return Path before it takes effect
([ADR 0014](../adr/0014-return-path-on-the-record-and-on-hardware.md),
[ADR 0015](../adr/0015-one-binary-drives-the-nine-stages.md)).

| Stage | State | What moves it on | Audit events |
| - | - | - | - |
| [1. Request](#stage-1-request) | `request` | `request.validated` | `REQUEST_RECEIVED` |
| [2. Trust](#stage-2-trust) | `trust` | `attestation.allow`; `attestation.deny`, to `release` | `TRUST_EVALUATED` |
| [3. Session](#stage-3-session) | `session` | `session.issued` | `SESSION_ISSUED` |
| [4. Disclosure](#stage-4-disclosure) | `disclosure` | `manifest.dispatched`; `attestation.deny`, to `release` | one `DISCLOSURE_AUTHORIZED` for each part, then `MANIFEST_ISSUED` |
| [5. Compute](#stage-5-compute) | `external_compute` | `candidate.received` | |
| [6. Return](#stage-6-return) | `return` | `return.accepted` | `CANDIDATE_RECEIVED` |
| [7. Validation](#stage-7-validation) | `validation` | `validation.completed`, whatever the verdict | `VALIDATION_STARTED`, `VALIDATION_DIMENSION_EVALUATED`, `VALIDATION_FINDING`, `VALIDATION_COMPLETED` |
| [8. Release decision](#stage-8-release-decision) | `release` | `decision.signed` | `RELEASE_DECIDED` |
| [9. Audit](#stage-9-audit) | `audit` | `audit.sealed.release_true`, to `release_authorized`; `audit.sealed.release_false`, to `incident_terminated` | after a refusal by validation `INCIDENT_DETECTED`, `SESSION_INVALIDATED`, `INCIDENT_TERMINATED` |

A flow begins as `unstarted` and takes `request.received`. From each of the nine
states `incident.detected` leads to `incident_terminated`
([03](03_incident_response.md)). Any other transition is refused
(`internal/vault/orchestration/state.go`). `sagvd crosscloud-restore` is no part
of this flow: it runs on its own ([06](06_cross_cloud_restore.md)).

## Stage 1. Request

`sagvd` makes the request from `POST /v1/jobs`, with a `request_id` of its own
when none is given. `request_id`, `genome_id`, `policy_profile`,
`requester_identity` and `created_at` must be set, and the schema version
supported. A `request_id` that the running daemon admitted in the last 24 hours
is refused, as long as it is among the last 4,096. The event is on the record
before the job is queued. Every later event names the request or its session, and
`acpctl audit query --request` prints them all.

## Stage 2. Trust

When a worker that has proved its pinned TEE is ready, `sagvd` signs an
attestation result, `allow` or `deny`. It asks:

- the operator's stop list: a stop of everything denies every request, a revoked
  measurement denies that worker
- the policy profile that the request names
- the worker's evidence, which is made anew first when it is older than
  `runtime.evidence_max_age_seconds`

The stop list is asked again before the disclosures of stage 4 and before an
answer is released at stage 8. Where it stops the job then, a second
`TRUST_EVALUATED` with the outcome `deny` says so, the session is invalidated,
and the decision is a refusal at trust.

`deny` leads to a release decision without a session, and no part of a genome is
given.

## Stage 3. Session

The signed session names the request, the genome and the policy version in
force, and lives as long as the job's deadline and 30 seconds more. Every later
message carries its ID and fails validation without it.

## Stage 4. Disclosure

`sagvd` opens the genome and discloses its parts in order. One message carries
one part, its index and a sealed payload, bound to the session, the part, the
index, the policy version and the recipient's key ID. The event is on the record
before the message leaves. Where it cannot be written, the disclosure ends and
nothing leaves. The clear text is wiped on every path.

## Stage 5. Compute

The signed manifest names the session, the genome, the policy version, the
disclosures, the output that is expected and the deadline. `acp-compute` opens
the sealed parts with the session sealing key and checks each against the job's
description. It hands the genome's description, adapter and prompts to the
`vg_genome` door on stdin, and returns the restored model's logits at the
reference tokens in a frame that it signs
([ADR 0013](../adr/0013-worker-restores-the-genome.md)).

A worker executes and decides nothing. It cannot authorize a release, asks for
no further part, and keeps or forwards no clear text.

## Stage 6. Return

The Return Path belongs to `sagvd`, and the worker calls it. `sagvd` checks the
frame's signature against its registry of workers, the size against the
manifest, and that the answer is of this session and this manifest.
`CANDIDATE_RECEIVED` is on the record before the answer is judged. The job shows
the answer (`result`) once it is released.

## Stage 7. Validation

Six operational checks run, all of them each time. One that fails blocks the
release.

| Check | Holds when |
| - | - |
| `op.attestation_valid` | the attestation says `allow` and its signature verifies |
| `op.attestation_ttl` | its lifetime is positive and has not run out |
| `op.session_valid` | the session is `active`, has not expired, is the manifest's, and its signature verifies |
| `op.manifest_integrity` | the manifest's signature still verifies |
| `op.tamper_absent` | no tampering was reported for the session |
| `op.policy_alignment` | the session's policy version is the one in force |

When they pass, two more dimensions judge the worker's answer: the semantic one,
the same top-1 answer at every reference position, and the behavioral one, the
determinism ladder. When they fail, these two are skipped.

A release decision is reached from here, or by a refusal at trust (stages 2, 4
and 8), which releases nothing.

## Stage 8. Release decision

The decision has its ID, the session, the manifest, the validation result,
`release` (true or false), a reason (`validation_pass`, `validation_fail`,
`conditional_fail_requires_review` or `trust_denied`), the time, and the ID of
its `RELEASE_DECIDED` event. The event is written first, and then the decision
is signed with the authority's key.

## Stage 9. Audit

Each event is appended to a hash chain and signed under the audit key as its
step is taken, not later. [04](04_observability.md) lists every kind of event.

## When a session ends

A job that releases no answer has its session invalidated
(`SESSION_INVALIDATED`). Every other session runs out at its time. After the
last part, and after a refusal or an event that could not be written, the
disclosure is closed: a further part is refused with `issuer_finalized`.
