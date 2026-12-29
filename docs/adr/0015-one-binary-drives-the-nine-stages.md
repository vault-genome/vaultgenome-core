# ADR 0015 — One binary drives the nine stages

**Status:** Accepted, 2026-09-16. Amended by ADR 0010
([the operator's stop, and refusals on the record](0010-operator-stop-and-recorded-refusals.md)):
the stop is asked again before the disclosures and before a release. Extended by
ADR 0026 ([the job queue on disk](0026-the-job-queue-on-disk.md)).

## Context

A governed reconstruction has nine stages, and each is a decision of the
authority: who may ask, whom to trust, what to disclose, whether the answer is
the model. The decisions mean something only when the program an operator runs
takes them, in this order, and none can be passed over.

## Decision

`sagvd` takes every gate job through the nine stages. Every decision stands on
the audit log before it takes effect, and every artifact of the authority is
signed with its key. `orchestration.Authority`, one in a process, and
`orchestration.Flow`, one for a request, drive the state machine of
[`internal/vault/orchestration`](../../internal/vault/orchestration/flow.go).

| Stage | What decides | On the record |
| --- | --- | --- |
| 1 Recovery request | intake: the request is well formed, and its `request_id` was not admitted before (409) | `REQUEST_RECEIVED` |
| 2 Trust admission | the operator's stop list, the policy profile, and the peer whose Evidence verified; a signed `AttestationResult` | `TRUST_EVALUATED`, allow or deny |
| 3 Trusted session | a signed `SessionObject`, pinned to the policy version, for the job's deadline and a grace | `SESSION_ISSUED` |
| 4 Staged disclosure | the bundle is opened again, and each component of its model side is sealed to the worker's key and signed | `DISCLOSURE_AUTHORIZED`, one a component |
| 5 Delegated compute | a signed `ReconstructionJobManifest`: the disclosures, the size of the answer, the deadline | `MANIFEST_ISSUED` |
| 6 Return Path | an answer bound to the manifest, within its size, signed by a registered worker | `CANDIDATE_RECEIVED` |
| 7 Validation | operational: six checks of the job's own artifacts; semantic: the top token agrees at every reference position; behavioral: the gate's ladder. Without a verdict on each of the last two there is no validation | `VALIDATION_STARTED`, three `VALIDATION_DIMENSION_EVALUATED` (one when an operational check failed), the findings, `VALIDATION_COMPLETED` |
| 8 Release decision | a signed `ReleaseDecision` that names its event | `RELEASE_DECIDED` |
| 9 Audit | the tip of the chain seals the flow; a failed validation closes the session as an incident | after a failed validation: `INCIDENT_DETECTED`, `SESSION_INVALIDATED`, `INCIDENT_TERMINATED` |

A denial at stage 2 goes straight to stage 8 and ends in a signed refusal
without a session. A flow that cannot reach its decision is aborted on the
record: its session is invalidated, and a failure of integrity is recorded as an
incident. A log that cannot take a record stops the stage, and nothing changes.

Four rules hold across the stages:

- The operator's stop list (`operator_stop`) is read again at every admission,
  before the disclosures and before an answer is released. A stop-all denies
  every job, and a revoked measurement that worker. A stopped job ends as a
  trust deny.
- A session is pinned to the policy version
  `gate-policy/v1;atol=…;rtol=…;outliers=…`. A tolerance changed under a live
  session fails the check `op.policy_alignment`.
- A worker whose Evidence is older than `runtime.evidence_max_age_seconds`, five
  minutes by default, gets no job until it attests again. The job keeps its
  place in the queue.
- The worker's answer is shown only under a decision with `release: true`.

`POST /v1/jobs` may name the request: `request_id`, `policy_profile`,
`requester_identity`, `contour`. `GET /v1/jobs/{id}` shows every transition, the
signed artifacts and the digests of the disclosures. They verify under the keys
that `sagvd identity` prints.

## Consequences

- Nothing is sealed before a worker is admitted. The genome is opened at
  submission to check it and to keep its references, cleared, and opened again
  for the session. A bundle that changed in between is refused,
  `genome_changed`.
- A refusal is a decision: signed, on the record, and counted by
  `sagvd_release_decisions_total{decision}`.
- Measured on SEV-SNP: one job through nine stages, with every decision on a
  verified log ([C13](../../VERIFIABLE-CLAIMS.md#c13)).

## Alternatives

- **The flow in a demonstration program.** The daemon is the authority.
- **The daemon's own events, with the missing kinds added.** It would have
  sessions that nobody issued and decisions that nobody took.
- **Sealing at submission.** A disclosure is sealed under its session, and there
  is none yet.
- **A made-up session ID in a denial.** It would name a session that never was.
- **Equality of bytes as the semantic check.** A model restored on other
  hardware would always fail it.
