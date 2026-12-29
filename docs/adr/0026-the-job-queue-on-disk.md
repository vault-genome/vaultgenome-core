# ADR 0026 — The job queue on disk

**Status:** Accepted, 2026-10-15; amended 2026-12-26 (decision 6). Extends
ADR 0014
([the Return Path on the record and on hardware](0014-return-path-on-the-record-and-on-hardware.md))
and ADR 0015
([one binary drives the nine stages](0015-one-binary-drives-the-nine-stages.md)).
Extended by ADR 0027
([the audit log in closed segments](0027-the-audit-log-in-closed-segments.md)):
finished jobs expire.

## Context

A restart of the authority is routine: an upgrade, a crash, a lost host. A job
that it has accepted has to survive the restart, without an operator who notices
the loss and submits the job again. The audit log is on disk and holds every
decision. It does not hold what was accepted and is not decided yet.

## Decision

1. **A store of jobs stands beside the audit log.** `queue.path` names a bbolt
   file of the daemon's own ([`jobstore`](../../internal/vault/jobstore)). For
   every job it holds the request as it was accepted, with its request ID, the
   deadline, the time of the first acceptance, the status and the number of
   admissions. Each change of status is written. A finished job leaves memory
   once the store has its view, and `GET /v1/jobs/{id}` reads the view from
   disk.
2. **At start, what was unfinished is admitted again**, the oldest first, before
   the API serves and before any job is dispatched. The submission runs again
   under the same job ID and request ID, as one more attempt: the genome is
   inspected and the request admitted at intake anew. `REQUEST_RECEIVED` stands
   on the record again, with a `resumed` field that names the attempt and the
   reason. A gate job can run twice without harm, and each dispatch signs its
   verdict once.
3. **What cannot be resumed fails, with the reason.** That is a record without
   its request; a request that admission refuses, for instance because the
   bundle or the key file is gone; and a job admitted
   `queue.max_resume_attempts` times, 3 by default, that never finished: a job
   that crashes the authority must not crash it forever.
   `sagvd_jobs_resumed_total` and `sagvd_jobs_resume_failed_total` count the two
   outcomes.
4. **The store is a record, not the authority.** If a write to it fails, the
   daemon logs that, and the job goes on in memory. What is lost is durability,
   not the decision, whose record is the audit log. The store holds no plaintext
   of a genome and no key.
5. **Without `queue.path` the queue is in memory**, and a daemon that takes gate
   jobs says at start what that loses. The reference deployment, the compose
   deployment and `acpctl provision` set it. It cannot be the audit log's file.
6. **A bounded number of jobs waits:** `queue.max_waiting`, 1000 by default.
   Without a bound, whoever may submit could fill the authority's memory and
   disk. A submission takes its place before its genome is opened and before the
   request is on the record. One past the bound is answered 429 (`queue_full`),
   nothing of it is kept, and it may be made again. A job accepted before a
   restart is admitted again whatever the bound, and a job put back for the next
   worker keeps its place.

## Consequences

- A restart on the same host loses no accepted job.
  `TestLiveDaemons_JobsSurviveAHardKillOfTheAuthority` kills the authority in
  the middle of a job and starts it again: that job and the one behind it finish
  EXACT, a job finished before reads as it did, and the audit chain verifies
  across the crash.
- When the host is lost, the store has to be in the operator's copy beside the
  audit log and the genomes, taken as each job is accepted. The lost job then
  finishes on the new host by itself ([C28](../../VERIFIABLE-CLAIMS.md#c28)).
- A resumed request has one request ID and more than one `REQUEST_RECEIVED`: an
  auditor sees the restart.
- The authority's memory does not grow with the jobs it has served
  ([C34](../../VERIFIABLE-CLAIMS.md#c34)). The store does, until finished jobs
  expire (ADR 0027).

## Alternatives

- **The state of the nine stages on disk, to go on from the stage reached.** A
  worker attests for one session, and the session ends with the process: no job
  can go on past intake.
- **A queue in memory, and jobs submitted again.** It puts an operator into
  every restart.
- **A message broker.** It adds a dependency and a trust boundary for the queue
  of one authority.
