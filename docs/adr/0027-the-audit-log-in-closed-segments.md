# ADR 0027 — The audit log in closed segments

**Status:** Accepted, 2026-10-16; amended 2026-12-26 (decision 2). Extends
ADR 0014
([the Return Path on the record and on hardware](0014-return-path-on-the-record-and-on-hardware.md))
and ADR 0026 ([the job queue on disk](0026-the-job-queue-on-disk.md)).

## Context

Each job writes 34 to 37 KB to the audit log and 14 to 16 KB to the store of
jobs: about 2.8 GB a day at 40 jobs a minute. A bbolt file never shrinks, and
the daemon verifies the log at every start. The two files are different records.
The log holds every decision, signed and linked, and such records are kept for
years: 23 NYCRR 500.06(b) sets five for material financial transactions and
three for cybersecurity events, and NIST SP 800-53 (AU-11) leaves the period to
the organization. The view of a finished job is an answer kept at hand; the
decision behind it is in the log. So the period is the operator's to choose. The
product owes them a log that is cheap to keep, that can leave the host without a
gap in its proof, and that the product never destroys.

## Decision

1. **The log is written in segments, and a closed segment is a file of its
   own.** The live file at `audit.log_path` holds the newest segment.

   | Setting | What it does | Unset | From `acpctl provision` |
   | --- | --- | --- | --- |
   | `audit.segment_events` | closes the segment at so many events, 2 at least | never by count | 100,000, about 220 MB |
   | `audit.segment_max_age_seconds` | closes it when its first event is older, checked at each append | never by age | a day |
   | `audit.archive_dir` | takes the closed segments; on the live file's filesystem, because a segment is renamed | `archive` beside the live file | unset |
   | `queue.retain_finished_seconds` | how long the store of jobs keeps a finished job | forever | thirty days |

   A closed file is named `<name>.<first>-<last><ext>`, by the indices of its
   first and last events, ten digits each. A fresh file takes its place and says
   where it starts: its first index, the hash before it, the archive. Its first
   event links to the archive's last as it would inside one file.
2. **A closing is on the record.** The first event of every later segment is
   `AUDIT_SEGMENT_CLOSED`: the archive's name, its first and last index, its
   tip, its length and its SHA-256. A reader of the live file alone knows which
   file it continues and what that file must hash to. The event also has
   `operator_stop`, the newest of the operator's stop lists that the closed
   segments name (ADR 0010), and `unread`, a segment that could not be read for
   it. Nothing writes to an archive.
3. **The product deletes no audit event.** The operator moves the closed
   segments to where their policy keeps them, and removes the copy on the host
   when they choose. The hash of each stays on the chain.
4. **A closing survives a crash at any step.** The file is closed, then moved; a
   fresh one is made; the closing is recorded. A crash before the move leaves
   the live file as it was. After the move, the daemon makes the live file from
   the newest archive when it starts, and records the closing before anything
   else. Without that archive it refuses to start: the closing would be a
   decision off the record. A segment that is due and cannot be moved stays
   live, and each append tries again. If the move is done and the rest fails,
   the log takes no event until the daemon is started again.
5. **Verification walks the segments as one chain.** At start the daemon
   verifies the live segment, from the hash it continues. `acpctl audit verify`
   takes the archives of `--archive-dir` in order, then the live file. Each has
   to start where the one before it ended, every link and signature has to hold,
   and every archive has to have the length and the hash that its closing names.
   The oldest has to start at genesis, or `--from-tip` has to name the hash it
   continues from, which the operator noted when they moved the segments before
   it. A gap, a changed archive or a broken link is exit 4.
   `acpctl audit query`, `acpctl status` and `acpctl lineage` read the same
   files.
6. **Finished jobs expire.** A job that finished longer ago than
   `queue.retain_finished_seconds` is deleted from the store of jobs, record and
   view, in batches of at most ten thousand and at most once a minute. `GET`
   answers 404 for it, and `acpctl audit query` finds the decision by the
   request ID that the submission returned (`--request`). A job queued or
   running is never deleted.
7. **`acpctl provision` writes a bounded deployment**, with the values of its
   column.

## Consequences

- The host needs disk for one live segment, the archives not yet moved and the
  views of the window. At 40 jobs a minute and the provisioned values that is a
  segment every 2.6 hours, 2 GB of archives a day, and 0.8 to 0.9 GB of views
  for each day of the window. The store's file does not shrink; `bbolt compact`
  gives space back offline.
- A start verifies one segment at most. `acpctl audit verify` takes as long as
  the history, in constant memory.
- The cross-cloud log, `crosscloud.audit_log_path`, has no segments: it does not
  grow with the jobs.
- A log whose end was cut off still verifies. Compare its tip with one recorded
  elsewhere ([known limits](../../KNOWN_ISSUES.md#load)).
- Measured under load: five closings in an hour, and the six files verify as one
  chain ([C38](../../VERIFIABLE-CLAIMS.md#c38)).

## Alternatives

- **Old events deleted from one file.** The file would not shrink, and the chain
  would have a hole.
- **Another program that archives.** One process holds a bbolt file at a time,
  and that is the daemon.
- **A second sink written in parallel, such as syslog.** Two records of one
  decision; a copy of a closed segment has its hash on the chain.
- **Segments by default.** They free no space, and would change the files under
  an upgraded daemon.
- **A mark for each expired job, so that `GET` says "expired".** It would be a
  record kept forever.
