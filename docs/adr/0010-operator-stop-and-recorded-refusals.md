# ADR 0010: Operator Stop and Recorded Refusals

**Status:** Accepted — implemented (2026-09-14); amended by ADR 0042 (2026-11-22) and below (2026-12-26)
**Amended by:** ADR 0042, decision 8 — the list also removes custodians from the set of a failover policy: `removed_custodians`, each naming the policy (its serial and digest), a place in its set and the signing key ID of the machine there, in a list of schema `vault-genome/revocation/v2`. A list that removes no custodian is of schema `vault-genome/revocation/v1`, as below, byte for byte.
**Date:** 2026-09-14
**Authors:** Serhii Nikolaichuk (CEO), Rodion Sorokin (CTO)
**Builds on:** ADR 0006 (cross-cloud key release), ADR 0009 (per-handshake key delivery)

---

## Context

A continuity platform moves the keys that bring a model up somewhere else. The
same capability, pointed the wrong way, is how a model would spread itself. The
platform's position is that **the decision to move keys belongs to the people
operating it — never to the release host's automation and never to a workload**,
and that every such decision is on the record.

Before this ADR two pieces were missing:

1. **No stop.** The only brake was editing the release host's allow-list — a
   file on the very host that performs releases. Nothing let the humans
   responsible say "stop, everywhere, now" with authority the release host
   cannot fake.
2. **Refusals left no trace.** A refused release recorded the handshake (and,
   for a policy refusal, the verified attestation) and then simply ended. An
   auditor could not tell a refusal from a crash.

## Decision

### Operator stop list

The operator holds an Ed25519 key that never lives on the release host
(`acpctl stop keygen`). With it they sign a **stop list**:

```json
{
  "schema": "vault-genome/revocation/v1",
  "serial": 7,
  "issued_at": "2026-09-14T21:00:00Z",
  "stop_all": false,
  "revoked_measurements": { "gcp-sev-snp": ["<96 hex>"] },
  "reason": "host decommissioned",
  "signing_key_id": "operator-1",
  "signature": "<Ed25519 over the canonical JSON without the signature>"
}
```

`stop_all` refuses every release; `revoked_measurements` refuses releases to
those destinations. The release host pins only the operator's public key
(`crosscloud.operator_stop`) and applies the list, in front of the allow-list, to
every release.

- **Required.** Cross-cloud release does not run without a list that verifies
  under the pinned key and ID — missing, edited, or otherwise signed lists all
  stop it.
- **No rollback.** Every release decision records the list serial it was made
  under (the policy version reads `<allow-list version>;revocation=<serial>`)
  in the signed audit log. A list older than the newest serial on record is
  refused before anything happens, so an earlier list cannot be put back to
  undo a stop; lifting a stop takes a newer list signed by the operator.
  (What the log has to say for that has grown since: see the amendment.)
- **Fail closed, not fail open.** A list that cannot be read or verified is not
  treated as "no stop"; it is treated as no permission.

### Recorded refusals

A new audit kind, `KEY_RELEASE_DENIED` (`audit_event` schema v4 → v5; struct
shape unchanged), is appended before a refusal is returned — whether the
destination could not prove its TEE or its key (stage `attestation`) or the
operator's policy refused it (stage `policy`, which includes the stop list).
Every flow that reaches a decision now ends with exactly one of
`KEY_RELEASE_AUTHORIZED` or `KEY_RELEASE_DENIED`. A refusal that cannot be
recorded is still a refusal; the error then says both.

## Consequences

- The humans holding the operator key can halt all key movement with one signed
  file, and the halt survives anything short of that key: editing the list, a
  different key, or restoring an older list are all refused.
- The audit log answers "what was decided, under which operator list, and why"
  for releases and refusals alike, and it is the anti-rollback memory — no
  separate state file to reset.
- The destination (`acp-bootstrap`) does not read the list; it only ever
  receives keys the source released. Because every release goes through the
  source and the source enforces the list, the stop is complete for keys this
  platform moves; a compromised source host is outside what a list can stop and
  is why the operator key and the audit log live elsewhere.
- Proven: `internal/vault/revocation` (signing, tamper, other key, other ID,
  malformed lists, gate order, rollback), `cmd/sagvd` (a stop gates a
  destination the allow-list admits; missing/edited/foreign lists refused;
  rollback refused after a decision was recorded), `cmd/acpctl` (keygen, issue,
  verify, tamper exit code), and live in `test/integration/crosscloud_test.go`:
  release → operator stop → refusal on record → stop lifted by a newer list →
  release → the old stop list put back is refused; and a single revoked
  destination refused while nothing else is.

## Amendment (2026-12-26): the log remembers the newest list whole

The rule against a rollback was made for a release command, which opens its
audit log at every run and holds the list to it. What came later did not keep
to it.

- The daemon of a server with a console (ADR 0039) read the list's file at
  every admission and at every move of a model, and held it to nothing. The file
  from before a stop, put back in its place, undid the stop at once, and one put
  back while the daemon was down undid it at the next start.
- A daemon without one (ADR 0015) and a custodian (ADR 0042) held the file to
  what they had read since they started. Started again, the daemon asked its log
  nothing, and the custodian asked it for the releases decided alone: a decision
  declined under the stop, a custodian the list removed, and a list that a person
  had put in force at its console (ADR 0046) it did not see there.
- The operator's key file gone was a stop that nobody holds, and nothing was
  refused for it; the next owner to join would have been given the stop. The key
  in it was the holder's, whatever key it was: put in its place together with a
  list signed by it, another one lifted a stop.
- A list that was on the record, and that the disk then did not take, was not in
  force, and could not be brought again: its number was not newer than its own.
- A list names no server, and a person signs for all of theirs with one key. One
  signed for another of their servers was taken here where its number was higher,
  from the file or from any owner's hands: the end of a drill on one server
  lifted the stop on the other.
- The list was asked once, when a job was admitted or a move began. After a stop
  a job that had been admitted went on to its disclosures and its answer, and a
  model's key still left for the new server. A move asked only whether everything
  is stopped: it took a model to a machine whose measurement the list revokes.

Whoever could write one file on the host, and sign nothing, had a way round a
stop, and some of these ways took no more than time. The rule is one for the
whole host now.

1. **One reader.** Whatever on a host asks for the list (the gate at every job,
   a move of a model, a custodian's keepers, its words and its releases, the
   consoles) asks one reader. It reads the file anew each time, with the
   operator's key, and holds it to the newest list the host went by: the one its
   audit log names, and any newer one that it has read since it started. Where the
   key or the list cannot be read, nothing is released.
2. **What the log says.** A release decided, a gate job admitted or refused, its
   answer released or refused, a custodian's decision declined or closed under
   the stop, a custodian that the operator removed, or no longer removes, and
   whatever a person does at a console name the list by its serial and its digest
   (`stop_serial`, `stop_sha256`: what `acpctl stop verify` prints), and say who
   signed it: the name it is signed under and the SHA-256 of the key it was
   verified with (`stop_key_id`, `stop_key_sha256`). The record of a list that a
   person put in force at a console (`CONSOLE_ACTION`) has it whole, as the
   operator signed it, the digest of the file whose place it took, and the key of
   whoever put it in force, whose key signs it. The record that opens a new
   segment of the log (`AUDIT_SEGMENT_CLOSED`, ADR 0027) has the newest of those
   before it, since a daemon opens the live segment alone. A test (`test/doctrine`)
   finds every payload that names a list and fails where the reader does not know
   it, or where the payload does not say who signed.
3. **What is in force.** The file, where its list is the newest known, or a
   newer one. Where the file is the very one whose place the newest list took,
   or there was none and there is none, the newest is in force from the record:
   the host was cut off between the record and the file, or the file was put
   back, and the daemon's log says that it is not in its place. Any other older
   list is refused, and so is another list of the newest one's serial: nothing is
   released (`rollback refused`). A host does not choose between two lists of
   the operator's in silence, whatever each of them stops.
4. **The next list.** A person's console signs it over the newest one, which goes
   back into its place first. It is taken from the person whose key signs the
   lists, and from nobody else. Over a list that nobody there can read none is
   taken, unless the record has the newest whole. Where the file holds a list
   under the key ID alone that is refused as another server's (point 6), its holder
   is shown it, and signs the next one over it.
5. **The record before the file.** A list is on the record, in force, and then
   in its file. (A stop at a custodian's console is in force first and noted
   beside, ADR 0046, decision 6.) A disk that takes no file does not take a stop
   back: this run goes by the list, and the next one by the record of it. A newer
   list that was put in its place by hand meanwhile is not written over. A stop at
   a custodian's console that its log lacks yet is told of as that, and one that
   neither the log nor the note beside it took is answered as not kept. One that
   is in force there by its file alone, as after somebody put it in its place by
   hand, the custodian puts on its log by itself, as found there
   (`found_in_place`): at a start before its console answers anybody, and later
   at its next look, a second after the last.
6. **A list is one server's.** The lists of a server with a console have a name of
   their own: the configured key ID, `@`, and the SHA-256 of the certificate that
   its passes pin. One signed under that name is taken however it comes. One under
   the key ID alone, as v0.15.0 signed them, can be another server's. It is taken
   from its holder's hands at the console, where the record names that very list,
   and where the record names none yet. A custodian, and a host without a console,
   go by the key ID as it is configured: hosts that have one key ID go by one
   sequence of lists.
7. **The holder is on the record as well.** A server gives its stop to the first
   owner who joins, and the record of that has their key and the name their lists
   go by. After it every record that names a list says whose it is, and on every
   host: at a custodian and in a release command's log, too. The record knows one
   name and its key at a time: those of whoever signed last, or was given the stop
   last. A list under that name is taken under that key and under no other: another
   key in the key file's place reads no list, and nothing is released. A server with a
   console puts a key file that is gone back where it knows the key whole: from the
   record of who was given the stop, or put a list in force, or from a list that it
   has read in this run. Where the disk does not take the file nothing is released
   until it does. Where the record does not have the key either, and the people list
   has an owner, somebody was given the stop and the server cannot tell who: it gives
   it to nobody else. So nobody comes to hold the stop but the person the server gave
   it to, and nobody loses it with a file.
8. **Another holder takes another name.** The new one's key is put in the key
   file's place under a key ID that is not the old one
   (`docs/operator/10_console.md`; for a custodian and a host without a console
   `docs/operator/06_cross_cloud_restore.md`). A list under a name that no record
   knows is held to the configured key alone, as the first one of a host is. Until
   the new one has signed, the old name is the old key's and no other's.
9. **Nothing goes out after a stop.** Whoever gives something out asks for the
   list at that moment, and no list comes into force before the release is on the
   record: in a host's log no release stands after a stop that was in force
   before it. Whoever has to wait first, for a lock or for its log, asks after it
   has waited.
   - A gate job is asked about again before its disclosures and before its answer
     is released. One that is stopped there ends as one that trust refused, with
     the list on the record, and not as an incident.
   - A model's key is asked about when the new server takes it, by the stop and by
     what that server's chip has shown. A stop ends the move, and at the new
     server the arrival of the file (ADR 0039).
   - A custodian asks before each step of another's replacement, before it gives
     anything it has dealt, and with its log open before it destroys a key (ADR
     0042, decisions 8 to 10). It asks before it decides a move, and again when it
     has waited for a server to be chosen, or to give a share up (ADR 0045,
     decision 7).

What it does not do:

- A list that somebody copies to `list_path` is on the record from the first
  decision, admission or act at a console under it. Until then a host that is
  started again knows neither it nor whose it is, and goes by the key and the list
  that are in their places. So does a host whose log names no list yet. (A
  custodian with a console puts a stop that it finds there on its log by itself:
  point 5.)
- A release of v0.15.0 or before recorded the serial alone. A host that was
  upgraded takes another list of that serial, and one of a higher under another
  key, until something is recorded under a list once more: the first release, job
  or act is enough.
- Whoever may write the configuration names the key ID, the files of the key and
  the list, and the log itself. The record says nothing against that.
- What was released before a stop is not taken back, and may still be on its way.
  A job's worker may get its disclosures; its answer is not released. A model's
  key may reach the new server: whoever ordered the move is told so
  (`key_on_its_way`), and that server has a stop of its own.
- Each log remembers what is on it. A release command that is run beside a
  daemon with a console reads the same file, takes the lists of that server's own
  name as well where its configuration is the server's, and holds them to its own
  cross-cloud log. It has that name from the console's certificate together with
  its key, for the certificate alone is what everybody is shown; where either is
  not there it releases nothing.
- Whoever puts back the log and the list together makes the host forget. A
  person's console, which verifies the journal, says then that records are
  missing from it (ADR 0039); nothing on that host can.
- The segments that a daemon of v0.15.0 or before closed do not say which list
  was the newest. At a start they are read back to the first that names one. One
  that cannot be read then is told of in the daemon's log, and is asked for again
  at each start until it is read: the closings after it name it (`unread`). As
  long as it is not, a server that knows of no list says so to whoever checks it
  (`log_unread`), and a person's console signs no first list there by itself (ADR
  0039).

Held by `internal/vault/revocation` (`TestNewest_…`, `TestNamed_…`,
`TestHolder_…`), `internal/vault/kms` and `internal/vault/orchestration`
(`TestFlow_AStop…`), `internal/vault/failover`
(`TestReplacing_NothingGoesOnUnderTheOperatorsStop`, `TestReplacing_WhatWaits…`,
`TestKeeper_AStopWhile…`),
`cmd/sagvd` (`TestOperatorStop_…`, `TestDaemonStop_…`, `TestConsoleStop…`,
`TestConsoleMove_AStop…`, `TestDaemon_AStopInTheMiddleOfAJob`,
`TestCustodianConsole_AnOlderListPutBackUndoesNothing`,
`TestCustodianConsole_TakesUpTheStopsLeftUnrecorded`,
`TestCrossCloudRestoreCmd_NobodyLiftsTheStopBesideAConsole`,
`TestReturnPathAudit_AClosing…`) and `cmd/vgconsole`
(`TestTheStopOutlivesItsFile`: a person's page against the real daemon). In
v0.15.0 the server's console was open in all of the ways above that are not a
custodian's. A daemon without a console could be started again on an older list,
and asked for the list once for each job, in every release since v0.2.0. A
custodian could be started again on an older one in v0.15.0 where its log named
the newer one in no release of a key. The custodians' console is in no release
before this one.
