# ADR 0010 — The operator's stop, and refusals on the record

**Status:** Accepted, 2026-09-14. Amended by ADR 0042 ([The authority is a set of
custodians](0042-the-authority-is-a-set-of-custodians.md)), decision 8.

## Context

A continuity platform moves the keys that bring a model up somewhere else. Pointed
the wrong way, that is how a model would spread itself. The decision to move keys
therefore belongs to the people who operate the platform, never to the release
host's automation or to a workload. They need a stop that the release host cannot
fake: its own allow-list, a file on the host that performs the releases, is none.
And they need a record that tells a refusal from a crash.

## Decision

### The stop list

The operator signs a stop list (`acpctl stop issue`) with a key that never lives on
the release host (`acpctl stop keygen`):

```json
{
  "schema": "vault-genome/revocation/v1",
  "serial": 7,
  "issued_at": "<time, UTC>",
  "stop_all": false,
  "revoked_measurements": { "gcp-sev-snp": ["<96 hex>"] },
  "reason": "host decommissioned",
  "signing_key_id": "operator-1",
  "signature": "<signature over the canonical JSON without it>"
}
```

| Field | Meaning |
| --- | --- |
| `stop_all` | every release is refused |
| `revoked_measurements` | releases to those destinations are refused |
| `removed_custodians` | custodians taken out of a failover policy's set (ADR 0042, decision 8). A list with this field is of schema `vault-genome/revocation/v2` |
| `alg` | the signature suite; absent for Ed25519 |

A host pins the operator's public key and key ID (`crosscloud.operator_stop`; for
the daemon's gate jobs `operator_stop`) and applies the list in front of the
allow-list. A cross-cloud release needs a list that verifies: one that is missing,
edited or signed by another key is no permission.

### What a host goes by

1. **One reader.** Gate jobs, moves of a model, a custodian's steps and the consoles
   ask one reader. It reads the file anew each time and holds it to the newest list
   the host went by: the one its audit log names, or a newer one read since it
   started. Where the key or the list cannot be read, nothing is released.
2. **What the log says.** The record of a release, a gate job, its answer, a
   custodian's decision or removal, or an act at a console names its list by serial
   and digest (`stop_serial`, `stop_sha256`: what `acpctl stop verify` prints) and
   its signer (`stop_key_id`, `stop_key_sha256`). A release has the serial in
   `policy_version`; a removal has all four under `removal`, as `list_serial`,
   `list_sha256`, `list_key_id` and `list_key_sha256`. `CONSOLE_ACTION` holds a list put
   in force at a console whole, with the digest of the file it replaced.
   `AUDIT_SEGMENT_CLOSED` (ADR 0027) carries the newest list into the next segment.
3. **What is in force.**

   | The file holds | In force |
   | --- | --- |
   | the newest list known, or a newer one | that list |
   | the very list the newest one replaced, or nothing where there was nothing | the newest, from the record; the daemon's log says that it is not in its place |
   | any other older list, or another list of the newest one's serial | none: nothing is released (`rollback refused`) |

4. **The next list.** A console signs it over the newest one, which goes back into
   its place first. It is taken only from the person whose key signs the host's
   lists. None is taken over a list that the host cannot read, unless the record has
   the newest whole.
5. **The record before the file.** A list is on the record, then in force, then in
   its file; at a custodian's console it is in force first (ADR 0046, decision 6). A
   disk that takes no file takes no stop back: the host goes by the record.
6. **A list is one server's.** The lists of a server with a console go under a name
   of its own: the configured key ID, `@`, and the SHA-256 of the certificate its
   passes pin. One under the key ID alone, as v0.15.0 signed them, is taken in three
   cases: from its holder at the console, where the record names that very list, and
   where the record names none yet. Other hosts go by the key ID as configured, and
   those that share one go by one sequence of lists.
7. **The holder is on the record.** A server gives its stop to the first owner who
   joins and records their key; before that nothing is refused for it. A name's
   lists are taken under the key recorded for it: with another key in the key file's
   place nothing is released. A server with a console puts a missing key file back
   where it knows the key, and releases nothing until it is there. Where it cannot
   tell who holds the stop, it gives it to nobody else.
8. **Another holder takes another name.** Their key goes in the key file's place
   under a new key ID ([The console](../operator/10_console.md); on other hosts
   [Cross-cloud restore](../operator/06_cross_cloud_restore.md)). A list under a
   name that no record knows is held to the configured key alone.
9. **Nothing goes out after a stop.** Whoever gives something out asks for the list
   at that moment, after any wait, and no other list comes into force before the
   release is on the record.
   - A gate job is asked about at its admission, before its disclosures and before
     its answer. One stopped on the way ends as refused by trust, not as an
     incident.
   - A model's key is asked about when the new server takes it: by the stop, and by
     that server's measurement. A stop ends the move (ADR 0039).
   - A custodian asks before it decides a move, after each wait, before each step of
     another's replacement and before it destroys a key (ADR 0042, decisions 8 to
     10; ADR 0045, decision 7).

### Refusals

`KEY_RELEASE_DENIED` goes on the audit log before a refusal is returned, with its
stage: `attestation` (the destination did not prove its TEE or its key), `policy`
(the operator's policy or stop list refused it) or `custody` (a custodian gives no
share, ADR 0042). Every flow that reaches a decision ends with exactly one of
`KEY_RELEASE_AUTHORIZED` and `KEY_RELEASE_DENIED`; both carry the policy version
`<allow-list version>;revocation=<serial>`. A refusal that cannot be recorded still
stands, and its error says both.

## Consequences

- One signed file halts all key movement; only a newer list of its signer lifts the
  halt. It does not bind a compromised source host, nor whoever may write that
  host's configuration. `acp-bootstrap` does not read it.
- A list copied to `list_path` by hand is on the record from the first decision or
  act under it. A host that is started again before that does not know it.
- What was released before a stop is not taken back: a job's disclosures may still
  reach its worker, and a model's key its new server (`key_on_its_way`).
- Each log remembers its own lists. A release command beside a daemon with a console
  takes that server's lists only where the console's certificate and key are there
  too.
- Whoever puts back the log and the list together makes the host forget. Only a
  person's console, which verifies the journal, shows that (ADR 0039).
- Records of v0.15.0 have the serial alone: after an upgrade another list of that
  serial is taken until something is recorded under a list again. Where one of its
  closed segments cannot be read back (`unread`), a server that knows of no list
  says so (`log_unread`).
- Measured: a failover refused under the stop
  ([C22](../../VERIFIABLE-CLAIMS.md#c22)), the stop at a person's console
  ([C60](../../VERIFIABLE-CLAIMS.md#c60)) and in a fleet
  ([C64](../../VERIFIABLE-CLAIMS.md#c64)).
