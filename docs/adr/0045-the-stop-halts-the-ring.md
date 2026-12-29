# ADR 0045 — The operator's stop halts the ring

**Status:** Accepted, 2026-12-27. For a policy that names a fleet, ADR 0044 ([A
fleet and a rule](0044-a-fleet-and-a-rule-the-ring.md)). Without a fleet the stop
halts keys and gate jobs only (ADR 0010).

## Context

A stop that reached only keys would leave the sentinel sealing and the model
answering. A primary cut off from the custodians would go on answering while the
ring moved on: two models at work, one of them on the record.

## Decision

### 1. The hand: the product runs the model's processes

On a fleet server `acp-bootstrap` runs, under `genome.ring` and in place of
`genome.after_restore`, the server's sentinel and the operator's commands: `train`,
`answer` or both. They work in the model's directory (`model_dir`), as provisioned
where the ring begins; a move puts the restored genome there.

- The sentinel starts first. The model starts once the sentinel holds the words of
  as many custodians as give a key back, after a restore each naming it.
- When the sentinel stops, ends or cannot be heard, the hand stops the model: asked
  first, killed after a grace (`grace_seconds`).
- Each command runs under a guard, the daemon's program run once more, which ends
  only when nothing the command started is left. The guard kills what it holds at
  once when the daemon is gone or has not looked for half of the heartbeat timeout.
  The hand does so for a guard that is gone.
- For a process that does not end though it is killed the hand waits, and logs it.
  Where it cannot list the processes for ten seconds, it logs that the model may not
  have stopped, and goes on.

### 2. The word carries the stop, the turn and the heartbeat it answers

A custodian's word to a sentinel also carries the stop list in force, whole
(`stop`), the custodian's turn and that turn's primary (`turn`, `primary`), and the
number of the newest heartbeat it holds of that sentinel (`answers`).

### 3. The stop

The sentinel verifies every stop list under the operator's key, keeps the one of the
highest serial and refuses a lower. The signature is the operator's: one custodian's
word is enough to bring it, and no custodian can forge it. A list that stops this
server is in force at once, before it is in the outbox (`stop-list.json`). While the
list stops everything, or revokes this server's measurement:

- the sentinel seals the state once, if it changed, and nothing more; one that waits
  for its first words in a turn seals nothing
- the hand stops training and answering
- the custodians decide no move, release nothing, re-deal nothing and destroy
  nothing; a trigger is recorded as `declined`, with the list

| A heartbeat that says `stopped` | The custodians |
| --- | --- |
| under the stop list (`operator`) | count it as a sign of life |
| custodians not heard (`not_heard`), or the ring moved on (`turn_moved`) | count the silence from the last heartbeat before |
| no such reason: the operator stopped the process | stand down for `stopped_grace_seconds`; with 0, for as long as it stays stopped |

### 4. Lifting it

Under a list of a higher serial that stops nothing the sentinel watches again, and
the hand starts the model from the last sealed state, on the same server, in the
same turn.

### 5. The lease

Every heartbeat of a sentinel carries a number drawn at random, which the sentinel
has not used. A custodian answers the heartbeats of one server alone: the primary of
the turn it is in or, once it confirmed the restore of a move, the server that move
went to.

A sentinel goes on only while it holds, from as many custodians as give a key back,
a word of its policy and its turn that names a heartbeat it wrote within the last
`rule.lease_seconds`, by its own clock. A word counts from the heartbeat it names,
not from its arrival. With fewer words the sentinel halts as under a stop, and goes
on when they come again and still name it the primary. The hand reads the lease by
the clock itself: a sentinel held up by a disk keeps no model at work.

A custodian renews its word beside its other work, until the policy's `lost_seconds`
have gone by since its last whole pass over its shares: one whose log or disk has
failed that long counts as silent.

The sentinel writes a heartbeat, and asks every custodian, at least four times a
lease. The lease is at most two thirds of the heartbeat timeout. A custodian decides
a move only after the silence the policy names, counted from the same heartbeat as
the lease, and by then the primary holds no word of that custodian that still
counts.

### 6. A turn that moved

A server is not the primary any more when as many custodians as give a key back name
a later turn than its sentinel's, or when another server's statement shows such
words given to it for a later turn, or for the same turn when its index is lower.
The sentinel ends, the hand stops the model, and the server stands by and may be
chosen again. One custodian's word does not do it. With one custodian the
attacker's, a primary that one other custodian still hears holds its lease after the
move, until either of them takes the statement of the server the ring moved to.

### 7. A stop in the middle of a move

Under the stop a custodian releases no share and gives no word to a new sentinel.
The decision is closed (`FAILOVER_NOT_COMPLETED`), and the turn is not spent. After
the lift the trigger, if it still stands, is decided anew. Where the restore was
confirmed and the server has not gone on yet, the custodian takes its word back and
leaves the decision open to its end: lifted by then, it gives the word again.

**A server withdrawn in the middle of the move to it.** Where a list revokes that
server's measurement, a custodian confirms no restore there and takes back a word it
gave. Once the server has given the share up, or the decision has ended, the turn is
decided anew without it.

**What a decision's end leaves on its server.** Once the last decision its key came
under has ended, a server whose sentinel did not go on erases the key and closes
what it restored. A server whose sentinel could not be made, failed or reported a
compromise before it sealed closes the restore at once and signs that it failed.

### 8. What a person sees

The console's emergency stop is the same list. The page says what it stopped by the
fleet servers' own statements.

These decisions rest on NIST SP 800-53 Rev. 5, SC-24 (a known state) and CP-10
(recovery), and on RFC 9334, section 10.2 (freshness).

## Consequences

- A primary that cannot reach the custodians stops answering. The model comes back
  where the ring moves to, or on the same server when the link returns.
- Assumed: clocks run at one rate to within the margin between the lease and the
  timeout; the hand, its guards and the sentinel are measured code on a proven chip;
  the daemon and a guard are not killed at one moment.
- The hand stops what it started, not a container or service that a command asks for
  elsewhere ([Fleets](../../KNOWN_ISSUES.md#fleets)).
- The safe state that Regulation (EU) 2024/1689, Article 14(4)(e), asks of a stop is
  the last state sealed.
- Measured in three clouds: the stop, its lift and a primary cut off from its
  custodians ([C64](../../VERIFIABLE-CLAIMS.md#c64)).

## Alternatives

- **A stop file copied to every server.** A cut link keeps it from the server that
  needs it most.
- **A lease from one custodian.** It could keep at work a primary the others have
  moved from.
