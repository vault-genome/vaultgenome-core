# ADR 0045 — The operator's stop halts the ring, and a primary that cannot hear the custodians halts itself

- **Status:** Accepted (2026-12-27) — implemented as "Implementation" lists it; the stop, its lift and a primary cut off from its custodians ran on machines in three clouds ([C64](../../VERIFIABLE-CLAIMS.md#c64))
- **Date:** 2026-12-12
- **Deciders:** Serhii Nikolaichuk, Rodion Sorokin
- **Extends:** ADR 0010 (the operator's stop), ADR 0012 (the sentinel), ADR 0039 (the console's emergency stop), ADR 0041 (a standby goes on by itself), ADR 0042 (custodians), ADR 0044 (a fleet and a rule)
- **Supersedes, for a policy that names a fleet:** ADR 0041's "the stop list … does not stop a training process, a sentinel or `answer` that already run" and ADR 0039's "the stop does not switch off the bank's model"
- **Amends:** the custodian's word (the stop list in force, the turn and the heartbeat it answers); the heartbeat (a number of its own; why a sentinel stopped); `acp-bootstrap`'s configuration (`genome.ring`); the failover policy v5 (`rule.lease_seconds`)

## Context

The stop list stops key releases and gate jobs (ADR 0010). Custodians read
it: under it they re-deal nothing and destroy nothing (ADR 0042). The
sentinel, the training process and the process that answers do not read
it, and after a failover they are started by a command of the operator's
(ADR 0041).

Under a fleet (ADR 0044) the genome moves by itself. A stop that leaves
the sentinel sealing and the model answering is then not a stop. And a
primary that is alive but cut off from the custodians would go on
answering while the ring moved on: two models at work, and the newer one
the only one on the record.

The plan's word for the stop is that it stops everything: keys, moves, the
sentinel, the model.

## Decision

### 1. The hand: the product runs the model's processes

On a fleet server `acp-bootstrap` runs three things under `genome.ring`:
the server's sentinel, the training command and the answering command. The
command lines are the operator's, as they are today.

- After a restore whose gate passed it starts the sentinel first. It
  starts training and answering only when the sentinel says it holds the
  words of as many custodians as give a key back, each naming this
  restore (ADR 0044, decision 5).
- When the sentinel stops, exits or cannot be heard, it stops training and
  answering: asked first, killed after a grace.
- On the server the policy takes the ring up on it runs the same three
  from the model as it stands there: as it was provisioned, where the
  policy begins the ring, and as the ring left it, where the policy goes
  on with one (ADR 0044, decision 2).
- Each command runs under a guard of its own: the daemon's program, run
  once more, which starts the command and ends once nothing that the
  command started is left. The workers that a launcher puts in sessions of
  their own are stopped with it. Where a guard has not done so in time,
  because it stands still, the hand kills it, and all that it held. So the
  hand does where somebody else has killed the guard: what that held comes to
  the daemon, and is killed before the command is started again. Hand and guard
  kill each process the moment they have read of it, for of
  processes that start one another all the time the next is there before a
  list of them is whole; and neither ends before nothing goes on. A process
  that does not end though it is killed, as one that waits for a device may
  not, is a model that has not stopped: the hand waits, and its log says so.
  Where the system's list of processes cannot be read for ten seconds, nobody
  can tell whether something goes on: the hand goes on then, and its log says
  that the model may not have stopped.
- The model does not outlive the hand. The hand tells the guards at each
  of its looks that it is there. When the daemon is gone, killed or
  crashed, or has not looked for half of the heartbeat timeout, a guard
  kills what it holds, at once and with no grace: no sentinel is left to
  seal what the model would still write, the custodians move it when the
  timeout has passed, and a daemon started again would start a second one
  beside it.

`sagvd` still holds no model and takes no prompt.

### 2. The word carries the stop, the turn and the heartbeat it answers

A custodian's word to a sentinel carries, beside what it carries today:
the stop list in force as the custodian holds it — the operator's signed
document, whole — the turn the custodian is in, with the index of that
turn's primary, and the number of the newest heartbeat it holds of that
sentinel (decision 5).

### 3. The stop

The sentinel verifies every stop list it is given under the operator's
key, the key its policy is signed with. It keeps the one of the highest
serial and refuses a lower. The signature is the operator's: one
custodian's word is enough to bring it, and no custodian can forge it.

A list that stops this server is in force when an answer brings it, and in
the sentinel's outbox after: a stop waits for no disk, and a list the
outbox did not take is written again with the next answer. Any other list
is in force once the outbox holds it, and a heartbeat names no list before
that: a sentinel does not start on less than its last heartbeat named.

While the list in force stops everything, or revokes this server's
measurement:

- the sentinel seals the state as it is, once, if it changed since the
  last generation; writes a heartbeat that says it is stopped and under
  which serial; and seals nothing more;
- the hand stops training and answering;
- the custodians decide no move, release nothing, re-deal nothing and
  destroy nothing, and record a trigger they see as not acted on, with the
  stop's serial.

The model is left in a state that is sealed and that a key release can
bring back.

A sentinel halted under the stop speaks on: its heartbeats rise, and its
custodians count its silence as they count a working sentinel's. A
primary lost under the stop is a trigger they see, recorded as not acted
on; after the lift it is decided anew (decision 7). Only the operator's
stop of the sentinel's process — a heartbeat that says stopped and names
no halt, the last it writes — is one a custodian stands down for, for the
policy's `stopped_grace_seconds`.

### 4. Lifting it

Under a list of a higher serial that stops nothing, the sentinel says it
watches again and the hand starts training and answering from the last
sealed state. The server and the turn are the same.

### 5. The lease

Every heartbeat of a sentinel carries a number drawn at random, which the
sentinel has not used. A custodian's word names the number of the newest
heartbeat it holds of the sentinel it is addressed to, and a custodian
answers the heartbeats of the primary of the turn it is in and of no
other server.

A sentinel goes on only while it holds, from as many custodians as give a
key back, a word of its policy and its turn that names a heartbeat it
wrote no longer than `rule.lease_seconds` ago, by its own clock. A word
counts from the heartbeat it names and not from when it arrived: one that
was kept back on the way, or given for an earlier heartbeat, extends
nothing. With fewer it halts as under a stop: it seals the state, says it
is stopped because the custodians are not heard, and the hand stops the
model. When the words come again, naming it the primary of the turn the
custodians are in, it goes on as after a lift.

The hand reads the lease by the clock at each of its looks, as it reads
the stop, and does not wait for the sentinel's run to say that it ran out.
A run held up, by a disk that does not answer or by a state that takes
longer than the lease to seal, writes no heartbeat, and no word it holds
counts past the lease: the model stops then, and not at the heartbeat
timeout, when the custodians move it.

A custodian renews its word for each newer heartbeat beside whatever else
it does. Its work on its audit log, and on the re-dealings of its set,
takes as long as its TEE does to seal and to open a key, and the lease
stands in no line for it. What the word says beside the heartbeat and the
stop list is what the custodian's last pass over its shares found; it
renews that for no longer than the policy's `lost_seconds` after that
pass, the time after which the others hold a custodian that is silent
lost. A custodian that has ended its tending renews no word, and it ends
it before it decides on a move.

A policy is refused unless `lease_seconds` is shorter than the heartbeat
timeout by a margin. A custodian that takes no heartbeat of the primary
has none to answer, so the silence the custodian counts and the lease the
primary counts start at the same heartbeat: a custodian decides a move
only after the silence the policy names, and by then the primary holds no
word of that custodian that still counts. The sentinel writes a heartbeat
at least four times a lease.

It asks every custodian for its word as often, each beside the others, and
waits for no answer but that custodian's own: with some of them gone, or
slow, the words of the rest are as new as with all of them there. A stop
list that an answer brings is acted on when it comes (decision 3), and not
at the sentinel's next look at the model.

### 6. A turn that moved

When as many custodians as give a key back name, in their words, a turn
later than the sentinel's own, the server is no longer the primary. The
same holds when another fleet server's statement shows such words given to
it for a later turn, or for the same turn when its index is lower
(ADR 0044, decision 5). The sentinel stops, the hand stops the model, and
the server stands by as a fleet server: it takes copies and may be chosen
again (ADR 0044, decision 6). One custodian's word does not do it, and
neither does a statement that carries no such words.

With one custodian the attacker's, a primary that one other custodian
still hears holds its lease after the move, on that custodian's word and
the attacker's, until the custodian or the server takes the statement of
the server the ring moved to. That is the bound ADR 0044 states for two
servers in one turn, and the fleet servers take each other's statements
as often as they take copies.

### 7. A stop in the middle of a move

Under the stop a custodian releases no share and gives no word to a new
sentinel. A destination that restored is not confirmed and does not go on;
when its decision ends it destroys the key and what it restored. The
decision is closed as not completed, the stop's serial in the record, and
the turn is not spent. After the lift the trigger, if it still stands, is
decided anew.

A custodian reads the list when it takes a trigger up, and again each time
it has waited since: for the servers to answer when it chooses one, and for
a server to give its share up (ADR 0044, decision 5). A stop that came
while it waited is the one it acts on: no move is decided, and none is
taken anew to another server. A decision that such a stop closes carries
the server's statement that it gave the share up, where it did, so that
nothing binds the custodian after the lift.

A stop that comes after a custodian confirmed the restore, and before the
server went on, finds nothing left to release. The custodian takes its
word back from that server's sentinel and leaves the decision open: lifted
within the decision's life, it gives the word again, and the server goes
on with what it restored. Closed at the stop, the decision would keep the
turn from being decided anew until that life has run out all the same, for
the server holds the share released under it. Not lifted by then, it is
closed at its end. A custodian started again under the stop closes such a
decision when it finds it on its log.

**What a decision's end leaves on its server**, under the stop or without
it. A key comes to a server under the decisions of the custodians whose
shares gave it, and the last of them to end is the end of the restore:
from that moment the server, if its sentinel did not go on, tells nobody
of the restore, erases the key and closes what it restored. The custodians
do not decide in one moment, and one may have decided anew by then, on the
same alarm, and confirmed that restore under its new decision while it
stood. So:

- a key assembled there again, from shares released under newer decisions,
  is restored anew once the earlier restore is closed, with a receipt of
  its own that names the releases it came of;
- a custodian whose decision is open asks its server, for as long as it
  waits for it to go on, whether the restore it confirmed stands. Once it
  is gone, the custodian brings its share again under that decision, on
  the alarm it sees now, and confirms the restore done anew; the restore
  confirmed last is the decision's. The server's answer to that question
  is not attested, and nothing rests on it but this return, which has a
  pace of its own;
- a receipt that names a release of the custodian's own under an earlier
  alarm of the turn is no word yet: the custodian asks again, for that
  restore ends with its decisions;
- a server whose sentinel went on tells of the restore it went on from, in
  the turn after and in later ones, so that a custodian that has not seen
  it go on yet takes it for what it is;
- a server whose hand can take the turn nowhere — its sentinel could not
  be made, ended with an error or reported a compromise before it sealed
  a generation — does not wait for the end of the decisions: it closes the
  restore, and signs that it failed. After a compromise its outbox stays,
  with the report, and the server stays halted;
- a server that was stopped in the middle of a restore signed for nothing:
  what it had written of the genome goes when it is started again, whatever
  turn the ring is in by then.

**A server withdrawn in the middle of the move to it.** A list may revoke
the measurement of the server a move goes to, and not the primary's. Then
a custodian confirms no restore there, and gives that server's sentinel
no word; one it gave is taken back. It does not leave it to the server to
obey the list: a sentinel that held the words of as many custodians as
give a key back, and the list with them, would seal the state once before
it halts (decision 3), and that generation would make it the primary of
the turn after — stopped, and with no move decided while the list is in
force. The decision is closed once the server has given the share up, or
when its life has run out; the turn is decided anew, and the list leaves
the server out (ADR 0044, decision 4).

### 8. What a person sees

The console's emergency stop is the same list (ADR 0039). The page says
what it stopped — releases, moves, the sentinel, the model — from the
fleet servers' statements, each naming the stop its sentinel holds.

## What it rests on

- A person can interrupt the system through a stop that brings it to a
  halt in a safe state: Regulation (EU) 2024/1689, Article 14(4)(e). The
  safe state here is the last state sealed, with nothing lost.
- A system that cannot go on fails in a known state: NIST SP 800-53
  Rev. 5, SC-24. What brings it back is CP-10.
- ADR 0010's rule for the list itself — signed, no rollback, fail closed
  — unchanged.
- What is fresh is what answers a number of one's own, counted by one's
  own clock from the moment the number was given: RFC 9334, section 10.2.
  The lease counts a word from the heartbeat it names.

## What it assumes

- A machine's clock runs at the rate of the others' to within the margin
  between the lease and the timeout. No machine's time of day is trusted.
- The hand, its guards and the sentinel are measured code on a proven chip.
- The daemon and a guard of it are not killed at one and the same moment: of
  the two, whichever is, the other ends the model. Where both are, what took a
  session of its own ends with the daemon's service, or its container.
- The hand stops what it started. A process an operator starts beside it
  is the operator's. So is one that a command asks another service for, a
  container of an engine's or a unit of the service manager's: the command
  is the model's program, or a launcher that starts it below itself, and
  runs as the daemon's user.

## Consequences

- A primary that cannot reach the custodians stops answering. The model
  comes back where the custodians are heard: on the server the ring moves
  to, or on the same one when the link returns.
- `genome.after_restore` stays for a policy of schema v1–v4. Under a fleet
  the hand takes its place.
- ADR 0041's and ADR 0039's sentences on what the stop leaves running hold
  for policies without a fleet; the operator's documents say which is
  which.
- The custodian's word and the heartbeat take a new schema; a sentinel of
  an earlier release refuses them, as it refuses a v5 policy.

## Alternatives considered

- **The sentinel reads a stop file the operator copies to every server.**
  Rejected: a cut link keeps the file from the one server that most needs
  it, and nothing then halts the model.
- **The stop keeps to keys and gate jobs, as today.** Rejected by the plan:
  the stop stops everything.
- **A lease from one custodian.** Rejected: one custodian could keep a
  primary at work that the others have moved from.
- **A word counted from when it arrived.** Rejected: a word kept back on
  the way, or one given before the custodians moved, would keep at work a
  primary they have moved from.
- **Kill the model at once, seal nothing.** Rejected: what trained since
  the last generation would be lost; the halt is a sealed state.
- **The service manager ends the model when the daemon is gone.** It does,
  where the daemon runs as a service whose manager ends every process of
  it. Rejected as what the ring rests on: it is a line in a file of the
  operator's, which no measurement covers, and it sees no daemon that
  stands still.
- **The system's parent-death signal alone** (`PR_SET_PDEATHSIG`).
  Rejected: it reaches the process the daemon started and none that this
  one started, and a daemon that stands still is not dead. The guard has
  it for its own death.
- **A control group for each command.** Rejected: it takes rights over the
  machine's groups that the daemon is not given.

## Implementation

After ADR 0044's steps for the policy, the turns and the choice: the hand
in `acp-bootstrap`; the heartbeat's number and the word's three fields;
the sentinel's stop, lift, lease and turn; the custodians' record of a
trigger under a stop; the kit's modes `stop`, `cut` and `lift`. The status
becomes Accepted with the record on hardware.
