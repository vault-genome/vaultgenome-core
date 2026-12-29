# ADR 0044 — A fleet and a rule

**Status:** Accepted, 2026-12-27. Extends ADR 0012, 0017, 0039, 0041, 0042 and 0043.
With a fleet it replaces one failover for a policy serial (ADR 0012), a trigger
declined after the failover (ADR 0041), and shares destroyed on the one standby's
word (ADR 0042).

## Context

A policy that names one standby is spent by one failover, and a second loss stops
the model. An executor that fails over as often as needed is a standing capability
to move keys, which an attacker would aim for (ADR 0012). So the operator signs in
advance every place a genome can go, with what proves it, and a rule. The custodians
decide which place is taken, each from what it verified itself; neither the model
nor the primary can choose.

## Decision

### 1. The policy names a fleet

A policy of schema `vault-genome/failover-policy/v5` carries `fleet` where earlier
schemas carry `standby`:

| Field | Meaning |
| --- | --- |
| `servers` | three or more, at most 255, in the operator's order, each with the next five |
| `index` | its place in that order, from 1 |
| `label`, `place` | its name for people; what one failure or one administration can take at once, by the operator's word: places are compared as they are written, and nothing verifies them |
| `kind`, `endpoint`, `measurements` | its TEE, its address, what that TEE must attest |
| `pin` | the one machine |
| `sentinel` | its own sentinel: `public_key`, `alg`, `measurements`, `arming` (ADR 0043). Made and sealed there before the policy is signed |
| `primary` | the index of the server the ring is on when the policy takes it up |
| `goes_on` | the ring the policy goes on with: `policy_serial` and `policy_sha256` of the policy it began under, and its `turn`. Without it the policy begins a ring |
| `rule` | how to choose (decision 4), and the lease (ADR 0045) |

Beside `fleet` it carries `custody` and `triggers.heartbeat_timeout_seconds`, and no
`standby`, `primary`, `sentinel_public_key`, `sentinel_alg` or `sentinel_arming`. No
two servers share an endpoint, a sentinel key or a chip, and none shares an endpoint
or a key with a custodian. The fleet stands in two places or more. The `pin` names:

- `chip_id`, the chip, on `gcp-sev-snp`, `gcp-sev-snp-vtpm` and `azure-sev-snp`
- `csp_ids`, the providers whose key may sign the report, on `aws-sev-snp`, whose
  report names no chip
- nothing on `simulated`: the sentinel's `attestor_public_key` tells the server

Any other family is refused. `tcb_floor` adds a floor under the firmware. A fleet
server is verified by its entry, and by nothing else: another machine that runs the
same image attests the same measurement, and is no server of the fleet. On EC2 only
its sentinel's key tells the server from another guest of the same launch
measurement (ADR 0038).

| `rule` | Default | Meaning |
| --- | --- | --- |
| `fresh_seconds` | 60 | how old a server's statement may be |
| `lag_seconds` | 120 | how far behind the newest generation its copy may be |
| `answer_seconds` | 5 | how long it has to answer at a trigger; at most `fresh_seconds` |
| `lease_seconds` | 20 | how long a custodian's word keeps the primary at work; at most two thirds of the heartbeat timeout |
| `resources` | none | what a server must have: `min_processors`, `min_memory_bytes`, `min_bundle_room_bytes`, `min_accelerators` |
| `weights` | 40, 20, 20, 20 | of `copy`, `answer`, `headroom` and `processor` in a score; they add to 100 |

### 2. A turn

The ring's state is a turn, counted from 0, and the server that is the primary in
it. A policy takes the ring up with `fleet.primary`; a move makes the next turn,
with the destination as its primary. The sentinel key in force in a turn is its
primary's. A turn's number is used once in a ring's life, whatever policies are
signed.

Every record carries the turn it belongs to: the sentinel's (`seal-record/v3`,
`heartbeat/v4`, `compromise/v3`), a custodian's word (`custody-word/v2`), the
`key_release_token` (schema 4), the restore receipt (`restore-receipt/v3`), and what
a custodian's log says of decisions, shares and moves. Under a policy without a
fleet a record names none.

**The sentinel of a turn.** A server may be the primary of more than one turn, under
one sentinel key. So its sentinel is started for one turn, in an outbox of that
turn, and numbers its heartbeats from the start. It seals its first generation once
it holds the words of as many custodians as give a key back, and waits for the rest
at most a quarter of the lease. After a move that generation is what was restored,
under a new key: everybody else knows the move by it.

**One turn performs at most one move.** A move is done by the first record of the
next turn in the destination's outbox: under that server's sentinel key and chip,
its parent the generation released, its shares dealt to the set in force, and beside
it the words of as many custodians as give a key back, each naming the generation
restored. A custodian that released nothing follows by the same record. Until then a
decision stays open, and no other is taken beside it. One whose life runs out first
is closed as not completed, and the turn is still to be moved.

A server assembles a key from shares of one turn only, and takes no share of a turn
before one it assembled a key in. A custodian confirms a restore only by a receipt
of the turn it released in.

A custodian reads the ring's state from its own log, and from nothing else: the
continuations on it are the moves, each from the primary of its turn to another
server. A log that does not hold together so is refused. The custodian watches the
primary of the turn it is in, and releases its share only under the decision open in
that turn, to the server the decision names.

**The chain of a turn** is what its primary's sentinel says and seals in it, under
the policies the ring has gone round under. The policies are the one in force and
the one the ring began under, each by its digest, and those of a serial between the
two. A custodian tends the chain of the turn the ring is in. Of an earlier turn's it
takes what was dealt up to the generation restored, and gives no word. The chain of
the next turn it tends once it has confirmed the restore under its open decision.

**The operator's next policy.** A fleet is changed by a signature: a server, an
image, the rule, the policy's end. The next policy goes on with the ring in the turn
it is in (`fleet.goes_on`), and names the server it is on as its primary. Nothing is
sealed, dealt or copied anew, unless it puts another machine in a custodian's place
(ADR 0042, decision 9): a move under it releases what was sealed under the one
before.

The machines are started under it one after another, in the order [the
guide](../operator/11_fleet.md) gives, or all together under the operator's stop. A
custodian started under it counts the heartbeats the primary's sentinel says under
the policy before, until that sentinel is started under the next too, and the
servers take what it seals meanwhile.

- A custodian refuses, by its log, a policy that begins a ring where the log holds
  one, goes on with another ring, takes the ring up in a turn it has left, or names
  another server as the primary of the turn it is in.
- The primary's server refuses to run a turn in which its sentinel sealed nothing.
- The server the ring is on cannot be taken out by a signature: its sentinel's key
  alone holds the chain. It is turned off, the ring moves, and the next policy
  leaves it out.
- A decision that a share was released under still binds its custodian, until its
  life has run out (`open_until`) or the server says it gave the share up.
- The custodians of a new ring, or of a deployment that goes over from one standby
  to a fleet or back, begin with directories of their own.
- No machine starts under a policy that outlives a certificate it presents.

### 3. What a fleet server says of itself

Asked with a fresh number, a fleet server answers with a statement
(`vault-genome/fleet-statement/v1`), under its sentinel key and its chip's report,
bound to the asker and the number:

- the policy and the turn it knows, and the serial of the stop list it holds
- the newest generation it holds whole
- its processors and their model, memory, room for bundles and accelerators
- the shares it holds, by key, turn and custodian, whether it assembled the key, and
  what it gave up at the asker's asking
- what it is: `primary`, `standing_by` or `halted`

A primary shows the custodians' words it went on with, and is taken for one only on
them: as many as give a key back, each verified as given to that sentinel in that
turn, all naming the generation the move restored. A server answers only those the
policy names, each at most once a second. A question changes nothing on it but the
asker's own share, given up (decision 5).

### 4. The board

Each custodian keeps a board: for every fleet server the last statement it verified,
when, and how long the answer took. It asks each server by itself, at every third of
`fresh_seconds`.

**Filters.** A server that fails one has the score 0, and the board names the first
it failed:

| Filter | A server passes when |
| --- | --- |
| `primary` | it is not the primary of the turn |
| `compromised` | its sentinel has reported no compromise in this ring, under any policy; a report the custodian cannot read or verify yet counts. A server trusted again is named with a new sentinel key |
| `statement` | its statement verifies under its entry, and is no older than `fresh_seconds` |
| `copy` | the newest generation it holds whole is one the custodian has a record of, sealed at most `lag_seconds` before the newest it has, by the records' own times |
| `resources` | it has what the rule asks, of memory and room what is free |
| `place` | its place is not the primary's |
| `stop` | the custodian can read the stop list, which neither stops everything nor revokes the server |
| `move` | no move of this custodian's came to nothing there by its doing less than a decision's life ago (decision 5) |

**The score** of a server that passes is 1 to 100, the rounded sum of four parts:

- `copy`: its whole weight at the newest generation, nothing at `lag_seconds` behind
- `answer`: the whole at once, nothing at `fresh_seconds` or when it could not be
  timed
- `headroom`: the whole at twice what the rule asks, or where it asks nothing;
  nothing at just what it asks; averaged over what it asks
- `processor`: the whole on the model the turn's primary names, nothing on another
  or none

**The order.** Custodians give each other signed boards
(`vault-genome/fleet-board/v1`), each in answer to the asker's number. A board
counts when it is of the asker's turn and primary, and was asked for within
`fresh_seconds`. A custodian ranks a server by the median of its scores on the
boards that count, its own among them; of an even number, by the lower of the two in
the middle. The higher rank goes first, ties go to the lower index, and only servers
that pass the custodian's own filters are in its order. So one custodian that lies
moves no median past what the others saw; of two boards it can put a server down,
and none up.

### 5. Choosing at a trigger: one server goes on a turn

A trigger is a compromise report, a heartbeat that stopped, or a stop past its
grace, under the sentinel key of the turn's primary. On it a custodian, by itself:

1. asks every server of its order for a statement now, and waits at most
   `answer_seconds`
2. chooses among those that answered and pass its filters: the one that already
   holds another custodian's share of this turn (`holds-a-share`), the lowest index
   if there are two; if none does, the first in its order (`first-in-order`)
3. writes `FAILOVER_DECIDED` before anything is released: the turn, the server, its
   order with every board's score, and the facts each filter stood on
4. releases its share to that server (ADR 0042)

**A share released twice.** A custodian that released to one server moves when
another, lower in index, passes its filters and holds another custodian's share of
the turn. The first server, asked, gives up only a share it has assembled no key
with; it destroys it and says so in its statement to that custodian. On that
statement, and on nothing else, the custodian closes its decision, takes another on
the same trigger and releases to the other server. Without it the custodian releases
nothing more for the turn until its decision's life has run out, by which time the
server has destroyed what it held. Such moves only go down the fleet, so the
custodians of a turn come together on the lowest server.

**A move that comes to nothing on its server.** The server signs under its TEE that
its restore failed, erases the key, and can give its shares up; so does one whose
restore falls short of the verdict the policy asks, or whose hand cannot go on from
it. The custodian leaves at once on what the server's TEE signed, and after
`fresh_seconds` where the server took no share; a share already released has to be
given up first. The record that closes the decision (`FAILOVER_NOT_COMPLETED`) says
what the move came to:

| `server_fault` | Meaning |
| --- | --- |
| `restore_failed` | signed: the restore failed |
| `restore_refused` | signed: what it restored is not what the share was released for |
| `release_refused` | the policy releases nothing to that machine, or the stop list revoked it since |
| `not_taken` | by time: it took no share |
| `not_restored` | by time: it had the key, and no restore was confirmed |
| `not_gone_on` | by time: the restore was confirmed, and it did not go on |

The turn is decided anew at once, without that server for a decision's life. What
the operator's stop brought about is put down to no server. A generation that
restores on no server is left to the operator.

**An alarm declined.** A trigger is declined, once on the record for each reason,
under the operator's stop, outside the policy's time, while a closed decision binds
the custodian, and with no server to go to. It is decided anew when the reason is
over. A primary that speaks again ends it.

**Going on.** A destination goes on — its sentinel seals, the model trains and
answers — only on the words of as many custodians as give a key back, each naming
the generation restored there and the new turn (ADR 0042, decision 11). A custodian
gives such a word to one server a turn, the one whose restore it confirmed. Two
servers cannot both have the words of a majority, so one goes on a turn. One that
restored and did not go on destroys the key and what it restored when its decision
ends.

**With a custodian that does not keep to this.** One of three custodians may be the
attacker's (ADR 0042), and give its share and its word to two servers. So fleet
servers take each other's statements as often as copies. One that takes the
statement of another gone on in a later turn, or in the same turn at a lower index,
halts: its sentinel ends and its hand stops the model (ADR 0045, decision 6). Two
servers are at work in one turn only with such a custodian, and while they cannot
hear each other.
The two sets of words name it twice, which is the record of its fault.

### 6. After the move

The destination's sentinel goes on from the generation restored. Each custodian
records the continuation (`CHAIN_CONTINUED`), takes up the next turn and watches the
new primary. Its word names the alarm the move was made on (`cause`), for those that
followed.

The server that was the primary is lost or has halted (ADR 0045). When it answers
again it stands by, and may be chosen in a later turn once it passes the filters.
One whose sentinel reported a compromise, before the move or after, does not.

### 7. The product carries the copies

Every fleet server serves the outbox files it holds to the fleet servers and
custodians of its policy: records, shares and, to servers alone, bundles. It takes
what it lacks from the primary of the turn, and from any other when the primary does
not answer. A file is kept only when the sentinel's record that names it verifies
under the key of the primary of the turn it was sealed in, and its digest is the
record's. Copying adds files and removes none.

A signed question (`vault-genome/fleet-copy-query/v1`) names the chain by its
sentinel and turn, the file, and the byte to go on from; it stands for two minutes.
One asker is given one file of a chain at a time, and a server gives two bundles at
once.

The newest heartbeat is asked of every server: the last one a lost primary said is
with whoever heard it. A server that is silent for the lease is waited for no more.
A bundle takes its own name only when all of it came and is what the record
describes.

### 8. Destroying old shares

A custodian destroys its shares of a generation only when a newer one is held whole,
by statements it verified itself, on two fleet servers or more, in two places or
more, the primary not counted. A server counts that passes the filters `primary`,
`compromised`, `statement` and `stop`, and names a generation the custodian has a
record of. The custodian keeps what opens that generation and the
`retain_generations` − 1 before it. The keys of shares that a re-dealing has replaced
go without this count (ADR 0042, decision 9).

The chains of earlier turns go by the same count: generations are numbered on.
Nothing is destroyed while a decision of the turn is open, nor under the operator's
stop. The record (`KEY_SHARE_DESTROYED`) names the turn and every server counted,
with the statement verified.

### 9. A custodian replaced under a fleet

A lost custodian is replaced as without a fleet (ADR 0042, decision 8), over the
chains of every turn, with no policy signed. The set in force and its lineage are
the ring's, not a turn's.

A custodian's handshake and the copies bring a fleet server the lineage. The server
holds each step to the policy, takes the furthest it is shown, and takes shares and
words from that set alone. The sentinel of the server that goes on keeps the lineage
in its outbox before it seals, and deals to the set it shows.

The models show two limits ([`formal/README.md`](../../formal/README.md), part
nine):

- A move before the re-dealing can be shown deals the next turn to the set before,
  until the custodians' words show the step.
- The lost machine and one more of the old set hold two shares of the old sharing. A
  server whose copies do not reach past the replacement can go on with them, until
  it is shown the lineage; then it halts.

### 10. The console

The console shows the fleet from the custodians' boards (ADR 0046). A fleet policy
is signed on the person's computer, as the stop list is (ADR 0039).

These decisions rest on NIST SP 800-57 Part 1 and sections 6.7.4 and 6.7.5 of
SP 800-152 (key shares, dual control), and on RFC 9334, section 10.2 (freshness).

## Consequences

- A genome moves only by what its operator signed, while the policy is in force and
  no stop stands.
- Right after a move no other server holds the new turn's first generation whole.
  Until one does, an alarm is declined and waited out. Other limits:
  [Fleets](../../KNOWN_ISSUES.md#fleets).
- Regulation (EU) 2022/2554 (DORA): [the banking map](../compliance/banking.md).
- Setup: [A fleet](../operator/11_fleet.md). Measured in three clouds, three moves
  in a row and the operator's next policy: [C64](../../VERIFIABLE-CLAIMS.md#c64).

## Alternatives

- **The primary's sentinel names the next server.** The primary is what is attacked.
- **The operator's order alone.** A server high in it with a stale copy would be
  tried first.
- **The custodians agree on one destination before any releases.** More messages at
  the moment of a loss; one server goes on without it.
