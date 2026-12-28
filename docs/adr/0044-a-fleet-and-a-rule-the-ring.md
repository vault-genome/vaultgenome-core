# ADR 0044 — A fleet and a rule: the operator signs a list of servers and how to choose among them, the custodians choose, and the genome moves turn after turn with no new signature

- **Status:** Accepted (2026-12-27) — implemented as "Implementation" lists it; three moves in a row and the operator's next policy ran on machines in three clouds ([C64](../../VERIFIABLE-CLAIMS.md#c64))
- **Date:** 2026-12-12
- **Deciders:** Serhii Nikolaichuk, Rodion Sorokin
- **Extends:** ADR 0012 (the sentinel and the failover policy), ADR 0017 (the chip's word over every record), ADR 0039 (the console), ADR 0041 (a standby goes on by itself), ADR 0042 (the authority is a set of custodians), ADR 0043 (the sentinel's arming)
- **Supersedes, for a policy that names a fleet:** ADR 0012's rule "one policy serial performs at most one failover" and its property "no autonomous hop"; ADR 0041's "a trigger on the standby after the failover is declined"; ADR 0042's rule that a custodian destroys old shares on the word of the one standby
- **Amends:** the failover policy (`vault-genome/failover-policy/v5`: `fleet`, with `fleet.goes_on` where it goes on with a ring); the sentinel's seal record (`vault-genome/seal-record/v3`), heartbeat (`vault-genome/heartbeat/v4`) and compromise report (`vault-genome/compromise/v3`), the custodian's word (`vault-genome/custody-word/v2`), the key-release token (`key_release_token` schema 4), the restore receipt (`vault-genome/restore-receipt/v3`) and the payloads of `FAILOVER_DECIDED`, `KEY_RELEASE_AUTHORIZED`, `FAILOVER_NOT_COMPLETED`, `CHAIN_CONTINUED`, `KEY_SHARE_HELD` and `CUSTODY_FAULT` (a `turn` in each; in `FAILOVER_DECIDED` until when a move stands open, `open_until`); two new documents, the fleet server's statement (`vault-genome/fleet-statement/v1`) and the custodian's board (`vault-genome/fleet-board/v1`)

## Context

A failover policy names one standby, and one policy serial performs one
failover (ADR 0012). ADR 0041 made the standby go on by itself after the
move, and ADR 0042 took the key off any one machine: two of three
custodians give it back, and a lost custodian is replaced by the rest.
What a person still does between two losses is sign the next policy. Until
that signature the model has nowhere further to go, and a second loss stops
it.

ADR 0012 refused "the executor fails over on any trigger, as often as
needed": a standing capability to move keys is what an attacker would aim
for. It gave two properties in its place. The model and the primary cannot
choose the destination. Every move takes a signature made in advance.

This decision keeps the first property whole and restates the second.
Every place a genome can ever go is signed in advance, with what proves
it. Which of those places is taken is decided by the custodians, each from
what it verified itself. Each move has a number and is performed once.

The pieces exist. The reserve of ADR 0042 is a signed list the protocol
goes through with no person. A custodian decides by itself on the silence
it sees. A destination says, under its chip, what it holds whole and what
it is assembling. A decision has a life.

## Decision

### 1. The policy names a fleet

A policy of schema v5 carries `fleet` where earlier schemas carry
`standby`:

- `servers`: three or more, at most 255. Each has an `index` (its place
  in the operator's order, from 1), a `label`, a `place`, a `kind`, an
  `endpoint`, `measurements`, a `pin` and a `sentinel`.
  - The `pin` is what the family lets one pin beside the measurement: the
    chip's identifier where the report names the chip, the provider's
    identifier where it names none, and the firmware floor.
  - The `sentinel` is the key, with its suite, measurements and arming,
    of that server's own sentinel: made and sealed on that server before
    the policy is signed, as a standby's is today.
- `primary`: the index of the server the ring is on when the policy takes
  it up.
- `goes_on`, where the policy goes on with the ring of the policy before it
  (decision 2): the serial and the digest of the policy that ring began
  under, and the turn it is in. A policy without it begins a ring.
- `rule`: how to choose (decision 4) and the lease (ADR 0045).

A fleet server is verified by its entry, and by nothing else. Whoever
holds a report of a fleet server to the policy — a custodian that watches
its sentinel, tends its chain, releases a share to it or takes the receipt
of its restore — builds the verifier from the entry: the measurements the
entry names, the server's own for the TEE that takes a key and restores,
the sentinel's for the sentinel; and the one machine the entry pins. That
is the chip, where the family's report carries its identifier; the
providers whose key may sign the report, where it names no chip; and the
firmware floor, which stands beside the floors of the security bulletins
and never in their place. The custodian brings what verifies a report of
that family whatever it measures — the vendor's roots, the boot it
accepts —, and the pin narrows that and widens nothing. An image is not a
machine: another machine that runs the same image attests the same
measurement, and is no server of the fleet. No report of a fleet server is
held to a verifier of its family alone, and a custodian that holds no
verifier of the server a move goes to releases nothing to it. A family
for which no verifier can be pinned names no fleet server.

A v5 policy carries `custody`: the ring runs under custodians and under
nothing else. Endpoints and keys are distinct across the fleet, the
custodians and the reserve, and the fleet stands in two places or more.
A policy of schema v1–v4 is what it was, to the byte, and one serial of it
still performs one failover.

### 2. A turn

The ring's state is a turn, counted from 0, and the server that is the
primary in it. In the turn a policy takes the ring up in it is
`fleet.primary`. A move makes the next turn, with the destination as its
primary. The sentinel key in force in a turn is its primary's. A turn's
number is used once in a ring's life, whatever policies the operator signs
for it meanwhile (below, "The operator's next policy").

Every record carries the turn it belongs to: the sentinel's seal records,
its heartbeat and its compromise report, the custodian's word, a decision,
a released share, the restore receipt, the continuation, and what a
custodian records of a share it holds. A record that names a turn is of a
schema that says so; a record under a policy without a fleet names none,
and is what it was, to the byte.

A server may be the primary of more than one turn, under one sentinel
key. So a sentinel is started as the primary's of one turn and says that
turn in everything it writes, and an outbox is of one turn: the sentinel
of turn 0 begins the chain, and the sentinel of a later turn goes on from
the generation restored on its server, in an outbox of its own — also
when the ring comes back to a server it was on before. Its heartbeats are
numbered from the start there, and whoever counts heartbeats counts those
of its own turn. A custodian's word names the turn it is given in, and a
sentinel takes a word of its turn only, under its own policy. In every
turn the sentinel seals its first generation only once it holds the words
of as many custodians as give a key back: it holds none when the turn
begins, and what it sealed at once would go to the custodians' escrow keys
of the policy, which they may have destroyed in a turn before. A custodian
whose word is still missing then is waited for before that seal, for the
same reason: it gives its word once it has confirmed the restore, and each
does so at its own pace. It holds the seal up by a quarter of the lease
and no longer.

The first generation of a later turn is what was restored, sealed as soon
as the sentinel goes on: the content of the generation the turn goes on
from, under a key of its own that is dealt to the custodians in force. It
does not wait for the model to change. That generation is what everybody
else knows the move by — the custodians' records, the other servers'
copies, the server itself, which closes at the end of the decision what it
restored if it did not go on —, and a model that only answers changes
nothing, ever. A sentinel that halts before it went on seals no such
generation at its halt (ADR 0045, decision 3): a halt begins no turn. It
seals it after the lift.

A share is released in a turn: its token names the policy and the turn
under the custodian's signature, and the custodian's record of the
release keeps both. A fleet server takes a share only under the policy it
stands under. It assembles a key from shares of one turn — the latest
that has as many as give the key back —, so what was released in one turn
gives no key with what was released in another; it takes no share of a
turn before one it assembled a key in; and the receipt it signs names the
turn. A custodian confirms a restore only by a receipt of the turn it
released in.

**One turn performs at most one move.** A move is done when its restore
is confirmed and the destination's sentinel has sealed under the words of
as many custodians as give a key back. From then the turn is spent. A
decision stays open until then, and takes no other beside it: one that
ran out its life before the move was done — with no restore confirmed, or
with a restore confirmed on a server that did not go on — is closed as
not completed, and the turn is still to be moved. A machine that acted
under a policy refuses one of a lower serial, and acts on no record of a
turn before the one it is in.

A custodian reads the ring's state from its own log, and from nothing
else. Each decision, each decision closed and each continuation it
records names its turn; a decision names the server its move goes to, and
a continuation the server the genome went to. The continuations on the
log under a policy, in their order, are the moves of the turn that policy
took the ring up in and of those after it, one by one, each from the
primary of its turn to another server of the fleet, and the turn the
custodian is in is the one after the last. A log whose records do not
hold together so is refused.

A custodian watches the primary of the turn it is in, and counts what
that server's sentinel says in that turn and nothing it said in another.

A custodian keeps its shares by the turn. The chain of a turn is its
primary's sentinel's in that turn: what that sentinel says and seals
in that turn under the policies the ring has gone round under, and nothing
its key signed in another turn, under a policy that is none of those, or
under no turn. The policies are the one in force and the one the ring began
under, each by its digest, and those of a serial between the two. The
custodian's record of a share it took, and of a fault it found, names the
turn with the sentinel, so what it holds of a server's sentinel in one
turn it does not hold in another. Its keeper is of a turn by the
custodian's own log, and by nothing it is told. It tends the chain of the
turn the ring is in. The chain of a turn whose move is done it tends
closed: it takes what was dealt up to the generation that move restored,
gives no word, and takes nothing the server sealed after that
generation. And it tends the chain of the turn after the one the ring is
in, on the server its open decision moves to, once the restore there is
confirmed: its word — which names the generation restored — is what that
server's sentinel seals under, and it is given for as long as the
decision stands open. A keeper whose turn is over gives no word. The word
of a turn offers a key the keeper of that turn made, so that no key of a
custodian's is offered in two turns. The custodian's own copy of the
chains it tends keeps the chain of each turn in a place of its own — named
by the sentinel, the policy the ring began under and the turn —, with each
policy the chain was tended under.

A custodian carries out the move of the turn its log has the ring in, and
no other. It releases its share under the decision that is open on its
log in that turn, to the server that decision names: not to another
server of the fleet, not under a decision that was closed, and not once
the move of the turn is done. When the restore there is confirmed it
waits for the server to go on, for as long as the decision lives. The
move is done by the first record of the turn after in that server's
outbox: under the server's sentinel key and its chip, naming this policy
and that turn, its parent the generation released, its shares dealt to
the set in force, and beside them the words of as many custodians as
give a key back, each of that turn and naming the generation restored.
On that record the custodian records the move as done. One that released
nothing, or whose decision moved to another server, follows by the same
record on whichever server of the fleet it stands, and its own decision
is closed. What the server seals in another turn, in none, or under
fewer words is no move, and nobody records or follows it. A server that
restored and did not go on within the decision's life has not taken the
turn: the decision is closed, the server is given no word more, and the
custodian decides again on the alarm that stands.

**The operator's next policy.** A fleet is changed by a signature: a
server taken in or out, a new image, another rule, a policy whose time
runs out. The next policy goes on with the ring in the turn it is in
(`goes_on`), and names the server it is on as its primary. The machines
are started under it one after another, or all together under the
operator's stop.

Nothing is sealed, dealt or copied anew for that. The chain of a turn is
one chain under every policy the turn stood under. The sentinel, started
under the next policy, goes on in the outbox it has: the next generation,
its parent the last, the heartbeats numbered on. What a custodian holds of
the chain it holds as before, and a move under the next policy releases
what was sealed under the one before. So a primary lost in the middle of
the change loses nothing: once as many custodians as give a key back, and
a server that stands by, are under the next policy, the genome moves from
what was sealed last. A custodian started under it counts the heartbeats
the primary's sentinel says under the policy before, until that sentinel
is started under the next too; and a server started under it takes the
generations that sentinel seals meanwhile. They ask the primary's server
for them as before, by their keys, which are the same under every policy
(decision 7). So the operator takes the time it takes: a primary at work
is not taken for one that is gone because the machines around it went over
first. The sentinel takes the words of its own policy only, and on those it
holds it goes on for the lease (ADR 0045): once fewer custodians than give
a key back are left under its policy, the primary's server is the next to
be started. A custodian left under the policy before then hears it no more;
alone it moves nothing.

Where two servers stand by, and the custodians are one fewer than twice the
threshold — two of three, three of five —, there is an order in which the
ring can move by itself at every moment of the change: one of those two
servers first, then as many custodians as give a key back, at once the
primary's server, and then the rest, a machine the policy takes in the last.
On one side of the change or on the other there are always as many
custodians as give a key back, and a server that stands by with the copies;
and never on both, for a custodian is under one policy at a time. A move
made under the policy before takes the ring past the turn the next one
names: the operator signs another after it.

The operator says which ring, which turn and which server, and each
machine holds that to what it knows. A custodian holds it to its own log
before it does anything else. A policy that begins a ring, on a log that
holds one; that goes on with another ring than the log's, or takes it up in
a turn the ring has left; or that names another server as the primary of
the turn it is in, is refused, and leaves nothing. A log that has the ring
in a turn before is behind — the others moved it without this custodian —,
and one that has no ring is of a custodian the policy takes in: neither is
held against the operator. The custodians of a new ring begin with
directories of their own, and so do those of a deployment that goes over
from one standby to a fleet, or back. The primary's server refuses to run
the turn where its outbox holds no generation its sentinel sealed in it:
the ring is not there. What is refused is mended by another signature.

The primary's sentinel key is one the policy before named: it alone holds
the chain. So the server the ring is on is not taken out by a signature.
It is turned off, the ring moves, and the next policy leaves it out.

What a policy before left in the middle binds under the next one. A
custodian that released its share under a decision of the turn, and was
started under the next policy before that decision was closed on the
server's statement or the move was done, is bound by it until its life has
run out: the record of the decision says until when (`open_until`). It
declines an alarm until then, and no two servers hold shares of one
custodian's in one turn, across policies too. A restore such a decision
came to is closed by the server as any other (ADR 0045, decision 7).

The chains of the turns before the policy are tended closed, each under
the policy it was last tended under and from the custodian's own copy (ADR
0042, "Under the operator's next policy the chain before is tended on"):
their shares are dealt anew with the rest, and go by the count of the
keeper of the turn the ring is in (decision 8). A custodian replaced under
the policy before is replaced under the next, which names the set in force
(decision 9). And what a sentinel reported under a policy before it has
reported (decision 4).

**The certificates the machines present.** A machine reads them as it
starts, and under a policy it may run to that policy's end. On the day one
of them ends the other machines turn this one away; and machines made ready
on one day have certificates that end on one day. Of a fleet whose machines
all turn each other away no move is left: the custodians' words reach
nobody, the lease runs out (ADR 0045), and the model stands. So no machine
starts under a policy that outlives a certificate it presents — its own, or
an authority's beside it in the file. Whoever brings the policy is told
then which certificate it is, and both days, and either has another made or
signs for a shorter time.

### 3. What a fleet server says of itself

Asked with a fresh number, a fleet server answers with a statement, signed
under its sentinel key and under its chip's report, bound to the asker and
the number. It says:

- the policy and the turn it knows, and the serial of the stop list its
  sentinel holds;
- the newest generation it holds whole: its number, its bundle's digest,
  when it was sealed;
- what the machine has: processors and their model, memory in all and
  free, room where bundles are kept, accelerators;
- what it holds of genome keys in shares: for each key and each turn,
  the custodians whose shares those are, and whether the key was
  assembled from them; and, to a custodian, the shares it gave up at that
  custodian's asking: of which turn, under which decision;
- what it is: the primary, standing by, or halted; and, when it has gone
  on, the custodians' words it went on with — as many as give a key
  back, of those its sentinel holds in the turn it went on in. One who
  asks takes a server for the primary only on them: each verifies as its
  custodian's word under the key and the chip the policy pins, to that
  server's sentinel in that turn, each custodian once, and all name the
  generation the move into the turn restored (in the turn the policy
  takes the ring up in, none). A statement is read within the bound that
  many words, at their longest, set; a primary that holds fewer words
  says nothing.

It is asked by those the policy names and by no one else: a custodian,
under its signing key, or another server of the fleet, under its
sentinel's key; and a server does not ask itself. Each of them is
answered no more often than once a second, and a question changes
nothing on the server — but a custodian's question that asks its own
share to be given up (decision 5), which has a pace of its own. The
report is that of the server's own TEE, held by whoever asked to the
server as the policy pins it (decision 1); the signature is its sentinel
key's, over the statement and the report. Neither makes a statement
without the other. What a server does not know it leaves out, and the
statement shows that it did.

### 4. The board

Each custodian keeps a board: for every fleet server the last statement it
verified, when, and how long the answer took.

It asks every server at a pace of its own — a third of `fresh_seconds`
unless it is given another, and never sooner than a second after the
last question came back, for a server answers one asker once in that
time —, each server for itself: a server that is silent holds no other
server's question back, and a question is given up after
`fresh_seconds`. A question that brings no statement leaves the
last statement that verified on the board, where it grows old, and the
board says what the last question came to. What the board is counted by
is the custodian's own: the turn and its primary are those of its log;
the generations, those of its own copy of that primary's outbox, read by
the rule a keeper reads its chain by; the compromise reports, those its
log and its copies of the ring's chains hold (decision 6).

**Filters.** A server that fails one has the score 0, and the board names
the filter:

1. its statement verifies under the fleet entry — kind, measurement, pin,
   firmware floor — to the custodian's own number, and is no older than
   `fresh_seconds`;
2. the newest generation it holds whole was sealed no more than
   `lag_seconds` before the newest in the custodian's own copy of the
   outbox — by the custodian's own record of that generation, whose key
   and bundle the server must name: the time of sealing is the record's,
   not the server's;
3. it has what `rule.resources` asks: of memory, what a program started
   now could have, and of room, what is free where bundles are kept;
4. its `place` is not the primary's;
5. the stop list does not revoke it;
6. it is not the primary of the turn, and its sentinel has not reported a
   compromise in this ring. A policy signed since takes no report back: it
   was signed for a reason of its own, or because the one before ran out.
   The report is of the sentinel by its key, and a server the operator
   trusts again is named with a new one;
7. no move of this custodian's went to it and came to nothing by its doing
   (decision 5) less than a decision's life ago, as the custodian's own
   log records it.

Who a server is comes before what it says: the primary of the turn, and
a server whose sentinel reported, are named so whatever their statements
say. The last filter is counted last, and is named where a server passes
every other. A custodian that cannot read the stop list passes no
server, and neither does one whose list stops everything. A server of
which it holds a compromise report that it cannot read, or cannot hold to
the sentinel's chip because the chip's maker does not answer, is taken
for one whose sentinel reported until that is known; the custodian's log
says so.

**The score** of a server that passes is 1 to 100, in whole numbers:
freshness of its copy, the time its answer took, what it has above what
is asked, and whether its processor is the one the newest generation was
sealed on, each to the weight the rule gives it. The weights add to 100.
The copy has its whole weight at the newest generation and nothing at
`lag_seconds` behind; the answer its whole weight at once and nothing at
`fresh_seconds`, nor where the custodian's clock went back while it came
and could not time it; what the machine has, nothing at just what is asked
and the whole weight at twice that and more, averaged over what the rule
asks, and the whole weight where it asks nothing. The processor the
newest generation was sealed on is the one the statement of the turn's
primary names; a processor that names no model matches none. The parts
are counted in thousandths of a point and their sum is rounded.

**The order.** A custodian signs its board and gives it to the other
custodians when asked. A board is asked for with a number of the asker's
own, under the asker's signing key, and answers that question and no
other: a board given once is not given again as a newer one, nor taken by
another custodian as its answer. It says every server's score and the
name of the filter a server did not pass, the turn and its primary as its
custodian's log had them, and nothing of why. It is taken only under the
policy, of the policy's fleet server by server, and under the signing
key the policy names for the custodian asked.

A custodian asks every other custodian for its board at the pace it asks
the servers at, and is given one no more often than once a second. It
ranks the fleet by the median of a server's scores on the boards that
count: its own, and each board another custodian gave it that is of the
turn and the primary its own log has, and whose question is no older
than `fresh_seconds`. A server that passed no filter on a board has the
score 0 there. Where the boards are even in number the median is the
lower of the two scores in the middle: with two boards, the lower score.
The higher median goes first, and ties go to the lower index. One
custodian that lies moves no median past what the others saw; where
there are two boards it can put a server down, and none up. The filters
a custodian applies are its own, and no board speaks for them: its order
holds the servers that pass them, and no others. The order keeps every
board's score of each server, and of a board that did not count, why.

### 5. Choosing at a trigger: one server goes on a turn

A trigger is what it is today — a compromise report, a heartbeat that
stopped, a stop past its grace — under the sentinel key of the turn's
primary. On it a custodian, by itself:

1. takes its order and asks each server, down the order, for a statement
   now, and waits for it no longer than the rule's `answer_seconds` —
   five when the policy does not say, and never longer than
   `fresh_seconds`: a server that has not answered by then is not chosen
   on this trigger. The servers are asked all at once; one that was asked
   within the second before is not asked again — a server answers one
   asker once in that time —, and a question that is on its way is
   waited for. One that gives no statement is asked again, each time a
   second after its last question came back, for as long as that time
   lasts: a question may come too soon for a server that counts its
   second from when the last one reached it, and an answer may be lost;
2. chooses: among the servers of its order whose statement is of now and
   that pass its own filters as they stand after the asking, the one that
   already holds another custodian's share of this turn, the lowest index
   if there are two; if none does, the first in its order. The
   custodian's own share on a server is no such share;
3. writes `FAILOVER_DECIDED` — the turn, the server, its order with every
   board's score, the facts each filter stood on — before anything is
   released. A trigger on which no server could be chosen is declined on
   the record, with the same facts, and the turn is still to be moved;
4. releases its share to that server, as ADR 0042 has it.

**A share released twice.** A custodian that released to one server and
finds another, lower in index, assembling the same turn with another
custodian's share, moves. It asks the first server to give the share up:
its question for a statement names the turn and its decision, under its
signing key. That server gives up only a share it has assembled no key
with; it destroys it and says so in its statement to that custodian.
What other custodians released to it stays as it is: each of them moves
by the same rule, at its own asking, so that the custodians of a turn
come together on the lowest server whatever the number of shares that
give the key. It marks the decision for as long as it may keep a
share, and takes no share under it while the mark stands — nor one that
was still on its way. On that statement, and on nothing else, the
custodian releases to the other server and records it. Without it the
custodian releases nothing more for the turn until its decision's life
has run out, by which time the server has destroyed what it held
(ADR 0042).

The custodian looks for such a server beside the carrying out of its
decision, which waits for no server but its own: once in the time a
server answers one asker in, among the servers of its order lower in
index than the one its decision went to, by their statements of now and
its own filters. It looks, and moves, only on the alarm it sees now, as
it releases only on it. The move is on its record: the first decision is
closed with the server's statement as it came, and a decision is taken
anew on the same trigger, naming the decision it moved from and what the
choice of the other server stood on. Every move goes down the fleet.

The rule is held where the ring is read from the custodian's log, so
that what releases by the log and what decides by it are both held to
it. A decision of a turn taken while another of that turn bound the
custodian still — closed before its life ran out, with a share released
under it, on no statement of the server it went to — makes the log one
that is not read: the statement is the server's own, under its sentinel
key as the policy names it, under this policy, said to this custodian,
and names that custodian's share of the turn under that decision. A
custodian whom a closed decision binds so declines an alarm, on its
record, until that life has run out. A decision of the turn under a policy
before the one in force binds by its record alone (decision 2): a
statement that closed it was held, when the record was made, to the policy
it was said under.

**A move that comes to nothing on its server.** A restore can fail on the
server a turn went to and nowhere else: the bundle does not open there,
its gate cannot be run, its disk is full. The turn does not wait such a
server's decision out, and does not go to it again and again.

The server lets go. A restore that did not come to the least verdict of
its gate the policy releases on, one its hand could not go on from (ADR
0045, decision 7), or one that could not be done, is signed under its TEE
as a restore that failed. The key is erased with it, and the shares it
was assembled from are no more than shares the server was given: asked by
their custodian, it gives them up.

The custodian leaves. What the server's TEE signed ends the move there at
once: that its restore failed; that what it restored is not what the
custodian released its share for; that the machine is one the policy
releases nothing to, or one the operator's list revoked since. What
nobody signed ends nothing by what it says. It is asked for first, and
what was signed after it: a server whose restore failed holds nothing any
more, and no share comes to it again on that. A server that does not
answer, does not prove itself or takes no share is waited for as long as
what a server says of itself stands, `fresh_seconds`, and left when it
took none in all that time: whoever stands on the way to it can bring
that about, and no more than that, as by cutting the line. Where the
custodian released nothing under its decision, nothing binds it to the
server. Where it did, the server is asked to give the share up as above,
and without its statement the decision stays where it went until its life
has run out.

The record that closes the decision names what the move came to there
(`server_fault`): what the server signed, or what was found by time alone
— it took no share, it had the key and no restore was confirmed, it did
not go on from the one that was. The turn is decided anew at once, on the
alarm that stands, and that server is left out of the custodian's order
for as long as a decision lives (decision 4). After that it may be chosen
again: a fleet whose every server failed once is not left without one to
try. Nothing the operator brought about is put down to a server: no
record names a fault under the operator's stop, nor one found by time
alone where the list in force was issued since the decision was taken.

A generation that restores on no server is left to the operator. No
custodian steps back to an older one of its own accord.

**An alarm declined.** A trigger is declined under the operator's stop
(ADR 0045, decision 3), while a closed decision binds the custodian, and
with no server to go to. It is on the record once for each thing it was
declined for, and the custodian watches on: it counts the primary's
silence from the last word it heard, and not from the decline; a primary
that speaks again ends the alarm; a move the others made is followed. If
the trigger still stands when what it was declined for is over — another
stop list is in force, the life of the closed decision has run out, a
server is in the custodian's order again —, it is decided anew at once.

**Going on.** A destination goes on — its sentinel seals, the model trains
and answers — only on the words of as many custodians as give a key back,
each naming the generation restored there and the new turn (ADR 0042,
decision 11). A custodian gives such a word to one server a turn: the one
whose restore it confirmed under its open decision. Two servers cannot both
have the words of a majority. So one server goes on a turn, whatever
reached the others; a server that restored and was not confirmed destroys
the key and what it restored when its decision ends.

**With a custodian that does not keep to this.** Of three custodians one
may be the attacker's (ADR 0042). It can give its share and its word to
two servers, and if the other two chose differently, each of those servers
holds the words of two custodians. So a server's statement carries the
words it went on with, and fleet servers take each other's statements as
often as they take copies. A fleet server that takes the statement of
another that went on, by the words of as many custodians as give a key
back, in a later turn — or in the same turn at a lower index — halts: its
sentinel stops, the model stops, and what it assembled is destroyed
(ADR 0045, decision 6). Two servers are then at work in one turn only
while they cannot hear each other and one custodian is the attacker's; and
the two sets of words name that custodian twice, which is the record of
its fault.

### 6. After the move

The destination's sentinel continues the chain from the generation
restored and deals what it seals to the custodians. Each custodian records
the continuation, takes up the next turn and watches the new primary's
heartbeat; a trigger there is a trigger of that turn. A custodian that
released nothing follows the others (ADR 0042) and takes up the turn too.

A custodian's word in the new turn names, beside the generation
restored, the alarm the move was made on: the kind of the trigger, the
sentinel it came from, and the digest of that sentinel's record — by
the custodian's own decision, or, where it followed, by the words it
followed. A custodian that released nothing keeps what each word named
with its record of the continuation, and so knows what the genome moved
away from as one that decided does.

The server that was the primary is lost or has halted (ADR 0045). When it
answers again it is a fleet server standing by, and may be chosen in a
later turn once it passes the filters — which one whose sentinel
reported a compromise in the ring does not (decision 4): by a
custodian's own decision on that report, by one word it followed that
names it, or by the report itself, as the custodian's own copy of the
chain of a turn of the ring holds it — under that sentinel's key and
naming that turn. One written under the policy in force is reported on by
the chip and the measurement that policy pins, and armed as it counts
arming; one written under a policy before was held to that policy's pins
when the copy took it (decision 7), and a machine, an image or an arming
changed since takes it back no more than a signature does. A report the
sentinel wrote after the genome moved away from it counts so too, as the
copies carry it, whatever the move was made on.

### 7. The product carries the copies

Every fleet server serves the outbox files it holds — records, bundles,
the custodians' shares — to the fleet servers and custodians of its
policy. Every fleet server takes what it lacks from the primary of the
turn, and from any fleet server when the primary does not answer.
Custodians take records and shares, and no bundle.

A file is kept only when the sentinel's record that names it verifies
under the key of the primary of the turn it was sealed in, and its digest
is the record's. Copying adds files and removes none.

A server gives a file to one its policy names, at its signed question:
the chain by the sentinel that sealed it and the turn it sealed it in,
the file by its name in the outbox, and — for a bundle whose taking
stopped — the byte to go on from. A custodian's question is under its
signing key, and a fleet server's under its sentinel's key: whose key it
is, by the server's own policy and the set in force, is who asks. The
question calls the server by its sentinel. It names no policy, and nobody
by a number: those change from one policy to the next, and the machines go
over one after another (decision 2). A custodian is given no bundle. A
question is answered within two minutes of the time it names, by the
server's clock; one asker is given, of a chain, one file at a time, and
beside it the chain's heartbeat or its compromise report, and no more than
two bundles are given at once unless the server's host says otherwise. A
file the server does not hold is answered so, and the asker takes it
elsewhere.

A holder takes, pass after pass, what it lacks of each chain it keeps a
copy of: the newest heartbeat the chain's sentinel said in the chain's
turn, its compromise report, its records from the generation the
heartbeat names down to the chain's first, the lineage the heartbeat
names by its digest where it names one (decision 9), the shares each
record names, and — a fleet server — the bundles of the generations a
failover under the policy may restore by that heartbeat (decision 8 of
ADR 0042), the newest first. It asks the server whose sentinel sealed
the chain first, and the other servers of the fleet in the order of
their indices. Where the chain of a later turn begins, the custodians'
words beside the shares of any of its generations say: with the
generation after the one restored in that turn. What is before stands in
the chain of the turn before, and a holder asks nobody for it in this
one. Every record, heartbeat and report it keeps is under that
sentinel's key, of that turn of the ring (decision 2), and reported on by
the chip and the measurement the policy pins for it; every other file by
the digest a record or the heartbeat names. Which chains a holder keeps is
its host's to say: the chain of a turn is its primary's, as the
custodians' records of the ring have it. Each chain is taken on passes
of its own: its heartbeat on one, from the server whose sentinel seals
it, and on another, from the other servers, while that one gives none or
its answer is late, by the time from one pass to the next; its other
files on a third. Of the other servers all are asked for the heartbeat,
and the newest is kept: the last one a primary said before it was lost
is with whoever heard it, and coming to a custodian late, by way of
another server's copy, it would have the silence counted anew. A server
that has not begun to answer within the rule's lease — the primary of a
turn that is gone — is waited for no longer: a holder whose copy is
behind takes the rest of the chain from the others. For three times as
long as it was waited for it is asked for nothing but the heartbeat of its
own chain, and after the others from then on, until it answers again; a
server that refuses a question has answered.
So one that is gone has no more than a part in four of the time a chain's
files are taken in, and holds up no heartbeat of another server's: the
newest of every chain, the first of a new turn's among them, reaches the
holder at its pace; a custodian counts the lease of a turn's sentinel by
the heartbeats its copy holds (ADR 0045, decision 5).

A bundle comes into a copy beside the outbox's files, under a name no
reader of them looks at, and stands under its own name only when all of
it came and it is what the record describes: its SHA-256, its size, its
header. A taking that stopped is gone on with from where it stopped;
what came whole and is not the record's bundle is removed, and a file
under the bundle's name that is not the record's bundle does not keep
the bundle out.

### 8. Destroying old shares

A custodian destroys its shares of a generation only when a newer one is
held whole, by statements it verified itself, on two fleet servers or
more, in two places or more, the primary not counted. What it retains
regardless is unchanged.

Its board counts what the fleet holds whole, by the filters that are
about a statement: a server counts that is not the turn's primary, whose
sentinel reported no compromise in the ring, whose statement the
custodian asked no longer than `fresh_seconds` ago, whose newest
generation held whole is one the custodian's own record names by its key
and bundle, and that the stop list does not revoke. How far behind a
copy is, what a machine has and the place are the choice's. Each place
reaches the newest generation its servers hold whole, and what the fleet
holds whole is the second place from the top: two places hold that
generation or a newer one, so a place lost leaves one that does. A
server that stands where the primary stands counts, as one place; the
primary does not. The custodian keeps what opens that generation and the
`retain_generations` − 1 before it, as it keeps on a standby's word.

The keeper of the turn the ring is in destroys, over the chains of the
turns before, which the custodian tends closed: a generation's number
goes on from one turn to the next. A server a move went to can seal and
be lost before the move is done; once the turn went to another, what it
sealed goes by the same count. The keeper destroys nothing while a decision
of that turn is open on its log — the move needs what it restores — or
while the operator's stop is in force for the ring (ADR 0045). The
record of a destruction names the turn, and every server counted with
the statement the custodian verified.

### 9. A custodian replaced under a fleet

A lost custodian is replaced under a fleet as without one (ADR 0042,
decision 8): by the next machine of the policy's reserve, in the
operator's order, with every generation of every chain the custodians
that stay hold dealt anew, and no key assembled. The set in force and its
lineage are the ring's and not a turn's. No policy is signed for a
replacement (ADR 0042, decision 9), and a move does not take the ring
back to the set the policy names. The operator's next policy names the set
the replacement left, with the machine that came in, and what the
replacement dealt is its members' under that policy (ADR 0042, decision
9). A machine that comes in under the next policy takes the records of the
ring's turns before it from its dealers, as those of a chain before a
policy of one standby (ADR 0042, decision 11).

What a re-dealing has a custodian destroy goes as its shares go
(decision 8): a share it kept, past the policy's count; the key of a
share whose sharing the re-dealing replaced; the keys it offered there,
once the re-dealing is over for it. The keeper of the turn the ring is
in destroys them, over the chains of the turns before, while no decision
of that turn is open and never while the operator's stop is in force for
the ring (ADR 0045), and the record names the turn: that keeper alone
reads the stop as it stands, at the measurement the turn's primary
attests. A re-dealing is over by the count only once what the custodian
keeps no longer reaches back past that turn's chain, for the generations
of the turns before were dealt to sets that keeper does not see.

A custodian's handshake with a fleet server carries the lineage of its
set in force, as its handshake with a standby does (ADR 0042, decision
9). The server holds each lineage it is given to the policy as the
standby does — every statement to its maker's signature and to what its
report claims, the machine that came in the next of the policy's reserve
in the one place that changed — and takes the furthest it is shown; a
lineage that shows the set it holds, or one before it, takes it nowhere.
From then on it takes shares and words from the machines of that set
alone. The copies carry the lineage too: a holder takes, with a chain's
newest heartbeat, the lineage that heartbeat names by its digest
(decision 7), and a fleet server holds it to the policy when it takes it.
The sentinel of the server that goes on keeps the lineage its server
holds in its outbox before it seals, and deals to the set it shows; in
the turn it learns a set the custodians' words show, as without a fleet.

Two limits are the models' (`formal/README.md`, part nine). A move that
comes before the re-dealing can be shown — before as many members as the
threshold have recorded that it stands — finds no lineage to take, and
the next turn deals to the set before the replacement, the lost machine's
place to the lost machine, until the custodians' words show the step.
That is ADR 0042's window ("One custodian at a time"), and the fleet does
not widen it: a primary without a fleet deals so too, and the custodians
destroy their shares of what was dealt then as of any other generation
(decision 8). And the lost machine with one more machine of the set
before the replacement holds two shares of the old sharing, past the
threshold as two custodians lost at once are (ADR 0042): a fleet server
that holds nothing past that set takes the two for it and goes on, and
what it seals is theirs until a custodian that stayed, or a copy past the
replacement, shows it the lineage. The lost machine's words then count
for nothing, and the server halts as without the lease (ADR 0045,
decision 5). A server whose copies reach past the replacement is not
taken so.

### 10. The console

The console shows the fleet from the custodians' boards: each server's
score and the filter it failed, the primary, the first in the order and
why, the last move under the policy and its reasons, the custodians heard.
A fleet policy is signed on the person's computer, as the stop list is
(ADR 0039).

## What it rests on

- Redundant capacity, a switch to it that keeps the function, and
  restoration on systems segregated from the source: Regulation (EU)
  2022/2554 (DORA), Articles 11(2)(a) and (c), 11(6), 12(3) and 12(4), as
  `docs/compliance/banking.md` maps them.
- A chip's answer to a fresh number: RFC 9334, section 10.2. The
  custodian is the Verifier and the Relying Party of what it decides on.
- A key in shares, under dual control, in independent places: NIST
  SP 800-57 Part 1; SP 800-152, sections 6.7.4 and 6.7.5.
- No standard gives a rule for choosing among attested destinations. The
  rule here is held by the formal models of part nine
  (`formal/README.md`) and by the record on hardware.

## What it assumes

- Of three custodians one may be lost or compromised at a time (ADR 0042).
  With none compromised one server goes on a turn; with one compromised,
  one server is at work a turn once the fleet servers hear each other
  (decision 5).
- A fleet server proven by its chip runs the code its measurement names.
- A fleet entry is one machine's where the server's report names its
  chip. On EC2 the report names none, and a file sealed there opens on any
  guest of the same launch measurement and guest policy (ADR 0038): the
  entry there names the provider and a floor under the firmware, and what
  tells its server from another is the sentinel's key alone.
- A `place` is the operator's signed word. Where the chip's evidence names
  a region, the pin holds the server to it.
- Every server that passes a custodian's filters is the operator's own:
  which of them is taken changes how fresh and how fast the model comes
  back, and not who holds it.
- Right after a move the first generation of the new turn is on its way
  from the new primary to the other servers. Until one of them holds it
  whole, none passes the filter of the copy: an alarm is declined and
  waited out, and the model stands until the new primary is back. Nothing
  is destroyed meanwhile (decision 8).

Two servers lost one right after the other, two custodians lost at once,
links cut between clouds, a policy changed with no custodian started again
and larger models are stage 5 of the plan.

## Consequences

- ADR 0012's bound — "the number of hops a genome can make is bounded by
  the number of policies the operator signs" — becomes, under v5: a genome
  moves among the servers its operator signed, by the rule the operator
  signed, while the policy is in force and no stop stands.
- The places in the code that read the one `standby` read the destination
  of the turn. `CheckNotSpent`, `Progress` and the rollback guard go by
  serial and turn.
- `KNOWN_ISSUES.md` 21 and 22, `docs/operator/07_failover.md` section 6
  and `docs/operator/06_cross_cloud_restore.md` change with the record.
- Every server of a fleet is provisioned before the operator signs: its
  sentinel key sealed on it, its statement verifying.

## Alternatives considered

- **The primary's sentinel names the next server.** Rejected: the primary
  is what is attacked, and ADR 0012 holds that it cannot choose.
- **The operator's order alone, as the reserve is gone through.**
  Rejected: a server high in the order with a stale copy, or under the
  floor, would be tried first; and the plan asks for verified facts.
- **The custodians agree on one destination in a round of their own
  before any releases.** Rejected: more messages at the moment of a loss.
  What must be one — the server that goes on — is one without it.
- **A fleet under one authority.** Rejected: one machine that can be
  destroyed.
- **Each custodian by its own board alone.** Rejected: shares would part
  more often, and one board is one view; the median stands against one
  that lies.

## Implementation

In the order of the stage's page: the models of part `ring` before code;
the policy; turns; the statement; the board; the choice; the copies; then
ADR 0045's hand, stop and lease; the destroying rule; the replacement
under a fleet; the kit `scripts/hardware-test/fleet-ring/`; the
console's screen. The status becomes Accepted with the record on
hardware.
