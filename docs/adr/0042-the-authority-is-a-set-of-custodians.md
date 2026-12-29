# ADR 0042 — The authority is a set of custodians

**Status:** Accepted, 2026-11-28. Extends ADR 0010, 0011, 0012, 0017, 0029,
0030, 0032 and 0041. Supersedes
[ADR 0016](0016-escrow-key-sealed-to-the-release-host.md) where it offers no
automatic re-provisioning; how a host seals its own keys stands. Extended by
[ADR 0043](0043-the-sentinels-arming-is-on-the-record.md). Under a policy that
names a fleet, amended by [ADR 0044](0044-a-fleet-and-a-rule-the-ring.md) and
[ADR 0045](0045-the-stop-halts-the-ring.md).

## Context

A release authority of one machine holds the escrow key that opens every
generation's key. Who takes the machine has every key. When it is gone, a person
brings it back from the operator's recovery envelope
([C28](../../VERIFIABLE-CLAIMS.md#c28)).

Four things are asked instead. No one machine is enough to take a key. The loss
of one does not stop a failover. The others replace it without a person. Only a
person stops them.

## Decision

The release authority is n custodians. Each holds one share of every
generation's key. Any k of them, each deciding alone, give the key to an
attested standby; k − 1 give nothing. When one is lost, the others make every
share anew with a machine of the reserve. The key is assembled only in the
standby that restores.

| Machine | Holds |
| --- | --- |
| Primary, with its sentinel (`acpctl sentinel watch`) | nothing that opens what it sealed |
| Custodian (`sagvd`) | its signing key and the keys of its shares, sealed to its host; its audit log; its copy of the outbox |
| Reserve (`sagvd`) | its signing key and its escrow key, until it takes a place |
| Standby (`acp-bootstrap`) | its copy of the outbox; a genome key only while a decision behind it is open |
| Operator | the key over the policy and the stop list |

The outbox is the directory the sentinel writes
([ADR 0012](0012-sentinel-and-policy-driven-failover.md)); the operator copies
it to the custodians and the standby. A machine holds a generation whole when it
has its record and, with the digests the record names, its shares file and its
bundle. A place is an index of the set, 1 to n. The set in force is the
policy's, or the one the last re-dealing left (decision 8).

### Decision 1. The key of each generation is split when it is sealed

The sentinel seals each generation under a fresh key, splits the key into one
share for each custodian, and erases it with all the splitting used. The
custodians have no long-lived key in common. The record of a generation names
the file of its shares by digest, and a custodian holds its share to that file
and no other.

### Decision 2. Shamir's scheme over the scalars of P-384, threshold two or more

The field is the scalars of NIST P-384, of prime order q. The key's 32 bytes,
read big-endian, are the integer K. The sentinel draws two polynomials of degree
k − 1: F with F(0) = K, and G with G(0) = t, where t and every other coefficient
are uniformly random. The share of the custodian with index i, 1 ≤ i ≤ n, is the
pair (F(i), G(i)). Any k shares give K by interpolation at zero; with k − 1
every value of the key is equally likely. The scheme's name is
`shamir-pedersen-p384-v1`. Secret values are worked with in constant time: in
the field by additions alone, and for the commitments by the standard library's
scalar multiplication (`internal/genome/keyshare`).

### Decision 3. Every share can be checked, and the check tells nothing of the key

The seal record carries commitments to the coefficients, E_j = f_j·P + g_j·H for
j from 0 to k − 1. P is the base point of P-384. H is a point whose logarithm to
the base P nobody knows: RFC 9380's `P384_XMD:SHA-384_SSWU_RO_` on a fixed
label. A share (s, t) with index i is valid when s·P + t·H = Σ i^j·E_j. These
are Pedersen's commitments: E_0 is uniformly distributed whatever the key is.
The sentinel signs the record and the primary's chip quotes it
([ADR 0017](0017-limits-on-the-primarys-word.md)). The shares made in one act
are a sharing, named by the digest of its commitments.

### Decision 4. Each share goes to its custodian in an envelope of its own

Beside a bundle the sentinel writes the shares document,
`vault-genome/key-shares/v1`. Each share is encapsulated to a key its custodian
named for it, under that key's suite (ADR 0029, ADR 0030), and bound to the key
ID, the sharing, the index, the threshold and the number of shares.

#### The custodian's word

A custodian opens its envelope, checks the share, records `KEY_SHARE_HELD`, and
answers with a word (`vault-genome/custody-word/v1`): the policy, the
generations it holds, those it could not take, and the public half of a key pair
made for its next share. The sentinel asks all custodians at once. It takes a
word only

- signed by the custodian the policy names, under the policy the sentinel deals
  by;
- with its TEE's report at a measurement pinned for that custodian;
- with a higher number than the word held;
- with a key of the same family of suites as its escrow key in the policy, and
  neither that key nor another custodian's.

A share goes to the key of the newest word, or to the custodian's escrow key of
the policy while there is none. The word stands beside the share, so whoever has
the policy sees whose key it went to. A key is named by its tag (`escrow_key`),
64 bits of its digest.

The heartbeat names, for each custodian, the newest generation it holds and the
word held of it. A sentinel started again takes those words without asking the
chips' makers again, and holds any other to all of the above. Before it
continues a chain it asks each custodian once.

The policy gives a machine's launch measurement (`tee.VerifierSpec.Pinned`). One
registry of verifiers, the same file on the primary and the custodians, gives
the rest. The families are `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp` and
`azure-sev-snp`; no program runs under a policy that pins a custodian on
another.

A word beside a share, given under this policy or one before it, is held to the
machine the policy in force names in that place: its signing key, and a
measurement it pins, as the report claims it. A generation with a share at
another machine's key is not released: the custodians say so, and the sentinel
seals the state anew.

#### A fault, and what is none

A fault is what a custodian finds against what it was dealt: a shares file that
is not what the record says; a dealing not to the set the record names; an
envelope to a key destroyed or never had; a share that does not open or check;
the key of a share it took gone, with no destruction on its log. It records
`CUSTODY_FAULT` once and names the fault in its word. The sentinel seals the
state anew under a new key.

It is no fault when the custodian's copy holds another file than the record
names: whoever carries the copy can put it there, and at a failover the
custodian takes the file from the standby. Nor is it one when a chip's maker did
not answer, a file or key could not be read, or the set is not known yet. The
custodian says why when the reason changes, and tries again at every pass.

The sentinel seals anew once for a fault. That custodian's next fault counts
only after it has held a generation again, and waits a minute, then twice as
long each time, a day at the most. Two days without one, or a new run of the
sentinel, start the count over. The heartbeat names a fault that waits.

### Decision 5. A custodian is a release authority that holds shares

A custodian watches the primary as one authority does (ADR 0012) and decides
alone, on the sentinel's records, the trigger, the quarantine, the policy's
window and the stop list. It records `FAILOVER_DECIDED` before anything moves.
Then it gives the standby its share by the attested release of ADR 0009 and
ADR 0029 (`KEY_RELEASE_AUTHORIZED`, with the purpose of a share). No custodian
sees another's. Its watch waits on nothing else it does: it sees a failure
within the heartbeat's timeout and one look.

| State | Begins | Ends |
| --- | --- | --- |
| Watching | at the start | with a trigger the policy allows |
| Open | with `FAILOVER_DECIDED`. For `decision_seconds`, by its own clock, the custodian releases or refuses and waits for the receipt | with a receipt it confirms, or with its time |
| Restored | with the restore on the log. The policy serial is spent: one serial, one failover | never; it tends the standby's chain (decision 11) |
| Not completed | with `FAILOVER_NOT_COMPLETED` | at once, watching again. A trigger that stands is a new decision |
| Following | with `CHAIN_CONTINUED` and `followed_by`, when the others' words show the restore | never (decision 11) |

Started again, a custodian goes on with the open decision on its log, and closes
on the record one whose time ran out. It counts the silence from its start, and
takes nothing older for the sentinel's word than the last heartbeat it counted,
which it keeps beside its log.

It confirms a receipt by the releases on its log, and releases again only on a
trigger it sees then. When the standby lacks its share, or names no key, it
comes again, each time after twice the wait, for as long as its share would
still be kept there. A release under an earlier decision of its own counts when
both are about one alarm: the sentinel's words they were taken on lie no further
apart than a decision lives. Else it refuses the receipt, and moving to that
standby takes a new policy.

### Decision 6. The standby checks each share, combines k, and names the releases

#### The shares

`acp-bootstrap` takes a share only from a custodian of the set in force: under
its signature, in its own handshake, with its index. From each it keeps the
latest share of each sharing, of four sharings of a key at the most. It takes a
whole key from nobody.

It holds a share to the commitments its token names, never to a record of its
own, and counts shares together only when their tokens name the same: with fewer
than k custodians in an attacker's hands, what k tokens agree on is the
record's. From k shares of one sharing it interpolates K and t, requires K below
2²⁵⁶, E_0 = K·P + t·H and the key's tag in its ID, and restores.

| A share that | The standby |
| --- | --- |
| does not check | names it in the receipt, with its custodian |
| checks, and with others gives another key than the ID names | records its sharing as giving no key |
| has the token ID of another custodian's release | takes nothing, and holds it against the custodian |
| comes when the key is assembled | checks it, and signs a receipt that names it as late |
| comes when its decision is closed by the standby's count | takes nothing, and holds it against nobody |

The receipt (`vault-genome/restore-receipt/v2`) names each release. A custodian
confirms the restore only by a receipt that names its own, as used, late or
refused.

#### The generation the standby names

Copies of the outbox can differ by a generation, so the standby names one: the
newest it holds whole. Its answer to a handshake names the key, and its chip's
quote commits to the name. Each custodian holds that generation to its own
checks.

| The custodian | when | and |
| --- | --- | --- |
| vouches | the record is under the policy's sentinel key and its pin of the primary, dealing and share are valid, and the generation is no newer than the sentinel's last word, within `max_rpo_seconds` and outside the quarantine | releases its share |
| refuses | one of these fails, the generation is not of its chain, or it holds no share of it | signs a refusal |
| cannot say | something named did not come or is not the sentinel's, a file or key could not be read, or a chip's maker did not answer (`tee.ErrUnreachable`) | records `KEY_RELEASE_DENIED` with the reason, and comes again after twice the wait |

A newer generation held whole before a key is assembled takes the name, and the
older shares go. An assembled key keeps its name.

A custodian takes the records it lacks from the standby
(`GET /v1/genome/outbox`), in the order of the chain, and a file that verifies
in place of one that does not. Where the policy pins the primary, only a record
with a chip's report under that pin enters its copy; one under the sentinel's key
alone is refused when named, and past it the custodian cannot say. A custodian
needs no bundle. It may release shares of several generations under one decision,
to that standby alone.

#### The sentinel's last word

The answer also names, under the same quote (`RecipientChallengeV3`), the latest
heartbeat the standby has read and its report of a compromise, each by file name
and SHA-256. The custodian fetches each
(`GET /v1/genome/outbox?name=FILE&sha256=DIGEST`) and holds it as a word of its
own copy: a later one that passes is the last word. When one that was named
cannot be had, the custodian cannot say. So whoever stands between them can
delay a failover, and cannot turn it back to an older generation.

On a later `stopped`, unless a report of a compromise is the last word, the
custodian stands down and refuses nothing: with `stopped_grace_seconds` 0 while
the standby names it, else until the grace has passed since the custodian
learned of it.

#### Handshakes, and the life of a share

The standby answers a handshake once, and only one dated within five minutes of
its clock; it remembers it for twice that. Each signer has its own part of the
table: past 64 outstanding its oldest gives way, past 1,024 remembered its next
wait.

A token says for how many milliseconds more its decision is open
(`decision_open_ms`). The standby keeps the share that long, `decision_seconds`
at the most, by its own clock from its answer to the handshake. So a key is
assembled only while the decisions of k custodians are open at once. It stays
while one of them is open, and a failed restore is tried again. When the last
closes, the key and its shares are erased; later releases assemble it anew.

#### What is final

Final for a custodian is only what the standby's TEE signs, at the measurement
the share was released to: the receipt, or the word that the restore failed
(`vault-genome/restore-failure/v1`). On anything else it asks again until its
decision closes. It reads 4 MiB of an answer at the most, a file of the outbox
within the bound of its kind, and follows no redirect.

#### Under a quarantine

The cutoff is the sentinel's last word in the standby's copy less the
quarantine. Custodians refuse what was sealed after it. The standby names the
newest generation sealed by then that every custodian keeps: one of the newest
`retain_generations` or of the standby's window, else the anchor (decision 9).
What it says it holds whole is still the newest it holds.

#### The standby steps back

A refusal (contract `release_refusal`, schema version 1) is on the custodian's
log as `KEY_RELEASE_DENIED` before it is sent, and is given again when it did
not arrive. The standby counts one that

- a custodian of the set in force signed, under its index;
- names the standby's measurement, the key named, and the request, decision and
  recipient key of an unused handshake;
- has a reason, and an ID of its own;
- says that its decision is open, `decision_seconds` at the most.

A custodian has one word on a generation: share and refusal replace each other.
When n − k + 1 refusals of the generation named stand at once, k shares cannot
come. The standby erases what it holds of it and names the next older one it
holds whole, whose key is assembled only while those refusals stand. It steps
back from eight generations at the most, then names nothing and waits for the
operator, and never from an assembled key. The receipt names each generation
stepped back from with its refusals (`custody.stepped_back`); a custodian that
confirms it holds them to its policy, the set in force and its own log.

### Decision 7. The policy names the custodians, the threshold and the reserve

`vault-genome/failover-policy/v3` is a policy with the section `custody`. A
policy without it stays v1 or v2 to the byte: one authority, one escrow
envelope. With or without it, a policy that names the sentinel's arming is v4.

| Field | Meaning | Bound; default |
| --- | --- | --- |
| `threshold` | k | 2 to n, and more than half of n: 2 of 3, 3 of 4, 3 of 5, not 2 of 4 |
| `custodians` | the machines, by index | 255 |
| `reserve` | machines provisioned the same way, in the order they are taken | 255; none for k of k, where fewer than k would be left to deal |
| `retain_generations` | how many of the newest generations a custodian keeps | 1 to 32, under a quarantine 30; 2 |
| `decision_seconds` | the life of a decision and of a share at the standby | 1 s to 24 h; 15 min |
| `lost_seconds` | how long without an answer until a custodian is held lost | 1 s to 24 h; 5 min |

A machine has `index` (not in the reserve), `signing_key_id`,
`signing_public_key`, `signing_alg`, `escrow_public_key_pem`, `kind`,
`measurements`, `endpoint` (https, or http to loopback) and `place`, the name of
where it stands. `sagvd identity` prints what the host knows of it.

A policy is refused when a field is out of its bound; when two machines, the
primary and the standby among them, share a signing key, an escrow key or an
endpoint; and when k or more machines, the reserve counted, name one place or
are of a family whose sealing key is not one machine's (`aws-sev-snp`,
[ADR 0038](0038-ec2-sev-snp-under-a-vlek.md); `aws-nitro`,
[ADR 0036](0036-the-nitro-enclave-as-a-key-release-destination.md)).

The custodians decide alone, and two sets of k share a member only when 2k is
more than n. Without that one set could go on with the standby and another with
the primary.

### Decision 8. A lost custodian is replaced by the rest, and every share is made anew

The custodians that stay deal every share anew, to themselves and to a machine
of the reserve. The key is assembled nowhere. An old share combines with no new
one, and once the old ones are destroyed the lost machine's share opens nothing.
No custodian is restored, and its escrow key has no recovery envelope: what
comes in is an attested machine the operator named.

#### Lost

In every round, a sixth of `lost_seconds`, each custodian asks every other, with
a number of its own, and takes an answer only under the other's signing key and
its TEE's report. Another is lost when a question asked more than `lost_seconds`
after the first of an unbroken run of unanswered ones is unanswered too. The run
starts over when more than half that time lies between two questions, and at an
answer whose report could not be checked because the chip's maker did not
answer. A refusal over HTTP is silence. A question is answered once, and only
when dated within a round of the clock of the one asked.

`CUSTODIAN_LOST` is on the log before the custodian says so. `CUSTODIAN_HEARD`
ends the holding: the other answered or was replaced, or this one was started
again. Custodians under the operator's next policy and the one before hear each
other.

One holding starts nothing. k holdings of one machine lost, by custodians of the
set in force under one policy, given to new numbers, are the decision. The
operator's signature removes a custodian too.

#### Removed by the operator

`acpctl stop issue` with `--remove-custodian` puts a removal into the stop list
([ADR 0010](0010-operator-stop-and-recorded-refusals.md)): the policy, the place
and the signing key ID. Every custodian reads the list in every round and holds
that machine lost, whatever it answers; its log names the list. A newer list
without the removal, or a replacement, ends this holding; a restart does not. An
older list, another of the same serial, or one that cannot be read changes
nothing. It is asked about no other custodian.

#### A re-dealing held back

A member that answers and takes no part holds back the generations dealt anew,
which the lost machine's share still opens with another. After `lost_seconds`
every machine says which generations wait, for whom and for what. The remedy is
a removal or, where a custodian that stays accepted the openings of the
re-dealing held back, the operator's next policy.

#### Who comes in

The next machine of the reserve, in the operator's order. It answers a
custodian's signed question with an offer: the re-dealing, that custodian and
its number, and a key made for one envelope, the custodian's opening or its
sub-share of one generation. The custodians that stay offer each other keys in
the same way. A dealer seals only to a key offered to its own question for that
envelope. A member offers one key for an envelope however often it is asked, and
none once it is destroyed.

A member destroys its keys of a generation when it can get no share of it there
any more, and all of them when the re-dealing is over for it, each on its log
first (`KEY_SHARES_REDEALT`, act `spent`).

#### Re-dealing

| Step | Who | What |
| --- | --- | --- |
| 1. Opening | every custodian that stays, k at the least | a dealing of no generation; names the sharings it holds that re-dealings made |
| 2. Openings accepted | every member of the new set | names the openings by digest. With all members' acceptances the re-dealing can stand |
| 3. Dealing | every dealer, each generation once | deals the two halves of its share by fresh polynomials of the new threshold: a sub-share to each member, with commitments to the coefficients |
| 4. Shares accepted | every member | checks each sub-share against the dealer's commitments and against the commitment to the dealer's old share, computed from the sharing replaced; joins them by interpolation weights; names the dealings and the new commitments |
| 5. In force | each member for itself | puts the generation in force, destroys its old share, records both (`CUSTODY_SET_CHANGED`) |

The first commitment of the new sharing is the old E_0, so anyone can see that
the key is the same. A second, different dealing of a generation is its dealer's
fault. A statement has one canonical form and is named by the digest of what was
signed.

#### When the new shares stand

An acceptance says that its signer holds its checked share of each sharing
named; it binds nobody. The acceptances of all members, saying the same, are the
certificate. A member puts a generation in force on its certificate once the
re-dealing stands for it, and keeps both shares until then. A member with a
fault on its record of the re-dealing accepts nothing more of it.

#### More than one re-dealing of a set

The re-dealings of a set have an order: a renewal, then the machines of the
reserve in the operator's order. One comes to stand for a custodian on the
certificate of its openings, while no other does. For every later one the
custodian opened, it first needs another dealer's signed record that the earlier
stands for that dealer. From then on it takes part in no other of the set, and
destroys its shares of a generation there when it puts the generation in force.
So of two re-dealings at most one comes to stand among those who deal in the
later.

#### Of re-dealings that replace different machines

A custodian accepts the openings of re-dealings that leave one certain custodian
out and of no others, for good. It takes no acceptance back, and opens none
whose openings it cannot accept. The machine that comes in accepts them after
every dealer. A machine may take part in several re-dealings to one machine of
the reserve; only its own decision opens one.

When the machine that comes in is silent for longer than `lost_seconds`, a
custodian opens the next replacement into the same place with the machine after
it, and says so. Silence is three rounds in a row or more without an offer or
the contents of its parcel, the last more than that time after the first. A
machine that says the operator's stop stands is not silent.

#### What the rules do not give

Where the custodians that stay in two such re-dealings accepted different sides,
neither comes to stand. Nothing is destroyed, every generation opens by its old
sharing, and a failover gives the key. The operator's next policy makes the set
whole.

#### How the statements travel

A statement is taken as its maker's, by signature and report, whoever carries
it. A machine has a parcel for the others: its own statements, each once its log
has it, and the dealings of others it keeps, so a dealer that gives two members
two dealings is shown wrong to all. In a round a machine asks for the offers it
lacks, fetches from all members at once, and takes its turn. Loss, repetition
and order change only the time.

A machine takes part only in a re-dealing to a set it is of, with a machine of
the reserve later than the last that came in, and only of a set it knows to have
been in force: by the policy, by its own log or, for the machine that comes in,
by the lineage its asker shows it.

#### What a re-dealing deals anew

A generation is dealt anew from the newest sharing that every dealer holds a
checked share of, in force for it or not. An opening names, in order and with
commitments, every sharing its dealer holds of a generation that a re-dealing
made; a generation left out is held by what the sentinel dealt. Of the sharings
the dealer in the lowest place names, the last that all others name is taken.
Without one in common the generation is not dealt, and nobody is at fault. Nor
is one dealt that the sentinel's record names as dealt to the set this
re-dealing makes. The rounds go on after the re-dealing stands, for what the
sentinel deals to the old set meanwhile.

Nothing of a generation is taken without the sentinel's record of it. A dealer
is wrong, for every reader alike, when its dealing names a sharing its opening
does not name; another than the record's, where its opening leaves the
generation out; one of another key; or a generation the sentinel dealt to the
set the re-dealing makes. Dealings from different sharings join into nothing and
show nobody wrong. When a generation comes in force, a member destroys what it
keeps of it from the re-dealings before.

#### A failover during a replacement

A custodian releases every checked share of the generation it holds, each named
by its sharing, the four newest at the most: the old one until it destroys it,
the new one from its check on. At every moment k working custodians hold shares
of one sharing, so a failover waits for no certificate.

#### A sub-share that does not check

A member dealt a sub-share that does not open or check signs an accusation: the
dealing, the generation, and the private key of that one envelope. Whoever has
the dealing opens the envelope and judges. The dealer is wrong when the envelope
does not open, the sub-share does not check, or the dealing alone shows it. The
accuser is wrong when the sub-share checks, or the dealing deals no such
generation. Nobody is when the key is not that of the accuser's offer, or the
judge lacks the commitments. Who is wrong is on every custodian's record,
nothing of that re-dealing is put in force, and the old shares stay.

#### Under the operator's next policy

What a re-dealing made outlives its policy. The next policy inherits the
re-dealing whose set it names, each machine in its place, when every member's
acceptance of its openings and k members' in-force records hold to the signing
keys the next policy names and to measurements it pins. It is no step of the
next policy's lineage. Of a generation dealt to an earlier set only what that
re-dealing dealt anew is released. A next policy with another machine, key or
measurement in a place inherits nothing the machine before accepted. For another
machine, which is another signing key, the sentinel seals the state anew
(decision 9). A re-dealing under way goes on for each member that took part in
it, and asks none of the next policy's reserve in.

### Decision 9. The next generation goes to the new set, and what is not needed is destroyed

#### The lineage

The lineage shows the set in force: the policy's custodians and every re-dealing
that came to stand since. A step has the re-dealing, every member's acceptance
of its openings, and the records of k members that it stands for them. It deals
anew the set the step before made, and brings in the machine the reserve has at
its rank.

- **The sentinel.** A custodian's word names the re-dealing its set came by
  (`in_force`) once it can show it. The sentinel asks that custodian for the
  lineage, takes one that carries its own further, and keeps it in the outbox
  before it deals by it.
- **The standby** reads it in its copy of the outbox and in handshakes
  (`custody_lineage`) whose signature verifies. With a reserve in the policy it
  needs the custodians' registry of verifiers (`custody.custodian_verifiers`).
- **The machine that comes in** is shown it by the custodian that asks it.

From then on each hears that set and no other, and the standby drops what the
replaced machine gave it. A sentinel started again deals to the set its outbox
shows; the lineage its last heartbeat names (`lineage_sha256`) it reads without
checking the reports again
([ADR 0043](0043-the-sentinels-arming-is-on-the-record.md), decision 6).

#### A record is held to the set it names

| The set the record names | The custodian |
| --- | --- |
| the policy's, or one of its own lineage | holds the whole dealing to it |
| one in which another machine had its place | takes nothing, and finds no fault |
| one it does not know yet | records nothing, says so, tries again |
| at a failover, one it does not know, or of a later policy | holds its own place, and refuses when that is not its own; the others are their custodians' to hold |

The sentinel seals the state anew for a new set, though the state did not
change, once it has asked that set for its words; the same when the next policy
puts another machine, which is another signing key, in a place. So the newest
generation is always dealt to the machines in force. Each costs one of
`retain_generations`. Another measurement for the same key seals nothing anew.

#### What is kept

A custodian keeps what opens the newest `retain_generations` generations, the
standby's window (the generation the standby holds whole and the
`retain_generations` − 1 before it), and everything later than that. Under a
quarantine it also keeps everything from the anchor on.

The anchor is the first generation of the run that has the newest generation
older than the quarantine at the sentinel's last word. A run is what the
sentinel seals, one generation after another, within one segment of time.
Segments are counted from the Unix epoch; each is the quarantine divided by 62 −
2 × `retain_generations`, rounded up to the nanosecond.

A word and an opening name 64 generations at the most. A custodian that holds
more names the newest `retain_generations`, the standby's window, the anchor and
the first of every later run. After a failover it names its sentinel's chain
and, of the closed one, the newest that fit.

#### What is destroyed

A share is gone when the private key of its envelope is, since the envelope is
in every copy of the outbox. `KEY_SHARE_DESTROYED` is on the log first; what was
not carried out is finished at the next pass.

| What goes | When all of this holds |
| --- | --- |
| A key past the count | every generation it may open is past what is kept; the sentinel has dealt to a later key of the custodian; the custodian's log has had a generation of a later key for as long as the quarantine, by its own clock; the standby holds whole a generation so late that none of them is in its window |
| A key whose shares were replaced | the copy of the outbox shows all the sentinel dealt to it, and that it deals to a later one; all of it is in force by a re-dealing, whose shares the custodian keeps. The record names them (`replaced`), and no standby's word is asked |
| A share a re-dealing made | as the first row, without its second condition |

What a key may open is read from the sentinel's records in the copy, the
custodian's own log and, when neither says, the last generation before the copy
begins. Taking records out of a copy can delay a destruction, never bring one
about. The escrow key of the policy goes in the same way.

The custodian asks the standby at `POST /v1/crosscloud/holding`, only when a key
is otherwise due, and is answered at most once a second. The answer names the
newest generation held whole, under its TEE's report at a pinned measurement, to
that custodian and its number. It counts when the custodian has a trusted record
of that generation, and the record of the destruction names it.

### Decision 10. Only a person stops it

Every custodian reads the operator's stop list before every release, every step
of a re-dealing and every destruction. While the stop stands it releases, deals
and destroys nothing. It says that the stop stands, that it is there, and how
its set came to be, so nobody is held lost by a stop.

- A stop that has reached n − k + 1 custodians stops every release.
- A list that cannot be read releases and destroys nothing.
- A list older than one the custodian has gone by is no list.
- While a list refuses the standby's measurement, it gets no key, and none is
  destroyed on its word.

### Decision 11. After a failover the standby continues the chain with the custodians

The policy may name a sentinel of the standby's own
([ADR 0041](0041-a-standby-goes-on-by-itself.md)). After the restore the standby
starts it on the restored generation, and it deals to the custodians as the
primary's did. It seals nothing before it holds k words, because the escrow keys
of the policy may be destroyed by then.

#### Going on

A custodian that confirmed the restore tends the standby's chain from then on: it
gives that sentinel its word, first with a key nothing was dealt to, and takes
its shares of that chain. It records the next generation once, as
`CHAIN_CONTINUED`, when its record is under the key the policy names for the
standby's sentinel and the standby's chip at a pinned measurement, names the
restored bundle as parent, and is dealt to the set in force. It destroys none of
that chain's keys on the count until the operator's next policy names a standby.
A trigger of that sentinel it declines on the record.

#### Following

A custodian that released nothing of the generation restored follows the others
by a record that passes these checks, whose parent is a generation of the
primary's chain in its own copy, and beside whose shares stand the words of k
machines of the set it was dealt to: each in its place, under this policy, to
the standby's sentinel, naming that parent as the generation restored
(`restored`), and offering the key its share went to. It closes an open
decision, records `CHAIN_CONTINUED` with `followed_by`, and decides nothing more
under that policy. The standby's sentinel takes no word that names another
generation than its own parent.

#### The chain that is closed

The primary's chain ends at the generation restored. The custodian keeps what it
holds of it, takes a late share of it, and takes nothing its sentinel signs
after. Both chains are dealt anew together. A generation is named by its genome
key, never by its number alone, and is of the chain the custodian's own log
names; one of no chain, or two, is counted by nobody and kept. A key that opened
shares of several chains goes when all are in force by a re-dealing.

Under the operator's next policy the chain before is tended on from the
custodian's own copy, in `crosscloud.custody.keys_dir/chains`, under the policy
it was dealt under; its shares go by the count of the policy in force. A machine
that comes in later takes that copy, without the shares files, from the dealers,
and holds each file to its signature.

## Formats

Every document is JSON; an unknown field or trailing data refuses it. A schema's
name follows `vault-genome/`. The fields are in `internal/genome/sentinel`,
`internal/genome/escrow`, `internal/genome/receipt`, `internal/vault/redeal` and
`internal/contracts`. *Chip* is the report of the signer's TEE over the
document.

| Document | Signed by | Says |
| --- | --- | --- |
| `key-shares/v1` | nobody; the record has its digest | the sharing; each share in its envelope, with the word that offered the key |
| `seal-record/v2` | sentinel, chip | in `custody`: commitments, shares file, policy (`policy_serial`, `policy_sha256`), set (`custodians`, `in_force`) |
| `heartbeat/v2`; v3 where it names its arming, v4 in a fleet | sentinel, chip | in `custody`: policy, lineage, and each custodian's word, generation held and fault (`holders`) |
| `custody-word/v1` | custodian, chip | decision 4; `in_force`; to a standby's sentinel, `restored` |
| `standby-holding-query/v1`, `standby-holding/v1` | custodian; standby's chip | what the standby holds whole |
| `restore-receipt/v2`, `restore-failure/v1` | standby's chip | in `custody`: `releases`, `refused`, `late`, `stepped_back` |
| `custody-question/v1` | who asks | is the other there, does it hold a machine lost, a key for an envelope |
| `custody-here/v1`, `custody-lost/v1`, `custody-offer/v1` | who answers, chip | the answers |
| `custody-dealing/v1`, `custody-acceptance/v1`, `custody-in-force/v1`, `custody-accusation/v1` | member, chip | decision 8 |
| `custody-parcel-contents/v1`, `custody-lineage/v1` | nobody; what they carry is | a parcel's statements by kind, digest and length; decision 9 |

A handshake request with a lineage is of schema 3, one without of schema 2 to
the byte; a token of shares is of schema 3. A re-dealing is named by the digest
of its policy, the set it deals anew, the set it makes, and the rank in the
reserve, 0 for a renewal.

A custodian takes questions at `/v1/custody/question`, and those for a key at
`/v1/custody/offer`. It gives `/v1/custody/word`, `/v1/custody/lineage`,
`/v1/custody/parcel`, `/v1/custody/parcel/statement`, `/v1/custody/chains` and
`/v1/custody/chain`.

A share is 100 bytes, a commitment 49. A dealing or an acceptance is at most 4
MiB, a lineage 16 MiB, any other word or statement 64 KiB, and a shares file
what the policy's bounds make it (`escrow.MaxSharesBytes`). A dealer deals at
most 64 generations in a re-dealing (`statement.MaxGenerations`).

## What this rests on

| Requirement | Decisions |
| --- | --- |
| A key leaves its module only as shares that tell nothing, two or more (NIST SP 800-57 Part 1 Rev. 5 §8.1.5.2.1; SP 800-152 §6.7.5; FIPS 140-3 IG 9.5.A; PCI PIN v3.1, Requirements 6, 21) | 1, 2, 5, 6 |
| A recognized scheme (NIST IR 8214 §6.2; PCI PIN, Requirements 8, 21) | 2 |
| Shares sent apart, encrypted, their receipt confirmed (SP 800-57 §8.1.5.2.2; SP 800-152 §6.6.3) | 4, 11 |
| Integrity verified in transit and storage (SP 800-57 §6.2; SP 800-152 §6.5, §10.7) | 3, 4, 6, 8 |
| Multiparty control, with k, n and the reason (SP 800-152 §6.7.4) | 5 to 8 |
| No holder with enough, holders not under one authority, backups apart (PCI PIN, Requirements 21, 25; SP 800-152 §6.4.15, §10.1) | 7, 8 |
| What a damaged site held replaced as compromised (SP 800-152 §10.1; SP 800-57 §8.2.3.1; SP 800-133 Rev. 2 §6.5; PCI PIN, Requirement 22) | 8, 9 |
| Keys not needed destroyed, every copy, on the record (SP 800-57 §5.3, §8.3.4; PCI PIN, Requirement 24) | 4, 8, 9 |
| The keys of one who left not accepted again (SP 800-57 §8.3.2–§8.3.5) | 8 |
| Every use logged, with its time (PCI PIN, Requirement 26; SP 800-57 Appendix B.4; SP 800-53 Rev. 5 AU-3, AU-8) | 4, 5, 8, 9 |
| Recovery in a set time, from a known state, to full operation (SP 800-53 CP-10, SC-24) | 5, 9, 11 |

On no standard rest the life of a decision and the step back, the threshold
above half, a key for each share, the standby's word before a destruction, and
the re-dealing. That is a composition of published results: Shamir 1979;
Pedersen 1991, the commitments; Herzberg, Jarecki, Krawczyk and Yung 1995,
erasure and accusations; Desmedt and Jajodia 1997, dealing to a new set; Wong,
Wang and Wing 2002, the two checks. NIST IR 8214 §3.1.3 describes the operation,
and NIST has approved no such scheme (IR 8214C, January 2026). The composition
is held by the models in ProVerif ([`formal/README.md`](../../formal/README.md))
and by a walk of every order of acts (`internal/vault/redeal/explore_test.go`),
which reaches the limit of *What the rules do not give* and no other.

PCI PIN's custodians are people and these are attested machines: conformance is
not claimed. A confidential VM is neither a secure cryptographic device nor a
FIPS 140 module. The module is the Go Cryptographic Module
([ADR 0030](0030-the-fips-140-3-build.md)); the arithmetic of shares is this
product's code beside it. The whole is as strong as the suite each share travels
under ([ADR 0029](0029-kem-suites-and-the-cryptographic-profile.md)).

## What it assumes, and its limits

- **One custodian at a time.** Fewer than k custodians of one sharing may be
  compromised. With 2 of 3, from the loss of one until every member of the new
  set has checked its new share, both that remain must work correctly. Two lost
  at once take a larger set, or a new policy. With k of them compromised together
  the keys they held shares of are disclosed: the operator stops everything and
  signs a policy with a new set, and what is sealed from then on is under new
  keys.
- **How many send the standby back.** n − k + 1: two with 2 of 3 and with 4 of
  5, one with k of k. In an attacker's hands they have an older generation
  restored, though none the policy's checks refuse, within `max_rpo_seconds` and
  eight steps.
- **The reserve's rank.** Two replacements can stand against each other
  (decision 8, *What the rules do not give*). Losses are borne only while the
  reserve lasts.
- **A re-dealing's oldest generations.** While it lasts, a member can open what
  it was dealt there and holds no share of yet.
- **What an accusation shows.** One sub-share of one generation. Where its
  envelope was right after all, one custodian compromised and one machine at
  fault can give that generation's key, at a threshold of two.
- **A word kept from the custodians and the standby** nobody can go by. A
  standby started again knows only what its copy holds.
- **A custodian that released nothing** can be shown a record made up by whoever
  holds both the standby's chip and its sentinel's key, though only on the
  generation k custodians confirmed.
- **Checks are computational, secrecy is not.** Whoever finds the logarithm of H
  can deal shares that check and do not combine.
- **The primary's word.** A compromised primary can deal shares of a key that
  opens nothing. The key's tag and the gate catch it.
- **What a silence is.** A custodian started again more often than
  `lost_seconds` holds nobody lost, and one carrying out a failover records no
  loss meanwhile. Whoever has a lost custodian's signing key, and keeps its
  chip's maker from answering, keeps its place unfilled, and gets no key by it.
  A custodian whose image or firmware changed cannot open its keys, and is
  replaced.
- **What a later reader cannot check.** A TEE's report is checked with its maker
  when it is taken. A later reader (of a lineage, an inherited re-dealing, a
  word beside a share, a record a custodian's log names by `record_sha256`)
  checks the signature and the measurement claimed. To make up a statement takes
  its maker's signing key; to make up a set, the key of every member.
- **What one process reads.** Under `fips140=only` it reads no X25519 key, so
  custodians that replace one another need each other's suites.
- **Dead or cut off.** A custodian the others cannot reach is replaced, and a
  primary k custodians cannot see is failed over, though it lives
  ([C35](../../VERIFIABLE-CLAIMS.md#c35)). A restore that outlasts the
  decisions, with the primary seen again, nobody confirms: moving then takes a
  new policy and another standby.
- **What a quarantine keeps, and what it does not decide.** Without one, whoever
  can make the primary seal `retain_generations` generations has the older keys
  destroyed. With one they are kept that long, though the dates on the
  sentinel's records still choose the generation.
- **What the standby's word is held to.** A pinned measurement at the policy's
  endpoint, not one machine. Whoever holds a certificate for that endpoint and
  starts the image on a genuine chip can have keys destroyed that the standby
  needs.
- **Whole when it was read.** A bundle that rots on the standby's disk is found
  at the restore. `retain_generations` of one leaves none to fall back to.
- **Keys outlive their need** while the standby is behind or silent, while the
  sentinel has not shown that it left them, and in a copy of the outbox that
  does not begin at generation 0.
- **No renewal.** Shares dealt anew to the same set are in the formats, at rank
  0, and no custodian of this version takes part in one.
- **Destruction is of a file**, overwritten and removed. A snapshot or a backup
  keeps it, so the keys' directory is on storage without either.
- **What a word is held to.** Its signature and its report: it holds when one is
  broken and not when both are. A stolen signing key can stall a re-dealing, or
  lie in one and be named; alone it releases no share. What a measurement covers
  is the provider's to say ([C53](../../VERIFIABLE-CLAIMS.md#c53),
  [C54](../../VERIFIABLE-CLAIMS.md#c54)).
- **Common causes.** Custodians of one chip family share its flaws, and the
  families this version verifies a custodian on are all AMD SEV-SNP. A policy
  that names an Intel TDX machine is signed, and no program runs under it.

The [known limits](../../KNOWN_ISSUES.md#custodians) say it for an operator.

## Consequences

- An earlier release refuses such a policy and its formats.
- A chain may pass from one authority's escrow to custodians and back: each
  record says where its key went. Whoever held the keys before still holds those
  of the earlier generations, so the operator retires the policy left behind.
- A release needs k handshakes. A generation costs n envelopes and k
  commitments.
- Once a custodian's escrow key is destroyed, no other envelope to it opens
  either.
- A cloud that moves a machine to another chip loses that custodian. The reserve
  is sized for it.
- A host records its first start under a policy (`POLICY_IN_FORCE`), and refuses
  one of a lower serial than any it ran under.
- In three clouds, with the primary and one custodian lost at once, the two that
  remained gave the key, made the set whole without a person, and bore a second
  loss ([C63](../../VERIFIABLE-CLAIMS.md#c63)).

## Alternatives

- **One authority and its recovery ceremony (ADR 0016).** Its loss waits for a
  person.
- **Three authorities, each with the whole key.** Any one, compromised, has it.
- **One long-lived key in shares.** ML-KEM has no threshold decapsulation, and
  one secret would stand behind every generation.
- **Shamir over GF(2⁸) without commitments.** One faulty dealer destroys the key
  and nobody sees it.
- **Feldman's commitments.** They publish K·P, a target of about 2¹²⁸
  operations.
- **Recover only the lost share.** The lost machine's share stays valid.
- **Assemble the key and split it again.** Whoever has that machine has every
  key.
- **Deal nothing anew.** The newest generation stays at k of k until the next is
  sealed.
