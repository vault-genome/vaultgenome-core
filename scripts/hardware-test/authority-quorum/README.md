# The authority as a set of custodians: a custodian and the primary lost at once

No machine holds a genome's key. The sentinel splits every generation's key
into three shares, one for each custodian the operator's policy names, and
any two give the key back. When the primary is lost, and one custodian with
it at the same moment, the two custodians that are left each decide by
themselves and each release their own share to the standby; the key comes to
be inside the standby's TEE, and the last generation is restored there under
its gate. Then the standby goes on by itself: its own sentinel, which the
policy named before the failure, deals the key of what training makes there
to the same custodians, and each of them records the chain it continues.
This kit runs that on real hardware — and, before a run is paid for, the
same scripts on a workstation.

```bash
bash scripts/hardware-test/authority-quorum/dry-run.sh                 # no cloud: the five machines as processes of this one
bash scripts/hardware-test/authority-quorum/dry-run.sh alone           # … one custodian alone, and then two
bash scripts/hardware-test/authority-quorum/dry-run.sh behind          # … a standby that is behind
bash scripts/hardware-test/authority-quorum/dry-run.sh quarantine      # … a quarantine: the generation before it comes back
bash scripts/hardware-test/authority-quorum/dry-run.sh restart         # … the sentinel killed, its tripwire touched, started again
bash scripts/hardware-test/authority-quorum/dry-run.sh rearmed         # … the tripwire armed again without a policy
bash scripts/hardware-test/authority-quorum/dry-run.sh word            # … two custodians behind the sentinel's last word, the path closed for it
bash scripts/hardware-test/authority-quorum/dry-run.sh follows         # … a custodian that lost the key of its share follows the two that gave the key
bash scripts/hardware-test/authority-quorum/dry-run.sh replace         # part two: the set made whole with no person, the next policy, and a second loss
bash scripts/hardware-test/authority-quorum/dry-run.sh replace-alone   # … what it refuses: one custodian alone brings no machine in and gives no key
bash scripts/hardware-test/authority-quorum/dry-run.sh replace-stranger # … and a machine no policy names is not heard
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project>       # five SEV-SNP machines: the acceptance
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> alone
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> behind
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> quarantine
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> restart
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> rearmed
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> word
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> follows
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> replace           # part two: R4 comes in with no person; C after the second loss
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> replace-alone     # … what it refuses, in the rehearsal's layout
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> replace-stranger  # … with machine X, in the rehearsal's layout
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> replace three-clouds
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> quorum three-clouds   # the custodians in three clouds, on three families of chip
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> preflight three-clouds # … first: the three custodians and the postman alone
bash scripts/hardware-test/authority-quorum/dry-run.sh quorum three-clouds             # … as far as a workstation has it
bash scripts/hardware-test/authority-quorum/check.sh <evidence directory>   # hold a record to the checks again
```

**Design:** [ADR 0042](../../../docs/adr/0042-the-authority-is-a-set-of-custodians.md)
(the authority is a set of custodians), decisions 4, 5, 6, 7, 9, 10 and 11;
[ADR 0043](../../../docs/adr/0043-the-sentinels-arming-is-on-the-record.md)
(the sentinel's arming is on the record); operator
runbook [07](../../../docs/operator/07_failover.md), sections 3 and 5. Part one of
the kit is the release by two custodians. Part two is the set made whole
again with no person: the replacement of a lost custodian by the machine
of the policy's reserve (ADR 0042, decision 8). Its first act is the mode
`replace`, below — the set made whole, the operator's next policy, and a
second loss —; what it refuses, the modes `replace-alone` — one custodian
alone brings no machine in and gives no key — and `replace-stranger` — a
machine no policy names is not heard. All three run on a workstation
(`dry-run.sh replace`, `replace-alone`, `replace-stranger`) and on servers:
`run.sh` boots the machine of the reserve with the custodians, and the next
standby or machine X once the primary is deleted (below, "Part two on
servers"); the two refusals in the rehearsal's layout alone.

## The five machines

All five are AMD SEV-SNP Confidential VMs on Compute Engine and attest with
their own chip.

| | Script | What it holds |
|---|---|---|
| **A**, the primary | [`primary.sh`](primary.sh) | the training and, beside it, the sentinel under the operator's policy: it deals every generation's key in three shares |
| **R1**, custodian 1 | [`custodian.sh`](custodian.sh) | `sagvd failover` and nothing else, in the primary's region: it is lost with the primary |
| **R2**, **R3**, custodians 2 and 3 | [`custodian.sh`](custodian.sh) | the same, each in a region of its own |
| **B**, the standby | [`standby.sh`](standby.sh) | the destination (`acp-bootstrap`) under the policy, and its gate, in a region of its own; in the acceptance, after the restore, what [`go-on.sh`](go-on.sh) starts: its own sentinel under the policy, and the training |

The operator — the key that signs the policy and the stop list — is where
the kit is run from, and on none of the five ([`operator.sh`](operator.sh)).
The recipe is the training-continuity kit's
([`recipe.sh`](../training-continuity/recipe.sh)): Qwen2.5-0.5B-Instruct at a
pinned revision, LoRA rank 8, 8 threads, float32 on the CPU, on the
hash-pinned runtime. What the five scripts share is in [`lib.sh`](lib.sh).

### Part two on servers

Part two adds three machines, each an SEV-SNP Confidential VM on Compute
Engine that attests with its own chip:

| | Script | What it holds |
|---|---|---|
| **R4**, the machine of the reserve | [`custodian.sh`](custodian.sh) | `sagvd failover` under the policy, armed as the reserve — booted with the custodians, in a region where no custodian stands |
| **C**, the next standby (`replace`) | [`standby.sh`](standby.sh), `vg-role=next` | the destination of the operator's next policy, restoring from B's outbox — booted once A is deleted |
| **X**, machine X (`replace-stranger`) | [`stranger.sh`](stranger.sh) | the kit's program `stranger/`, which no policy names — booted once A is deleted |

At most six machines stand at once, as a project with a quota of 32 vCPUs
in all and 16 N2D vCPUs in a region has room for. Google offers SEV-SNP in
fewer regions than part two has machines, so each machine's list of zones
(`VG_ZONES_R4`, `VG_ZONES_C`, `VG_ZONES_X`) tries a region of its own
first and ends with one that keeps the policy's rule: R4 never where a
custodian stands — the policy counts the places of custodians and reserve,
and a standby's place is no custodian's —, C in A's region, freed by the
loss. Where each stood is on the record (`machines.txt`). In three clouds
R4 stands in a Google region with no custodian (`europe-west3`: R1 is in
`europe-west4`), is asked from outside as R1 is, and R2's and R3's rules
take its address; C is reached as B is. The second loss of `replace` is of
B and R2: on Compute Engine both are seen dead and deleted as A and R1
were; in three clouds R2 by EC2's own API (`operator-destroy-2.txt`).

### In three clouds

`run.sh <project> <mode> three-clouds` puts the three custodians in three
clouds, on three families of chip a policy can pin (ADR 0042, decision 7):

| | Where | Family | |
|---|---|---|---|
| **A**, **B** | Compute Engine | `gcp-sev-snp` | as above |
| **R1** | Compute Engine, in the primary's region | `gcp-sev-snp-vtpm` | the chip, and the boot its vTPM measured (ADR 0037) |
| **R2** | EC2 (`m6a.large`, `us-east-2`) | `aws-sev-snp` | the chip under the provider's VLEK (ADR 0038) |
| **R3** | Azure (`Standard_DC4as_v5`, `westeurope`) | `azure-sev-snp` | the chip, and the boot its vTPM measured |
| the postman | Compute Engine, a plain `e2-small` | none | [`postman.sh`](postman.sh): it holds no key |

One custodian, and no more, stands on a family whose sealing key is not
one machine's (`aws-sev-snp`, ADR 0038): a policy in which as many as the
threshold do is refused. On Azure the custodian quotes and seals under
the boot without PCR 10 — IMA's log, which the image extends as files are
first read — as `acpctl provision` configures that family (ADR 0037): the
boot the anchors pin for it is then the boot its every later word quotes.

The host is the cloud's choice. One whose chip firmware is below AMD's
floor is refused by every verifier (ADR 0033): the sentinel takes no word
of a custodian that stands on it, and no custodian releases to a standby
that does. On Azure every verifier accepts a chip without the AMD bulletins
`deploy/azure/accept-without.txt` names, whose fixes its hosts do not show
yet, and holds it to all the others. So in every layout each of the five
machines first holds its
own chip to the release's verifier, as a deployment on it is asked
([`lib.sh`](lib.sh), `admit`): `acpctl provision` stands up the release's
two daemons on the chip, each pinned to the other, and `sagvd` takes the
worker's report or refuses it. A machine that is refused ends its part
with the verifier's reason, which `run.sh` prints; what was stood up for
the question is removed either way. In three clouds the two large
machines are booted once the three custodians' chips are admitted: a
refused host ends the run within minutes, while three small machines and
the postman stand. Run it again: the cloud places the machine elsewhere.
A machine on Compute Engine's family with a vTPM is admitted as
`gcp-sev-snp` — the report of the same chip, held to the same floor —
because `acpctl provision` stands up no deployment on that family; what
its vTPM adds is held when the sentinel takes its word.

The primary also waits, once its sentinel runs, until the sentinel holds
the word of each of the three custodians; a word it has not taken within
five minutes it will not take, and the primary ends its part with the
sentinel's own reason.

R2 and R3 cannot read the run's bucket. Each has a store of its own, a
directory, and the **postman** keeps it and the bucket in step over ssh:
to a custodian what `custodian.sh` reads of the store, by name, and
nothing else — the programs it runs, the AMD chains, the operator's key,
policy and anchors, the certificates the custodians answer each other
under, the client side of the transport, the standby's hand-off, the
run's signals, and the records and shares of the outboxes, never a
bundle; from a custodian its hand-off, what it says of its record, and
its record. Both ways in the order the things were written
([`postbox.sh`](postbox.sh)). That list is named twice, in the same
words: by the postman that carries, and by [`check.sh`](check.sh), which
holds a record to it by itself; `run.sh` and `dry-run.sh` begin no run on
two lists that differ. The postman also starts `custodian.sh` on
the two machines. The workstation speaks to them through their clouds'
APIs alone: the primary's heartbeat is on that path, and it does not go
through the network the kit is run from.

A custodian whose store the postman carries (`VG_CARRIED`) is lost only
once the run has its record: its record is in its own directory when it
has written it, and the postman takes it from there on its next round —
a power that goes first takes the record with it. So the machine waits
for the run's word that the record is in the run's store
(`handoff/record-taken-<leg>`, ten minutes at the most), and then its
power goes. On 2026-11-28 the first run in three clouds to lose R2 in
part two's second loss stopped on it: R2 went thirteen seconds after
the word, its record never left. In the first loss it had worked by
time alone, the custodians lost with the primary waiting for the
primary's word. In a dry run such a custodian's store goes with it, out
of the postman's reach, as a server's disk goes with its power: there
that run stops so too without the wait.

The ssh between the postman and a custodian is under keys made for the
run: the postman's own, and a host key each of the two machines is created
with (cloud-config), so that the postman takes no host key on first sight.
From outside its own cloud a custodian's port 22 is open to the postman's
address; its port 8444 to the primary's and the standby's — a sentinel
asks it for its word there — and to the two other custodians', which ask
it whether it is there; and the standby's port 8443 to the three
custodians ([`clouds.sh`](clouds.sh)). The policy names one address for
each custodian, the one all of them reach: in this layout R1's is its
address outside Compute Engine's network too.

What a run makes outside Compute Engine it deletes on every exit: one EC2
instance and its security group; one Azure resource group. `run.sh` then
asks each cloud what is left of the run, and does not end well while
anything is.

**Before five machines are paid for,** `run.sh <project> preflight
three-clouds` brings up the three custodians and the postman, and
nothing else: R2 and R3 are created, reached and started by the postman,
and R1 is booted on Compute Engine. Each takes the programs, has its
chip admitted by the release's verifier, and makes every key it has on
that chip — its signing and audit keys sealed to it, its escrow key of
the policy — and its part is over. No policy is
signed, and neither the primary nor the standby is booted. The record
goes to `evidence/three-clouds/preflight/<stamp>/` and holds what each
chip said of itself: the family `sagvd` attests as, its launch
measurement, the boot a vTPM measured on Compute Engine and on Azure,
the provider of EC2's VLEK, what its keys were sealed with, and that the
release's verifier admitted it. It shows that the road to the two other
clouds stands, that the three hosts the clouds chose are ones a verifier
takes, and that `sagvd` takes a custodian's place on each of the three
families of chip — and nothing of a release. `dry-run.sh preflight
three-clouds` is the same three custodians and the postman on a
workstation.

## What happens

1. Each machine holds its own chip to the release's verifier, and goes on
   only once it is admitted. Each custodian makes every key it has on
   itself — its signing key, its audit key, its escrow key of the policy,
   sealed to its chip — and hands
   the operator what `sagvd identity` prints and where it answers the
   sentinel. The standby hands over its endpoint and its measurement —
   and, in the acceptance, the key of a sentinel of its own, made on it —
   the primary its sentinel's key, its chip's identity, and what its
   sentinel's tripwire was armed with: it arms the tripwire before it
   hands over (`acpctl sentinel arm`), under its chip's report.
2. The operator signs a **v4 failover policy**: the three custodians, each
   in a place of its own, a threshold of two; the primary's sentinel, its
   chip and its arming; the standby's measurement; in the acceptance the
   standby's own sentinel, pinned to the standby's chip. The only trigger
   is a lost heartbeat (30 s) — in `restart` a compromise report as well —
   and the gate must be EXACT. A custodian that has had no answer of
   another for two minutes holds it lost (`--lost-after`). Beside the
   policy the operator says the
   **anchors**: what verifies a report of each family of chip the policy
   names — the AMD chain of its product and, where the launch measurement
   does not say it, the boot a vTPM measured, the provider of a VLEK, the
   project of a Compute Engine instance. Every machine that verifies
   builds its registry of verifiers from that one document.
3. Each custodian starts `sagvd failover`. **The three hear each other**
   (ADR 0042, decision 8): each asks the two others at the endpoints the
   policy names, every twenty seconds, and takes an answer only under
   that custodian's signing key and its chip's report, to a number of its
   own — over the certificates the custodians answer under, which the
   operator gathered. Nothing is sealed, and nobody is lost, before each
   of the three has said in its log that it hears the two others.
   Each custodian says its first **word**: signed
   under its key, under its chip's report, naming the key its next share is
   to go to. Only then does the primary start its sentinel.
4. A seals **three generations** (steps 80, 160 and 240 of the recipe). Each
   generation's key goes out in three shares, each to the key its custodian
   named; each custodian takes its share, holds it to the seal record, and
   says so; the heartbeat names what each holds.
5. **Between failovers** each custodian destroys the keys the policy no
   longer has it keep — its escrow key of the policy, and the key of
   generation 0 once two newer ones stand — each only on the standby's
   word, under the standby's chip, that it holds a later generation whole.
   The record of every destruction names that word, and is not dated
   before it.
6. A holds generation 2 to the whole recipe by `replay` and **answers a
   question from it**. Then **A and R1 are lost at the same moment**: no
   shutdown, the power goes. R1's `sagvd failover` is killed first and
   R1's record leaves; A waits for that record before its own part, so
   that nothing A's sentinel says or stops saying finds R1 still
   deciding; then the power of both goes. `run.sh` sees both dead in
   Google's API and deletes them, on the record.
7. R2 and R3 each see the heartbeat stop, each decide, each verify the
   standby's chip and release **their own share** of generation 2. B checks
   each share against the commitments, assembles the key from the two, and
   restores generation 2 under its EXACT gate. Its receipt, signed in its
   TEE, names the two releases.
8. On B the model answers the same question from the restored genome: the
   tokens A gave.
9. **B goes on by itself.** Once the gate has passed and the receipt is
   signed, `acp-bootstrap` runs its one command ([`go-on.sh`](go-on.sh)):
   B's own sentinel under the operator's policy, with the restored bundle
   as its parent, and training from the restored state to step 320. The
   sentinel seals nothing before it holds the words of two custodians —
   words addressed to it; then it seals what training made as
   **generation 3**: the shares of R2 and R3 to the keys of those words,
   the share of R1, which is lost, to its escrow key of the policy. B
   holds generation 3 to the whole recipe by `replay`, and the model
   answers from it.
10. **R2 and R3 go on with it.** Neither run ends with the restore. Each
    reads its copy of B's outbox — records and shares, no bundle — records
    `CHAIN_CONTINUED` for generation 3 by itself, takes its share of it,
    and says so to B's sentinel. Neither destroys a key after the failover:
    no standby is left whose word a destruction could rest on.
11. **R2 and R3 each record that R1 is lost.** R1 has answered neither of
    them since it was lost with the primary. The loss fell into the
    failover, and a failover has a custodian's log to itself: once the
    restore is confirmed, each of the two records `CUSTODIAN_LOST` by
    itself — two minutes of its own questions without an answer — and
    the run waits for both records. Two such holdings are the decision
    that R1 is lost; what follows from it is part two of the kit (the
    mode `replace`, below). When the run is over each is stopped, and
    leaves with 0.

Reports come back to `evidence/<stamp>/`; [`check.sh`](check.sh) holds them
to the list above and `run.sh` prints `RESULT: PASS` or `FAIL`. The
machines, the firewall rule and the bucket are deleted on every exit.

### `alone`: one custodian gives no key, and is a custodian still

`run.sh <project> alone` loses R1 with the primary, and has R2 away: its
`sagvd failover` is stopped before the loss, as an operator stops it, and
leaves with 0. The machine stays. The operator's policy gives a decision a
life of five minutes (`--decision-life`; thirty seconds in the dry run), so
that one is seen to run out. Two acts (ADR 0042, decision 5):

1. **R3 alone.** It sees the silence, decides and releases its share. One
   share is no key. Its decision runs out its life with no restore
   confirmed: the report says `not_completed`, `FAILOVER_NOT_COMPLETED` is
   on its log, and `sagvd failover` goes on running — R3 is a custodian
   still, and decides again for as long as the primary is silent. At that
   moment the standby holds no share: it was done with R3's when the
   decision closed. It has restored nothing, and has no receipt to give.
2. **R3 is killed in the middle of a failover, and R2 comes back.** With a
   decision of its own just taken, its share at the standby and no receipt
   yet, R3's `sagvd failover` is killed as a host dies, and started again.
   It finds the decision open on its own audit log and goes on with it: no
   second decision. R2's `sagvd failover` is started again; it sees the
   silence, decides and releases. The standby has two shares of decisions
   that are open at once: it assembles the key, restores generation 2
   under its gate, and signs for it naming both releases. Each of the two
   confirms the restore — R3 under the decision it was killed in the
   middle of.

The record goes to `evidence/alone/<stamp>/`. A record of this mode made
before decision 5 was built is of another run — R1 and R2 both lost, and R3
ending with an error — and is held to the checks of its own revision.

### `behind`: a standby that is behind, and a copy that lost its oldest record

`run.sh <project> behind` lets nothing of a generation after 0 into the
standby's copy: by the sentinel's records two newer generations stand, and
generation 0 is all the standby could restore. No custodian destroys what
opens its share of it. And R2's copy of the outbox loses the record of
generation 0 and does not get it back — what whoever can write to a
custodian's copy could do. R2 still keeps the key: what a key opens it
knows from its own log. When A and R1 are lost, R2 takes the record it lacks
from the standby, holds it to its own chain, and releases its share with
R3; **generation 0 comes back**. The record goes to
`evidence/behind/<stamp>/`.

### `quarantine`: the standby names the generation before the quarantine

`run.sh <project> quarantine` signs a policy that distrusts what was sealed
in the four minutes before the trigger (`--quarantine`; twenty seconds in
the dry run), and loses A and R1 while generation 2 is that young and
generation 1 is not. The run sees to the timing: the primary says when it
sealed each generation, generation 2 is trained only once generation 1 is
older than the quarantine, and the primary is lost while generation 2 is
younger with 45 seconds to spare — or the run ends saying that it would
have shown nothing. The primary does not hold generation 2 to the recipe
in this mode: there is no time for it, and generation 2 is not what comes
back.

The standby holds generation 2 whole, and names generation 1: of what a
failover may restore, the newest it holds whole that was sealed before the
quarantine at the sentinel's last word in its copy of the outbox — the
first of the run that generation is in, what the sentinel sealed one after
another within one segment of time (ADR 0042, decisions 6 and 9).
Generation 1 is trained minutes after generation 0, and so is the first of
its run; `check.sh` holds the record to that too, as it holds it to the
timing. R2 and R3 hold it to their own checks, vouch for it
and release; **generation 1 comes back** under its gate. Nothing is
refused: no `KEY_RELEASE_DENIED` on any log, no generation stepped back
from in the receipt or a report. As first built the standby named
generation 2, both custodians refused it and the standby stepped back — and
with more generations within the quarantine than a receipt names, it
restored nothing. The key of generation 2 never comes to be on the standby.
The record goes
to `evidence/quarantine/<stamp>/`.

### `restart`: the sentinel is killed, its tripwire touched, and it is started again

In the two runs that follow the primary is not lost; its sentinel is taken
down ([ADR 0043](../../../docs/adr/0043-the-sentinels-arming-is-on-the-record.md)).
R1 is lost at that moment all the same, so that two custodians are left:
its `sagvd failover` killed and its record in before the sentinel is
touched. A custodian acts on a sentinel's report within seconds, and one
that was still running then would release its share with the others.

`run.sh <project> restart` signs a policy with a compromise report as a
trigger. Once the three generations are held, the primary's sentinel is
killed with SIGKILL — no heartbeat says it was stopped — and while it is
down its canary is written over and the model changed. Then the sentinel is
started again by the same command, as its service would start it. It takes
its tripwire's baseline from the arming record and not from what it finds:
at its first tick it reports, under the chip's report, naming the canary,
what it was armed with and what it is now, and generation 2 as the last
sealed; it seals nothing, and leaves with 3. R2 and R3 each decide on that
report, **generation 2 comes back**, and what was put in the model's place
is in no generation. The record goes to `evidence/restart/<stamp>/`.

### `rearmed`: the tripwire is armed again, and no policy names the new arming

`run.sh <project> rearmed` stops the sentinel with SIGTERM — its last
heartbeat says `stopped`, on the arming the policy names — writes over its
canary, changes the model, and arms the tripwire again with `acpctl sentinel
rearm` and the sentinel's key: what whoever holds that key can do. The
operator signs nothing. The sentinel is started again; it watches on the
new arming, says so in every heartbeat, and seals what was planted as
generation 3 — under its key and its chip's report, and the standby's copy
of the outbox holds it whole.

To R2 and R3 the sentinel never came back: no heartbeat on the arming the
policy names follows its `stopped`, and each says in its report which
heartbeats it did not count.

While the sentinel speaks on, on that arming, **R2 and R3 are each killed
and started again** (ADR 0042, step 9g): `sagvd failover` gets SIGKILL
once the heartbeat in its copy of the outbox is one on the arming no policy
names, and before it has seen a trigger. What stands in the copy does not
count. What counts is on the custodian's own record: each heartbeat it
counts it keeps beside its audit log
(`<audit log>.last-word/<sentinel>/heartbeat.json`), and the one it kept is
the sentinel's `stopped`. Started again, it says in its log that it takes
that word up from its record, and gives the sentinel the whole of the
policy's grace again from its own start (`--stopped-grace`, three minutes
in this run and twenty seconds in the dry run: time for generation 3 to
reach the standby, and for the custodians to be killed and started within
it). Then each decides, and its report says that its trigger stands on a
heartbeat it kept (`trigger.kept`). Before step 9g a custodian started
again at that moment waited for a first heartbeat without a term.

The standby names
generation 3; each custodian finds it sealed after the sentinel's last word
that counts, and refuses it under its signature; the standby steps back,
and **generation 2 comes back** (ADR 0042, decision 6). The receipt and the
custodians' reports name generation 3 as left out, as in `quarantine`. The
record goes to `evidence/rearmed/<stamp>/`.

### `word`: two custodians behind the sentinel's last word, and the path closed for it

A custodian vouches for nothing sealed after the sentinel's last word, and
which word is the last it knows from its own copy of the outbox. `run.sh
<project> word` puts two copies behind it. Once generation 1 is sealed and
held, R2 and R3 go away: `sagvd failover` is stopped as an operator stops
it, and from then on their copies of the outbox take nothing. Generation 2
is sealed without them — their shares of it go to the keys their last
words offered, and the sentinel's heartbeat says they hold generation 1.
The primary and R1 are lost, and R2 and R3 come back with the copies they
had: records and shares to generation 1, and a heartbeat of the sentinel's
that names generation 1. To each, generation 2 is sealed after the
sentinel's last word.

The standby's copy holds generation 2 whole and the sentinel's later word,
and it names that word in every handshake, by the file's digest, under its
chip's report (ADR 0042, decision 6). Between the custodians and the
standby stands the run's **path** (`path.py`): a process on the standby's
machine that listens where the policy says the standby is, with the
transport's own TLS pair, and carries every request to the destination,
which in this run listens on the loopback alone. It is whoever has the
transport's key and no chip. One thing it does not carry: a word of the
sentinel's asked for by its digest. To that it answers 503 by itself.

So R2 and R3 each see the silence, decide, take the record and the shares
of generation 2 from the standby — the path carries those — are named the
later word under the standby's report, and cannot read it. Neither
refuses generation 2: each records a release it did not make, with the
reason, says in its log what it waits for, and comes again — in a real
run for more than a minute, several times over. Then the standby says
what it holds (no share, no refusal counted, nothing restored), the path
is opened, each custodian reads the word, holds it to the sentinel's key
and the primary's chip, and releases its share: **generation 2 comes
back**, with no step back. Before this was built the same path made both
refuse generation 2 under their signatures, and generation 1 came back in
its place. The record goes to `evidence/word/<stamp>/`.

### `follows`: a custodian that released nothing follows the others

`run.sh <project> follows` loses the primary alone: all three custodians
are left. Before that, two things are done to two of them.

R2 loses the key its share of generation 2 was dealt to: its `sagvd
failover` is stopped, the key's file is moved out of its keys — as a disk
that lost a file leaves it —, and it is started again once the primary is
lost. It counts the silence from there, so it decides a little after the
two others. The run orders one thing for that: training on the standby
waits until R2 says that it decided by itself and was refused
(`progress/custodian-2-refused`; `go-on.sh`, `standby.sh`). The chain R2
follows begins with what training makes, so R2 has an open decision when
it finds one. A custodian that has decided nothing when it finds the
failover carried out follows too, with no decision to close; that order
is exercised on the release binaries, not here.

R3's share of generation 2 is spoiled in its copy of the outbox — the
envelope of another custodian's share stands in the place of its own, and
the replication does not bring the one that was dealt back: what whoever
can write to that copy could do. The sentinel's record of a generation
names its shares file by digest (ADR 0042, decision 1), so the file in
R3's copy is another than the one the record names: not what the sentinel
dealt, and nothing R3 finds against the sentinel.

All three see the silence and decide. R1 releases its share. **R3 takes
the shares file its record names from the standby**, puts it in the place
of the one in its copy, says so in its log with both digests, and releases
its share: no fault is on its record. The standby assembles the key and
restores generation 2, and each of the two confirms it. R2 has found, at
its first pass after it was started again, that its share is dealt to a
key it has no record of, and put that on its record — with the primary
there still, its word would have had the sentinel seal the state anew for
it. It finds the same when it opens the envelope, records it no second
time, tells the standby that it does not vouch, and releases nothing: it cannot
confirm a restore, since a confirmation is the standby's receipt held to a
release of one's own. Before step 9e it stayed there — its decision ran
out, it saw the silence and decided again, every fifteen minutes — and
the chain the standby went on with had two custodians of three.

The standby goes on by itself, as in the acceptance. Its sentinel seals
what training made as generation 3 once it holds the words of R1 and R3 —
each gives its word to that sentinel only after a restore it confirmed —
and R2's share of it goes to R2's escrow key of the policy. **R2 follows
the two** (ADR 0042, decision 11): it holds generation 3's record to the
key and the chip the policy names for the standby's sentinel, its parent
to generation 2 of the primary's chain, and the two words beside its
shares to the policy — each under its custodian's key and chip, addressed
to the standby's sentinel, and naming generation 2, on its bundle, as the
generation restored; `check.sh` holds both words to that. It closes its
own decision on its record,
records the chain once, with whose words it took it by, and gives the
standby's sentinel its word.

That word says one thing more: R2 cannot take its share of generation 3 —
it went to a key R2 destroyed between failovers, as the policy has it do.
The sentinel **seals the same state anew**, as generation 4, and deals its
key by the words of all three. Each of the three holds its share of
generation 4: the set is whole again, with no person and no new machine.
`check.sh` reads the time from the restore to R2's share from the record,
and holds it to the hour NIST SP 800-152 (PF 10.1) asks for. The record
goes to `evidence/follows/<stamp>/`.

### `replace`: the set made whole again, with no person; then the next policy, and a second loss (part two)

The acceptance, under a policy that names a **reserve** of one machine
(ADR 0042, decision 8): R4, provisioned as a custodian is — its keys made
on its own chip, handed to the operator, named in the policy with
`--reserve` in a place of its own — and run as one: `sagvd failover` under
the policy, armed as the machine of the reserve, answering for no word
until a re-dealing brings it in. Every machine of the policy keeps the
re-dealings of its set (`crosscloud.custody.redealings_dir`), and the
standby follows the set in force by the lineage, every machine's chip held
to the policy as the custodians hold one another's
(`custody.custodian_verifiers`).

The primary and R1 are lost at once, and the failover is the acceptance's:
R2 and R3 each decide and release, the standby restores generation 2,
EXACT, and goes on, its training held back (below). Then, with no person:

1. R2 and R3 each hold R1 lost on its silence — longer than the policy's
   `lost_seconds` — and the replacement they open by themselves asks R4
   into place 1, its chip verified by both.
2. R2 and R3 each deal their share of every generation they hold — the
   primary's two the policy keeps — anew, in an envelope to a key R4, R2
   and R3 each offered for it. All three accept the openings and the
   dealings: the **re-dealing stands** for each of them, and the
   generations are in force in one new sharing each, the same for the
   three. No key is assembled anywhere.
3. R2 and R3 destroy the keys of their old shares of those generations,
   each record naming the re-dealing in force: R1's share opens nothing
   with another. Each ends its holding of R1 as `replaced`.
4. R4 came in while the primary is silent and no chain is continued, and
   decides by itself under the first policy (ADR 0042, decision 5). Its
   share, of the new sharing, gives the standby nothing: the standby,
   which assembled the key before, names it among the refused and signs
   its receipt again (finding A6-9), and R4 confirms the restore by its
   own token there, its share not used.
5. Training on the standby is let go, and B seals generation 3, dealt to
   the set the re-dealing left: its sentinel keeps the lineage beside its
   records, and R4, R2 and R3 each hold their share of it. R4 follows the
   chain the standby continues.

**Which order the run shows is the run's, not the pace of its machines.**
On servers B trains for minutes, and the re-dealing stands while it does;
on a workstation B trains in a moment. So training on the standby waits
(`go-on.sh`'s `VG_RUN/train-waits`, as in `follows`) until R4 says that it
saw the restore of its own decision confirmed
(`progress/custodian-4-confirmed`) and B's sentinel deals to the set in
force (its heartbeat's `custody.in_force`; `standby.sh`). The other order —
the re-dealing standing after B sealed its first generation, which is
then dealt anew, and R4 coming in to a chain continued — is
`replace-stranger`'s, whose path leads to the reserve only once the
standby has gone on. On 2026-11-27 the first run of `replace` on servers,
the order not yet held, showed this one by the pace of its machines.

`check.sh` holds the record to each of these: the reserve in the policy;
R4 armed as it, answering for no word before the re-dealing, in place 1
after it; on each of the three logs one re-dealing standing, from the
policy's set to the set with R4 in place 1, on the same two acceptances;
the generations the two that stayed held in force by all three, each in
one new sharing; the old keys destroyed as replaced; under the first
policy the key released by the two that stayed alone and restored once,
and every decision of R4 confirmed by its own token among the refused, on
its log before the chain continued; training let go after that, and
generation 3 sealed under the re-dealing in force, the share of place 1
to the key R4 came in with; R4 following the chain, its log verified; and
the three holding generation 3 by one sharing. It reads the times off the record:
from R1's loss to its holding lost by each of the two, to the re-dealing
standing for all three, to all of it on every log.

Then the second loss (acts 6 and 7 of step 13's page). One policy gives one
failover, and after it the operator signs the next (operator runbook 07,
section 6): **the next policy**, serial 2 — B, which went on, its primary,
by its sentinel's key, chip and arming; a new standby, C, its standby; the
set in force, R4 in place 1, its custodians (`operator.sh next`). R4, R2
and R3 stop `sagvd failover` and start it again under it: what they may
release to is C, and the primary's outbox is their copy of B's. B's
sentinel is started again under it, training goes on there once more, and
B seals generation 4, dealt to the three. Then **B and R2 are lost at
once**. R3 and R4 each decide on B's silence and release their shares of
generation 4 to C; C assembles the key and restores it, EXACT. `check.sh`
holds the record to each of these: the next policy as said; the three
armed under it; generation 4 sealed under it and held by the three; B and
R2 lost; R3 and R4 deciding on the silence and releasing; C's receipt
naming the releases of places 1 and 3 — the machine that came in gives on
par with one that stayed —, gated EXACT; the key given each time by two
and nowhere else; two primaries and two custodians lost in one run; and
the times of the second loss.

### `replace-alone`: one custodian alone brings no machine in and gives no key (part two)

What the replacement refuses, as the release binaries show it
(`TestLiveCustody_OneCustodianAloneBringsNoMachineIn`, `test/integration`):
the policy of `replace` — R4 its reserve, the same `lost_seconds` — with a
life of its own for a decision, twenty seconds on a workstation, and no
sentinel of the standby: nothing comes back for it to go on with. **The
primary, R1 and R3 are lost at once.**

1. R2 is left alone. It decides on the silence and releases its share:
   the standby holds that share and no other, its key collecting — one
   share is no key —, and restores nothing.
2. R2's decision runs out its life with no restore confirmed, and its
   report says so; the standby is done with the share. `sagvd failover`
   runs on: R2 is a custodian still, and decides again while the primary
   is silent.
3. Between its decisions — a custodian takes no round of a re-dealing
   while a decision of its own is open — R2 holds R1 and R3 lost on their
   silence, and asks whether another custodian holds them so. None does:
   its program says of each that it is held lost by this custodian and 0
   of the others, and the threshold is 2. Neither is decided lost, and no
   replacement is opened.
4. R4 is armed as the machine of the reserve, and nothing asks it in: no
   record on its log that a re-dealing stood for it or put shares in
   force, no share, no re-dealing kept, no word answered.

`check.sh` holds the record to each of these — the standby's view of the
one share while R2's decision is open, and after it; R2's decisions, its
holdings and its program's words; what R2 and R4 keep —, and part one's
checks to the time before the loss.

### `replace-stranger`: a machine no policy names is not heard (part two)

What the replacement refuses, as the release binaries show it
(`TestLiveCustody_AMachineNoPolicyNamesIsNotHeard`, `test/integration`):
the acceptance of `replace` to the set made whole, with **machine X** — a
seventh machine, with keys and a chip of its own, on the custodians'
image, which no policy names — where the policy says R4 answers.

- **X** runs the kit's own program, `stranger/` (`stranger.sh`): a
  signing key it makes when it starts, and its chip. Asked for a key in a
  re-dealing, it offers one under its own signature and its chip's
  report, in the place the re-dealing seats the comer in; and it asks
  each custodian for its parcel of that re-dealing, as the machine that
  comes in does. No program of the product does either. It writes what it
  is, what it was asked and what each custodian answered it.
- **Where it stands.** The custodians ask the reserve at the address the
  policy names for it and nowhere else. On R4 the kit puts the run's path
  there (`relay.py`, as `path.py` stands before the standby in `word`):
  whoever holds the network to R4. R4's own `sagvd failover` listens on
  the loopback, armed as the reserve from the start, and the path leads
  to X — until the run says otherwise, and then to R4.
- **What X holds.** It answers under the certificate R4 answers its word
  under, with that certificate's key as R4 made it, before `seal-keys`
  sealed it to R4's chip — more than whoever takes the files off R4's disk
  holds: there the key is sealed to the chip, of no use to answer under,
  and a verdict says so from R4's own `seal-keys-2.json`. The custodians
  verify the endpoint they ask under the certificates the operator
  gathered, so an X without that key would be refused before its program
  is heard (told by no verdict of this kit); with it it is heard, and
  refused by what the design rests on — the transport is believed for
  nothing, every statement is its maker's by its signature and its chip's
  report. What X cannot hold is R4's signing key, sealed to R4's chip, or
  R4's chip. On 2026-11-27 the first run of this on servers stopped at
  X's start: the kit gave it the key off R4's disk, which the product had
  sealed — the kit had said it was not, and its dry run sealed no key.

A and R1 are lost at once; R2 and R3 give the key, the standby restores
and goes on; R2 and R3 hold R1 lost and open its replacement to the
reserve. Each asks X for a key and refuses what it answers, saying why in
its log — the statement names the signing key of X, and the policy names
R4 under another —; X asks each for its parcel and gets what anybody
may have: none, or the list of the statements it holds, by kind and
digest — each under its maker's signature, a share in one sealed to its
recipient's key — and, until R4 answers, a list that names nothing:
X's offers refused, nothing is made; once the policy's time has passed
each says that the
generations it holds have not come in force by the re-dealing, for the
agreement of R4 that has not come. Then the path leads to R4, X is gone,
and the replacement brings R4 in as in `replace` — after the standby
sealed generation 3, so that this run shows the other order of part two:
R2 and R3 deal the standby's first anew as well, R4 comes in to the chain
continued and follows it, deciding nothing, and B's sentinel seals the
state anew as generation 4 for the set the re-dealing left.

`check.sh` holds the record to `replace`'s verdicts to the set made whole,
to the order of this run — generation 3 sealed before the re-dealing
stood, and R4 deciding nothing under the first policy —, and to the
refusals: X under a key the policy names for no machine, on a
chip of the reserve's family and — on a workstation — its measurement;
asked for a key by both custodians, in the re-dealing that stood after it,
for the reserve's place; each refusal in each log, with its reason;
nothing of the re-dealing given to X but what anybody may have, and
nothing named before R4 answered; the warning of each, naming R4's
agreement; the path carrying to X first and to R4 only after, none before;
and the re-dealing standing for R4 after the path led to it, by R4's own
clock.

## `dry-run.sh`: the same scripts without a cloud

`dry-run.sh` runs the scripts `run.sh` boots — `primary.sh`; `custodian.sh`
three times, four under a policy that names a reserve, for its machine;
`standby.sh`, in `replace` for C as well; and `operator.sh` — as processes
of one workstation, each in a directory of its own, with a simulated TEE,
a directory where the run's bucket would be, and a tree of files where the
model would be; then `check.sh` on the record they leave. Every mode: part
one's eight, and part two's `replace`, `replace-alone` and
`replace-stranger` — in that one with machine X as a process of its own. It
needs Go and Python 3. It says nothing about real chips, the model or
real timings: a generation there is a small tree in a genome's shape, the
gate's door answers each fixture with the reference the tree holds, and
the training that goes on is a file written a moment later. What the
servers do with keys and words it does as they do: every key file is
sealed by `sagvd seal-keys` where a server seals it — there to the
simulated chip, under a key derived from its measurement —, and each
machine's word is answered under TLS, under a certificate of its own for
its address, which the operator gathers and every custodian, sentinel and
machine X verifies or answers under. A machine that is lost there goes as a server goes once its
power does: its addresses take a question and answer nothing, and each
question to it costs its whole wait (`lib.sh`, `gone_here`) — not the
refusal a process that dies leaves, which answers at once. On
2026-11-27 `replace-alone` passed here while on servers it stopped: a
custodian whose decisions followed one another cut its rounds short
while they waited for answers that did not come. Nor does it run `run.sh` itself: what that does on the clouds —
it boots each machine, records where it stood, sees it dead and deletes
it — a run on servers alone shows, and `shellcheck` holds its form. On
2026-11-27 the first run of `replace` on servers found a call of
`ext_ip`, a function of the three clouds' alone, in the rehearsal's
layout. Its policy's times are a tenth of `run.sh`'s and less: a heartbeat
is lost after four seconds, and a custodian holds another lost after
twelve.

`VG_BACK_AFTER=15 dry-run.sh follows` has R2 come back fifteen seconds
after the primary is lost, as a server that is slow to start would: the
two others hold it lost and then hear it again, the standby's training
waits for its word all the same, and the record shows the same order.

Each machine of a dry run leads a process group of its own, and the run
ends it whole — with the loops that carry its outbox and all else it
started — when the run is over, however it ends: passed, failed or
interrupted. A run that is killed outright is cleaned up after by a guard
it started, within seconds. A run that leaves a process running has not
passed.

`dry-run.sh <mode> three-clouds` is that layout as far as a workstation
has it: custodians 2 and 3 each on a store of its own, and `postman.sh` —
the script `run.sh` boots — carrying between those and the directory that
stands for the bucket. It shows the postman's carrying and nothing of the
clouds: the chips are simulated ones, no machine is created, and no ssh is
spoken.

## What the record holds

| File | What it says |
|---|---|
| `runner.log` | the run, step by step, and every check with its verdict |
| `mode.txt`, `layout.txt`, `legs.txt`, `lost-with-the-primary.txt`, `machines.txt` | the mode and the layout; how each machine ended; which custodians were lost; names, zones, addresses, the bucket and the rules |
| `code-rev.txt`, `code-dirty.txt`, `binaries.sha256`, `kit.sha256` | the tree and the binaries that ran |
| `operator/failover.json`, `failover-verify.txt`, `operator.pem`, `stop.json` | the v4 policy and what it names, the sentinel's arming among it; the operator's public key and stop list |
| `operator/anchors.json`; `primary/`, `custodian-N/`, `standby/` `anchors.json`, `verifiers.json` | what the operator said verifies a report of each family of chip; that document as each machine that verifies held it, and the registry of verifiers it built from it |
| `operator-destroy.txt` | the primary and the custodians lost with it, seen `TERMINATED` in Google's API, then deleted; in `restart` and `rearmed` the primary, whose power did not go, deleted once its record is in |
| `primary/generation-N.seal.json`, `generation-N.sha256`, `heartbeat-last.json`, `outbox.txt` | each generation's seal record with its custody, its files, and the last heartbeat: what each custodian holds, and the arming the sentinel stands on |
| `primary/sentinel-arm.json`, `arming.json` | what `acpctl sentinel arm` printed before the policy was signed, and the arming record of the outbox: the tripwire and the digest it had |
| `primary/sentinel-again.json`, `sentinel-again.log`, `compromise.json`, `heartbeat-compromised.json`, `outbox-after.txt` | `restart`: what the sentinel said when it was started again, its report, its closing heartbeat, and the outbox afterwards |
| `primary/heartbeat-stopped.json`, `sentinel-rearm.json`, `sentinel-rearmed.log`, `heartbeat-rearmed.json`, `generation-3.seal.json`, `outbox-after.txt` | `rearmed`: the sentinel's last word on the arming the policy names; what `acpctl sentinel rearm` printed; the sentinel on the new arming, a heartbeat of it, and the generation it sealed there |
| `primary/replay-2.json`, `answer.json` | generation 2 held to the recipe, and the question answered from it |
| `custodian-N/last-word/<sentinel>/heartbeat.json` | every mode: what the custodian kept beside its audit log — the last heartbeat it counted of each sentinel it watched, as the sentinel signed it (ADR 0042, step 9g): the primary's, and in the acceptance the standby's too |
| `custodian-N/heartbeat-when-killed.json`, `triggers-when-killed.txt`, `log-lines-when-killed.txt`, `last-word-when-killed/`, `started-again-at.txt` | `rearmed`: the heartbeat in the copy of a custodian when it was killed (on the arming no policy names), how many triggers it had seen (none), how long its log was, what it had kept by then (the sentinel's `stopped`), and when it was started again, by its own clock |
| `custodian-N/identity.json`, `identity-after.json`, `word-first.json`, `product.txt` | what the policy names the custodian by; its escrow key after the run; its first word; the AMD product line of its chip |
| `custodian-N/report.json`, `failover.log` | its part in the failover: trigger, decision, generation, its release, the restore, timings |
| `custodian-3/report-act-one.json`, `standby/act-one-custody-view.json`, `act-one-restore-record.json`, `act-one-restored-entries.txt`, `act-one-receipt-status.txt` | `alone`: R3's report when its first decision had run out, and what the standby held then: no share, no restore, and no receipt (the HTTP status it answered) |
| `custodian-N/audit-events.jsonl`, `audit-kinds.txt`, `audit-verify.json`, `xcc-audit.db`, `audit-public-key.pem` | its audit log — shares held, keys destroyed and the standby's word each rests on, its decision and release — and its offline verification |
| `custodian-N/share-keys.txt`, `copy.txt` | the keys it has by file name, and what its copy of the outbox holds |
| `custodian-2/share-keys-before.txt`, `share-keys-after.txt` | `follows`: R2's keys by file name before and after the key its share of generation 2 was dealt to went from them |
| `custodian-3/shares-2-as-dealt.json`, `shares-2-as-spoiled.json`, `shares-2-at-the-end.json` | `follows`: the shares of generation 2 in R3's copy of the outbox as they were dealt, as they stood from the spoiling on — R3's own envelope put out by another's —, and at the end of the run: the file the sentinel's record names, taken from the standby |
| `standby/generation-3.shares.json`, `generation-4.seal.json`, `generation-4.shares.json`, `heartbeat-b-every-word.json`, `heartbeat-b-final.json` | `follows`: the shares of the first generation the standby's sentinel sealed, with the words beside them; the same state sealed anew and its shares; that sentinel's heartbeat once it held a word of every custodian, and once all three held their shares of generation 4 |
| `custodian-N/copy-when-away.txt`, `heartbeat-when-away.json`, `heartbeat-own.json` | `word`: what the copy of a custodian that went away held then, the sentinel's last word in it, and that word in its copy at the end of the run |
| `standby/path.jsonl`, `path-while-closed.jsonl`, `path-opened-at.txt` | `word`: every request the path saw — when, from where, what was asked, whether it was closed for the sentinel's words then, whether it carried it and the status that went back; the same up to the standby's look with the path closed; and when it was opened |
| `standby/closed-custody-view.json`, `closed-restore-record.json`, `closed-restored-entries.txt`, `replica-heartbeat.json` | `word`: what the standby held with the path closed still — the key it was assembling, no share, no refusal counted, no restore — and the sentinel's last word in its copy, the file the custodians were named by its digest |
| `custodian-N/vcek-cache.txt`, `primary/vcek-cache.txt` | the certificates of the chips whose reports the machine verified, each with the time AMD gave it: what a first pass waited for (empty on a simulated chip) |
| `standby/restore-record.json`, `custody-view.json`, `receipt.json`, `receipt-signed.json` | what the destination says it did; the key it assembled; the receipt and the two releases it names |
| `standby/restored.sha256`, `answer-restored.json`, `replica.txt` | the restored files, the question answered from them, and what its copy of the outbox holds |
| `standby/standby-sentinel-identity.json`, `after-restore-config.json`, `go-on.log`, `standby-sentinel.log` | the acceptance: the standby's own sentinel as the policy names it; the command `acp-bootstrap` ran after the restore, what it said, and that sentinel's log |
| `standby/generation-3.seal.json`, `generation-3.sha256`, `heartbeat-b.json`, `outbox-b.txt` | the generation sealed on the standby with its custody and its files; its sentinel's heartbeat — which custodians hold it; its own outbox |
| `standby/continue.json`, `replay-3.json`, `answer-continued.json`, `trained-at.txt` | the training that went on there, held to the recipe, and the question answered from it |
| `custodian-N/standby-copy.txt` | the acceptance: what the custodian's copy of the standby's outbox holds |
| `standby/training-let-go-at.txt`, `train-waited.txt`, `heartbeat-b-let-go.json` | `follows` and `replace`: when the run let training on the standby go, and how long `go-on.sh` held it back; in `replace` the heartbeat of the standby's sentinel then, naming the re-dealing in force |
| `standby/receipt-signed-end.json`, `receipt-end.json` | `replace`: the receipt of the first restore as it stands before B is lost — signed again for each release and each share refused after the key was assembled: R4's among the refused |
| `standby/custody-lineage-N.json`, `generation-b-N.seal.json`, `outbox-b-end.txt`, `heartbeat-b-end.json` | part two: the lineage the standby's sentinel keeps beside its records, every generation it sealed, its outbox and its last heartbeat, at the end of the run or when B is lost |
| `operator/failover-2.json`, `failover-2-verify.txt`, `anchors-2.json`; `standby/failover-2.json`, `go-on-next.log`, `generation-next.seal.json`, `heartbeat-b-next.json`, `standby-sentinel-next.log` | `replace`: the next policy, what it names and that it stands, its anchors; B's sentinel started again under it, the generation it sealed there, its heartbeat then and its log |
| `custodian-N/word-came-in.json`, `re-dealings.txt` | part two: R4's word once a re-dealing brought it in; the re-dealings each machine keeps at the end, by ID |
| `custodian-N/report-1.json`, `failover-policy-2.json`, `allow-2.json`, `verifiers-2.json`, `seal-keys-3.json`, `report-2.json` | `replace`: the report under the first policy, kept when `sagvd failover` is started again under the next; that policy as the machine took it, what it may release to, the verifiers it built — an entry of each kind the next policy pins, and of each kind only the policy before pins, whose chain it tends still, held to that policy (on 2026-11-28 in three clouds every custodian of the set in force refused to start under the next policy with the next's alone: the policy before pinned R1's family, which the next pins no more) —, its keys; its report at the second loss |
| `standby-c/` | `replace`: C, as the standby's record is in part one — what it restored at the second loss, its receipt, the question answered from it |
| `<leg>-so-far/` | a run that did not pass: of a machine still at work when the run ended, its record as it stood at its last minute — its own account so far, and under `live/` the last 4 MB of each of its live logs (`lib.sh`, `so_far`) |
| `*/steps.txt`, `*/console.log`, `*/system.txt`, `metadata.txt` | the script's own account; the machines, each by its own cloud's word |
| `*/admission-provision.json`, `admission-vault.log`, `admission-worker.log` | the chip of each machine held to the release's verifier before anything was asked of it: what `acpctl provision` stood up for the question, and the two daemons' logs — the session `sagvd` opened, or its refusal |
| `postman/steps.txt`, `to-custodian-N.txt`, `from-custodian-N.txt`, `postman.err` | three clouds: what the postman carried to each of the two custodians and back, by name, with how many versions of each; what did not go through at first |
| `custodian-2-instance.txt`, `custodian-3-instance.txt`; `…-instance-end.txt` | three clouds: what EC2 and Azure say of the custodian's machine — its type, where it stands, SEV-SNP enabled, a Confidential VM with its vTPM —, taken once the three custodians are admitted, while it stands; and again at the end of the run, when a custodian lost in part two's second loss is terminated (on 2026-11-28 the first run to lose R2 so took its record at the end only, and the check read "terminated" for "running"). Nothing that names an account |
| `sha256sums.txt` | every file of the record |

No adapter, optimizer state, share or key is in the record: digests,
answers, token IDs and public halves only.

## What it does not show

- **The model's answers while training runs, and a second hop.** The
  standby's script asks the question once of what was restored and once
  of what training made; the service that answers beside the training is
  the closed-turn kit's subject (C62). That the chain moves again under
  the operator's next policy, and that a custodian is no worse for being
  started again after the failover, are on the release binaries
  (`TestLiveCustody_TheStandbyGoesOnAndTheChainMovesAgain`), not here.
- **The standby going on in `behind`.** There the policy names no sentinel
  of the standby's, and the run ends with the restore, as it did.
- **In `word`, a path anywhere else, and the word kept from the standby
  too.** The path of that run is a process on the standby's machine with
  the transport's key: it can read what it carries and choose what not to
  carry, which is more than a network between two machines can. It shows
  what whoever stands there gets — a delay — and nothing of a network
  device. A word kept from the custodians and from the standby as well is
  the bound the decision record states, and no run shows a way around it:
  the generation the known word names is restored. A standby started
  again, and a report of a compromise as the later word, are on the
  package tests (`TestWords_TheSentinelsWordsThisCopyHolds`,
  `TestCustodians_WhichWordOfTheSentinelsIsItsLast`).
- **A lost custodian replaced.** After a run of part one the set is two
  custodians, each of which has recorded that it holds the third lost. The
  replacement — the two that are left bringing a machine of the reserve
  in, without a person — is part two of the kit: its first act is the mode
  `replace`, and what it refuses the modes `replace-alone` and
  `replace-stranger`. In the runs where the
  standby does not go on, a custodian's command ends with the restore,
  before the two minutes are over: its log then holds no record of the
  loss. And a custodian that this run keeps away, or kills and starts
  again, may or may not be silent for two minutes; what `check.sh` holds
  every log to is that nobody who was there all along was held lost, that
  every holding stands on questions unanswered for longer than the policy
  says, and that no custodian lost for good answered again.
- **Another reason to release nothing, and a standby that is not what the
  policy pins.** In `follows` R2 releases nothing because its share is
  dealt to a key it no longer has. A custodian that sees no trigger at
  all, or refuses the generation the two others release for another
  reason, follows them by the same checks:
  that is exercised on the release binaries
  (`TestLiveCustody_ACustodianThatSeesNoTriggerFollowsTheOthers`) and by
  the package tests, not here. So is what R2 does not follow: fewer words
  than the threshold, words under another policy or to the primary's
  sentinel, a record that is not the standby sentinel's or not on its
  chain. And R2 holds no share of generation 3: that generation has two
  holders, and the set is whole from generation 4 on.
- **Places without common administration.** In one cloud `run.sh` puts the
  five machines in four regions of one project. In three clouds the
  custodians stand with three providers, on three families of chip — and
  all three accounts are still one operator's, as the postman and the
  bucket are. Custodians under administrations that do not answer to one
  another are a deployment's to arrange; the kit shows that the protocol
  does not mind where they stand.
- **Custodians on other chips, outside the layout of three clouds.** In one
  cloud all five machines are `gcp-sev-snp`. A sentinel itself attests on
  `gcp-sev-snp` in both layouts: the primary and the standby are on
  Compute Engine.
- **The hand-off to a custodian in another cloud, by another road.** The
  operator's public key, the policy and the anchors reach R2 and R3
  through the postman, as they reach the other machines through the
  bucket: the kit's hand-off is the kit's. In a deployment the operator's
  key is put on a custodian by whoever installs it.
- **A custodian's console on Azure.** On a run that does not pass, `run.sh`
  keeps the serial console of every machine on Compute Engine and what
  EC2 kept of R2's — with the number of the account taken out, and the
  names of whoever runs the kit: the machine's own agents print them
  there — the guest agent makes a user for each key `gcloud` put in the
  project's metadata, under this workstation's user —, and a record names
  no account. A console that names one still is not kept. `check.sh`
  holds every record to that: no AWS account number where a message or
  an ARN gives one, no IAM unique ID — the account number is read out of
  those —, no path of an Azure subscription, and no name of whoever runs
  the kit, by the names `run.sh` gives it (`VG_RUNNER_NAMES`: this
  workstation's user, and its user under OS Login). A dry run gives none:
  its machines are processes of the workstation, under its user, and its
  record stays there. Azure keeps a console only
  with boot diagnostics, which the run does not set up: R3's trace is its
  own record, if it sent one.
- **Transport of each machine's own.** The standby's TLS pair, the client
  pair the custodians reach it with and the token are the deployment's,
  made by the operator and handed out through the run's private bucket.
  What a custodian releases, and to whom, rests on signatures and on the
  chips' reports, not on them.
- **A person stopping it.** The operator's stop list stops nothing in the
  run. The stop at two of three custodians, and no key destroyed under a
  stop, are exercised by the package tests
  (`TestCustodians_TheOperatorsStopAtTwoOfThreeStopsTheRelease`,
  `TestKeeper_NothingIsDestroyedUnderTheOperatorsStop`).
- **A quarantine outside its own run.** In every mode but `quarantine` the
  policy's quarantine is zero.
- **More of the sentinel's arming than one canary.** The primary arms one
  path and no probe. A start with other tripwires than those of the
  record, a record that is gone, a probe that stopped passing, and an
  outbox that was emptied are exercised by the package tests
  (`TestAStartDoesNotChangeTheArming`,
  `TestAProbeThatStoppedPassingWhileTheSentinelWasDownFires`,
  `TestFailoverWhenTheArmingRecordIsGone`). In `restart` and `rearmed` the
  primary's sentinel alone is taken down; the machine stands until the run
  deletes it.
- **A custodian that never saw the sentinel on its arming.** In `rearmed`
  R2 and R3 are killed and started again after the sentinel left the
  arming the policy names, and go on from its last word that counted,
  which each kept. A custodian that is started for the first time only
  then has kept nothing: it has seen no word of the sentinel the policy
  names, and waits for a first one. That is exercised by the package tests
  (`TestWatcherTakesFromItsRecordOnlyWhatCountsUnderItsPolicy`), not here.
  So is a record that was spoiled, or removed, on the custodian's own
  host: against the host of one custodian stands the threshold (ADR 0043,
  "What it assumes, and its limits").
- **A restore that outlasts a decision, and a restore from an earlier
  alarm.** In `alone` the standby restores within the life of the
  decisions that gave it the key. A standby that takes longer, so that the
  custodians decide again and confirm under their next decision, and a
  restore the custodians refuse because the primary spoke on after the
  alarm it was made on, are exercised by the package tests
  (`TestCustodians_ARestoreThatOutlastsADecisionIsConfirmedUnderTheNext`,
  `TestCustodians_ARestoreFromAnEarlierAlarmIsNotThisFailovers`).
- **A machine restarted.** R3's process is killed and started again on
  the same boot; R2's is stopped and started again. Neither machine is
  powered off: a custodian's keys opened again after a reboot are the
  sealing's subject (ADR 0022, ADR 0037), not this kit's.
- **One clock.** A destruction is dated by its custodian's clock, and the
  word it rests on by the standby's. The check that no destruction is
  dated before its word compares the two; it holds while the two clocks
  differ by less than the answer takes on its way back — tens of
  milliseconds between the regions of a run. In one cloud the machines
  keep their time from one provider; in three clouds from three.
- **A copy changed, not shortened.** In `behind` a record is taken out of a
  custodian's copy. A record written over, and a shares file that is not
  its record's sharing, are exercised by the package tests
  (`TestCustodians_AFileThatDoesNotVerifyGivesWayToTheStandbys`).

## Records

The records of this kit's runs on real chips, at the tree of #235
(`6717f570`; ADR 0042, step 14; C63, Drill X). A record of the layout of
three clouds goes to `evidence/three-clouds/<stamp>/` for the acceptance
(`quorum`) and to `evidence/three-clouds/<mode>/<stamp>/` for another mode;
in one cloud, to `evidence/<mode>/<stamp>/`.

| Record | Mode, layout | Checks |
|---|---|---|
| [`runs/authority-quorum/three-clouds/replace/20261128T171901Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/replace/20261128T171901Z) | `replace`, three clouds — the claim's (C63) | 125 ok |
| [`runs/authority-quorum/replace/20261129T023549Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/replace/20261129T023549Z) | `replace`, one cloud — the rehearsal | 111 ok |
| [`runs/authority-quorum/three-clouds/preflight/20261128T182721Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/preflight/20261128T182721Z) | the preflight, three clouds | 32 ok |
| [`runs/authority-quorum/three-clouds/20261128T183822Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/20261128T183822Z) | `quorum`, three clouds | 99 ok |
| [`runs/authority-quorum/three-clouds/alone/20261128T194935Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/alone/20261128T194935Z) | `alone`, three clouds | 79 ok |
| [`runs/authority-quorum/three-clouds/behind/20261128T203913Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/behind/20261128T203913Z) | `behind`, three clouds | 76 ok |
| [`runs/authority-quorum/three-clouds/quarantine/20261128T212349Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/quarantine/20261128T212349Z) | `quarantine`, three clouds | 83 ok |
| [`runs/authority-quorum/three-clouds/restart/20261128T221804Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/restart/20261128T221804Z) | `restart`, three clouds | 78 ok |
| [`runs/authority-quorum/three-clouds/rearmed/20261128T225019Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/rearmed/20261128T225019Z) | `rearmed`, three clouds | 99 ok |
| [`runs/authority-quorum/three-clouds/word/20261128T232600Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/word/20261128T232600Z) | `word`, three clouds | 98 ok |
| [`runs/authority-quorum/three-clouds/follows/20261129T003513Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/follows/20261129T003513Z) | `follows`, three clouds | 125 ok |
| [`runs/authority-quorum/replace-alone/20261129T012108Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/replace-alone/20261129T012108Z) | `replace-alone`, one cloud | 63 ok |
| [`runs/authority-quorum/replace-stranger/20261129T015539Z`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/replace-stranger/20261129T015539Z) | `replace-stranger`, one cloud | 112 ok |

No check failed in any of them. Ten more records, beside those of their
modes, are of runs Azure placed on a host whose chip firmware was under
AMD's floor (a reported TCB of 0x17, the floor 0x1b): the release's
verifier refused custodian 3 before anything else was made, and the run
was placed anew — `alone` three times (`20261128T191933Z`, `…192926Z`,
`…193939Z`), `behind` once (`…202856Z`), `quarantine` once (`…211405Z`),
`restart` twice (`…215755Z`, `…220751Z`), `follows` three times
(`20261129T000308Z`, `…001258Z`, `…002510Z`); each holds its runner's log
and its sums list. The thief with the sentinel's seed (N6) is the failover
kit's: [`runs/gcp-failover/20261128T181026Z`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-failover/20261128T181026Z).
A record is held to the checks of the revision that made it
(`code-rev.txt`, `kit.sha256`): one of the acceptance from before the
standby went on names no sentinel of the standby's, one from before the
operator said the anchors holds none, one from before the machines held
their chips to the release's verifier says nothing of that, one from
before a custodian kept the sentinel's last word beside its audit log
holds none, and the checks of today do not pass on any of them.

## Cost

`run.sh`: two `n2d-standard-8` and three `n2d-standard-2` SEV-SNP VMs for
about an hour — the acceptance some minutes more, for the training and the
replay on the standby — in four regions, and a bucket of about a hundred
megabytes.
That is 22 vCPUs in all and at most 10 N2D vCPUs in one region (the
primary and custodian 1): a custodian runs `sagvd failover` and nothing
else, and two vCPUs carry it. Where a project's quota is 32 vCPUs across
regions and 16 N2D vCPUs in a region, the run leaves room for another
small machine there. By list prices it is a few dollars a run: an
estimate from the machines' hours and the traffic, not a bill.

Part two: R4, one `n2d-standard-2` more from the start; in `replace` C,
an `n2d-standard-8`, once A and R1 are deleted, and in `replace-stranger` X,
an `n2d-standard-2` — 24 vCPUs at the most, for two hours or so in
`replace` (the next standby installs the model's runtime, and B trains once
more under the next policy) and about one in each refusal.

In three clouds: the two `n2d-standard-8`, one `n2d-standard-2` and one
`e2-small` on Compute Engine, one `m6a.large` on EC2 and one
`Standard_DC4as_v5` on Azure — 18 N2D vCPUs, two vCPUs on EC2 and four on
Azure — for the same hour and some minutes more: the two
custodians outside Compute Engine, the postman and R1 are brought up
first, and the two large machines are booted once the release's verifier
has admitted the chips of all three custodians. It needs
`aws` and `az` signed in beside `gcloud`, an EC2 region that offers
SEV-SNP (`VG_AWS_REGION`), and DCasv5 quota where the Azure machine goes
(`VG_AZURE_LOCATION`). Which host a machine is placed on is the cloud's to
choose: one whose chip firmware is below AMD's floor is refused by the
admission, the run ends within minutes with the verifier's reason, and
the next run is placed anew. The Azure machine's size (`VG_AZURE_SIZE`)
is the one the deploy kit's records were made on; on 2026-11-20 four
machines of the size below it, in two regions, each stood on a host under
that floor. The zones of one region can differ as well: on 2026-11-28 two
runs in westeurope were refused so, and one machine of this size in each
of its zones showed why — the hosts of zone 1 ran the SNP firmware 0x1C,
those of zones 2 and 3 0x17, under the floor of 0x1B —; `VG_AZURE_ZONE`
names the zone, where Azure otherwise chooses it.
