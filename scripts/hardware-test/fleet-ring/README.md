# fleet-ring — the ring on machines

The kit of stage 4 of the plan: a fleet of five servers and three custodians,
and the model moving among the servers by itself — the ring
([ADR 0044](../../../docs/adr/0044-a-fleet-and-a-rule-the-ring.md),
[ADR 0045](../../../docs/adr/0045-the-stop-halts-the-ring.md)). The primary of
a turn is destroyed; its sentinel falls silent; each custodian counts the
silence, chooses a server by its own board, and releases its share there; the
server assembles the key, restores the model, holds it to its gate, and goes on
under the custodians' words of the turn after. Nobody acts between moves. The
operator watches at their console
([ADR 0046](../../../docs/adr/0046-a-persons-console-asks-the-fleets-custodians.md)),
and stops everything there in the modes that have a stop.

Every mode of the kit is a scenario the integration tests also run on the built
programs (`test/integration/ring_test.go`, `TestLiveRing_*`): the tests hold the
product to each rule; the kit shows the same on machines, and leaves a record
that `check.sh` reads.

## The machines

| Machine | Place (the stage's page, §7) | Runs |
|---|---|---|
| server 1 | Google europe-west4 — the ring starts here | `acp-bootstrap` under the policy: the ring's hand, its sentinel, the model |
| server 2 | AWS us-east-2 | the same |
| server 3 | Azure westeurope | the same |
| server 4 | Google us-central1 | the same |
| server 5 | Google europe-west3 | the same |
| custodian 1 | Google europe-west4 | `sagvd failover` under the policy |
| custodian 2 | AWS us-east-2 | the same |
| custodian 3 | Azure westeurope | the same |
| the operator's computer | the one the run is started on | `vgconsole` with the pass of the fleet |

The kit carries no copy and no word: the servers copy each other's chains,
the custodians copy what they hold records of, and every word goes from a
custodian to a sentinel. What the kit does is what an operator and an
adversary do: it makes the machines, signs the operator's policy, presses
Stop and Resume at the operator's console, destroys a primary, holds a
machine still, takes what a server writes, cuts a machine off — and it reads
the public records each machine leaves.

The operator's console is the program a person has. It asks each custodian at
the custodian's own listener for people, signs a stop with the operator's key
and carries it to every one of them. `screen.py` stands in the place of the
page: it asks the program once a second for what the page would draw, keeps
that in the record, and presses the button.

## The modes

| Mode | What it shows | On the built programs |
|---|---|---|
| `ring` | The acceptance: the primary destroyed, and the ring moves — three times, each from the primary the move before made, nobody acting between. Before each move the candidate the boards would choose first — the first live server of the list on the processor the primary seals on, else the first — is made worse: its copy can take nothing more, until it is behind by more than the rule's lag; on machines, in the move of turn 1, a process of the kit's holds its machine's memory, under a rule that asks a server to have 4 GiB free (`hog.py`). Every custodian leaves it out, and its decision says why. In the middle of the third the operator stops everything: every custodian closes its decision, and nothing moves; after the lift the move is done. | `TestLiveRing_ThreeMovesInARowAndTheStopInTheThird`, `TestLiveRing_AServerWhoseCopyIsBehindIsNotChosen` |
| `stale` | The first server of the list after the primary is behind: every custodian leaves it out by its copy, and the move goes to another server. | `TestLiveRing_AServerWhoseCopyIsBehindIsNotChosen` |
| `split` | The shares of a move split between two servers — one on server 3, one on server 2 — and come together on one: server 3 gives its share up at custodian 1's asking, custodian 1 takes its decision anew to server 2, and the key comes together there; server 3 restores nothing. | `TestLiveRing_SharesSplitAndComeTogether` |
| `stranger` | Another chip given a server's home does not start as that server — on machines it cannot open that home, sealed to the server's chip; on a workstation, where nothing is sealed, the policy's pin turns it away —; the next server's machine answers at its address, and no custodian takes what it says there. The server is 2 and its stranger 3 — in three clouds 4 and 5: server 2 stands on EC2, pinned to its provider, and the run has no other chip of Azure's. | `TestLiveRing_AStrangerAtAnAddressOfTheList` |
| `stop` | The operator's stop before an alarm: the model stands; the primary destroyed under the stop, every custodian records the alarm as not acted on, and nothing moves. | `TestLiveRing_TheStopBeforeAnAlarmAndItsLift` |
| `cut` | The primary cut off from its custodians (the kit's relays in front of server 1 and of each custodian, `relay.py`): its sentinel, its lease not renewed, halts — not heard — before any custodian decides; once the custodians are heard again, the move goes to a server their boards choose. | `TestLiveRing_APrimaryCutOffFromItsCustodians` |
| `lift` | The operator's stop and its lift: the primary's sentinel halts and the model stops; at the lift both go on, on the same server in the same turn, and nothing has moved. | `TestLiveRing_TheStopBeforeAnAlarmAndItsLift` |
| `replace` | A custodian lost between moves: custodians 1 and 2 hold custodian 3 lost on its silence (the kit's policy holds a custodian lost after 60 s), the replacement brings the machine of the reserve into place 3, the sentinel of the turn deals to the new set, and the next move takes its key from that set's shares — the machine of the reserve releases its share. | `TestLiveRing_ACustodianReplacedByTheReserveMidRing` |
| `renew` | The operator's next policy, brought while the model works: it names the same machines and goes on with the ring in turn 0. Each machine is started again under it, in the order ADR 0044 gives — server 2; custodian 1; custodian 2, and at once after it server 1 and custodian 3; the other servers —, and the model stands only while its own server starts again. Server 1 seals on in the same line of generations; each custodian spends, by the count, what it took under the policy before; the operator opens the new pass. Then server 1 is destroyed, and the ring moves in turn 0 under the policy of serial 2. | `TestLiveRing_GoesOnUnderTheNextPolicy` |

What a mode takes, at the rule by default: a move about a minute after the
primary is destroyed (the alarm is 30 s); a candidate falls behind in some
two minutes (the lag is 120 s). After the lift in the middle of `ring`'s
third move the move waits for the decisions the stop closed to run out their
life — 15 minutes by default —: the server they went to restored under the
stop, is not confirmed, and holds the key until then; no share is released
while it may (ADR 0045, decision 7; ADR 0044, decision 5). On a workstation
`ring` runs some half an hour, each other mode two to five minutes.

## The run

1. The programs are built; their sums go in the record.
2. The machines are made. The operator makes its stop key, the first stop
   list, which stops nothing, and the deployment's transport.
3. Each server makes its sentinel's key, arms its tripwire on the record
   (ADR 0043) and prints what the policy pins it by
   (`acp-bootstrap identity -fleet`), and a certificate for the address it
   answers at. Each custodian makes its keys and its share keys' escrow, its
   registry anchored at the server the ring starts on, and a certificate for
   the address it answers its word at, and prints its identity. Every key
   stays on the machine that made it; the operator gathers the certificates
   into two bundles, which every machine holds the others to.
4. The operator signs the policy (schema v5): the fleet of five, each server
   at the identity it printed and the arming it was armed with, the three
   custodians, the rule the stage's page names — the product's defaults — and
   `failover verify` says it stands. It gathers the ring's anchors from what
   every machine printed of itself (`anchors.py`): by family of chip, what
   verifies a report of the family, and every measurement a server was
   printed at. Each machine builds its registry of verifiers from them, and a
   custodian its allow list (`verifiers.py`).
5. The servers and the custodians start; the operator makes the pass of the
   fleet (`acpctl console fleet-pass`) and opens it at the console; the ring
   starts on server 1, and the screen says so.
6. The mode. The screen is waited for after each move, and after each stop.
7. The record: the operator's, each machine's public records and logs, the
   custodians' audit logs once they are stopped, each with its public key
   and with what `acpctl audit query` and `audit verify` say of it, no
   bundle and no secret key; names of whoever ran it, and the address it was
   run from, written out (`redact-record.py`); the sums. Then `check.sh`,
   which also holds what the operator's screen said to what the machines and
   the custodians' logs say
   (`screen.py check`): the server the model was on, every step of each move
   at its time, the count down to each decision, why a candidate made worse
   was not ready, and each press on every custodian's log.

## The record

| File | What it is |
|---|---|
| `mode.txt`, `code-rev.txt`, `code-dirty.txt` | the mode, the code it was built from, what of it was not committed |
| `tempo.txt` | what the mode's waits were a workstation's times: 1 in a dry run |
| `binaries.sha256`, `kit.sha256` | the programs and the kit's scripts it ran |
| `machines.txt` | each machine and its place |
| `certificates.txt` | (on machines) the certificates of the ring's chips every machine held before the ring started, by chip and TCB |
| `quotas.txt` | (on machines) what the run needed of Compute Engine's quotas, and what was free |
| `steps.txt` | each step, each wait and how long it took |
| `operator/` | the policy — and in `renew` the next one, `policy-2.json` —, what `failover issue` and `verify` said, every identity, the bundles of the servers' and of the custodians' certificates (`fleet-cas.pem`, `word-cas.pem`), the pass of the fleet (`fleet.vgpass`, and of the next policy `fleet-2.vgpass`), every stop list as it was signed (`stop-N.json`: the first before the ring, the others at the console), and what the console said (`screen.jsonl`: a line whenever it said something new, and once a minute; and one for each press) |
| `server-N/` | its configuration, identity, arming, log; of each chain it keeps the heartbeats, the seal records and the arming; on machines the model's runtime as pip froze it, and what each training said |
| `custodian-N/` | its configuration, identity, report, log, its audit log (`xcc-audit.db`) with the public key it verifies under, the same as `acpctl audit query` reads it, and what `audit verify` says of it there; `check.sh` replays it by `tools/auditor`, which has nothing of the product in it |
| `moves.txt`, `degraded.txt` | each move (turn, from, to), and each candidate whose copy was made to fall behind |
| `renewed-after.txt` | (`renew`) the generation server 1 had sealed last when the next policy was signed |
| `sha256sums.txt` | the sums of every file of the record |

## On machines of the clouds

`run.sh <mode> <layout>` runs a mode on machines: `one-cloud`, every machine
on Compute Engine — the rehearsal —; `three-clouds`, the stage's fleet and
custodians on Compute Engine, EC2 and Azure (the table above). Every mode
runs on machines. `VG_GCP_PROJECT` names the project; the AWS and Azure
command lines are the runner's own. In the rehearsal, from the programs built
to the machines removed, `ring` took 84 minutes, and each other mode 23 to 40.
Compute Engine offers SEV-SNP in few regions — the rehearsal's machines
stand in europe-west4, us-central1, europe-west3 and asia-southeast1, where
authority-quorum's stood —, and five servers need places of their own: in
the rehearsal a machine's place is the zone it stands in, no two servers in
one zone and no two custodians; in three clouds a place is a region.

Every machine is reached the same way, whatever cloud it stands in: over ssh,
as the user `vg`, with the run's own key, its host key given it by the run so
that nothing is trusted on first sight; port 22 and the custodians' listener
for people (8445) are open to the runner's address alone, the servers' API
(8443) and the custodians' words (8444) to the run's machines alone
(`clouds.sh`). The run reads each machine through a
mirror of its public records — heartbeats, seal records, the arming, a
custodian's report, the daemons' logs, the list of the bundles it holds whole
(`records.sh`) —, refreshed every two seconds; no bundle, share or key is
mirrored. A destroyed machine's files in the record are the mirror's, as
it held them while the machine lived. A machine is made of what the machine scripts make on a workstation
and of its chip: the family's TEE section, the key files sealed to the chip
(`seal-keys`), a registry of verifiers built from the ring's anchors with the
AMD chains of the products each family's machines stand on (`chip.sh`), the
model's runtime and the recipe's first generation on server 1, the model's own
door at the gate. A
destroyed machine's kernel crashes (`sysrq c`); on EC2 it powers off at once
(`sysrq o`), and EC2 terminates it. A listener is cut by the machine's own
packet filter, every packet to it refused with a reset (`iptables`), as a
relay of the dry run is cut. A stranger is server S's own listener at
server V's address, through the kit's relay on V's machine, under S's
certificate, which names S's address; on a workstation every address is
127.0.0.1. The other chip, given V's home, is a machine of its own, as is
the machine of the reserve. Every machine and rule is removed when
the run ends, whatever it comes to, and what the clouds list after it is in
the record (`left-after-the-run.txt`). Should the runner's own machine go
down first, each cloud ends a machine of the run by itself once it has run
for `VG_MAX_RUN` minutes (240 by default): Compute Engine deletes it, a
machine on EC2 powers itself off and EC2 terminates it, Azure deallocates
it, its disk and address left in its resource group. A run that ended
before its record keeps what the mirror held of each machine, and the
operator's public files. The run makes nothing
unless its machines on Compute Engine fit the project's quotas with room left
for the public clock's machine, which the same project makes twice a day
(`quotas.txt`).

Each machine on Compute Engine and Azure fetches the certificate AMD gives
its chip before the ring starts (`acpctl tee prefetch`), and every machine is
given them all: no verifier asks AMD for one when the ring starts, as each
would at once, and AMD answers a burst with a wait.

No host of Azure's shows the fixes of four of AMD's bulletins yet. The ring's
verifiers accept a chip there without those four, by name and on the record,
and hold it to all the others (`deploy/azure/accept-without.txt`, ADR 0033).
Which host a machine stands on is Azure's to choose, and some of its hosts
run older chip firmware, which the programs' verifier refuses
(`docs/compliance/sev-snp-tcb-floors.md`). So the run makes its
machines on Azure first, one at a time, and has the verifier look at each
chip (the same `acpctl tee prefetch`). A machine on a host it does not take is
given up, and asked for again in the next zone (`VG_AZURE_ZONES`, `1 2 3` by
default), `VG_AZURE_ROUNDS` times at most (18 by default); so is one whose chip
is of a product the kit has no chain of AMD's certificates for, and one whose
firmware is so old that the report does not say which chip it is of (a version
below 3). `steps.txt` has the reason each time, and also why a chip could not
be read at all, which ends the run.

On a machine the daemons are root, whom a directory's mode does not stop: a
copy a mode makes fall behind is made immutable there (`chattr +i`). The
recipe's threads are the machine's vCPUs — eight on the stage's servers, as
the recipe has it, four on the rehearsal's —, and the genome carries them to
every server that trains it on and every gate that runs it. A mode's waits,
and its windows in which nothing may happen, are a workstation's times
`VG_TEMPO` (6 by default; `tempo.txt`); the life of the decisions a stop
closes is the protocol's, and is waited out as it is.

On EC2 a report names no chip (the provider's VLEK signs it): a server there
is pinned to the provider (`csp=`) and its measurement, and its sealed files
open on any EC2 guest of that measurement (ADR 0038; KNOWN_ISSUES 19). A
server on Compute Engine or Azure is pinned to its chip (`chip=`).

## Dry run

`dry-run.sh <mode>` runs a mode on one workstation: every machine a directory
and the process groups it leads, a simulated TEE, a tree of files in a genome's
shape where the model would be, a door that answers the gate with the fixtures'
references. The policy and the configurations are those of a run on machines:
TLS everywhere, sentinels armed on the record, the rule by default.

What a dry run cannot show is what only machines show: the reports of real
chips and what pins a server to its chip (`chip=`, `csp=`), keys sealed to
hardware, the model and its gate, the network between clouds, memory taken
from a server (a statement says nothing of a machine that is not Linux), the
timings. What the kit writes for each family of chip is read before any
machine is made: the configurations of a server and of a custodian, and the
registry built from what machines of the three clouds printed of themselves,
go through the programs that take them on a machine
(`cmd/acp-bootstrap/kit_config_test.go`, `cmd/sagvd/kit_config_test.go`).

## Records

The runs of this kit in three clouds, from commits `d34174e7` and `ab6cb55e`, each in
`evidence/three-clouds/<mode>/<stamp>/`:

| Record | What it ran | Commit | From the programs built to the machines removed | Checks |
|---|---|---|---:|---:|
| `ring/20261227T055351Z` | the acceptance, the claim's (C64) | `d34174e7` | 65 min | 107 ok |
| `stop/20261227T042025Z` | the stop before an alarm | `d34174e7` | 31 min | 64 ok |
| `lift/20261227T045136Z` | the stop and its lift | `d34174e7` | 29 min | 66 ok |
| `lift/20261228T162617Z` | the stop and its lift | `ab6cb55e` | 25 min | 66 ok |
| `cut/20261227T065853Z` | the primary cut off from its custodians | `d34174e7` | 17 min | 8 ok, 10 FAIL |
| `cut/20261227T071648Z` | the primary cut off from its custodians | `d34174e7` | 33 min | 57 ok |
| `stranger/20261227T074957Z` | another chip, and another server at a server's address | `d34174e7` | 23 min | 58 ok |
| `split/20261227T081326Z` | the shares of a move on two servers | `d34174e7` | 34 min | 57 ok |
| `replace/20261227T084737Z` | a custodian lost and replaced | `d34174e7` | 32 min | 59 ok |
| `stale/20261227T092000Z` | a server that is behind | `d34174e7` | 44 min | 59 ok |
| `renew/20261227T052054Z` | the operator's next policy while the model works | `d34174e7` | 33 min | 69 ok |

One of them did not pass. `cut/20261227T065853Z` ended before any server was
started: one host of Azure's had firmware so old that its chip's report does not
say which chip it is of, and the kit of that commit took the report for one it
could not read. Such a host is given up now, and another is asked for
(`887cec59`). `cut/20261227T071648Z` is the same mode at the same commit, run
again.
