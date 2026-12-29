# fleet-ring: a model that moves by itself among five servers in three clouds

A model runs on one server of five and is lost with it. Three custodians, each on a
machine of its own, notice the silence, choose the next server by the operator's
rule and release their shares of the key there. The server restores the model, holds
it to its gate and goes on. Nobody acts between moves. The operator watches at the
console, and one press there stops everything.

Claim [C64](../../../VERIFIABLE-CLAIMS.md#c64) stands on this kit. The design is in
ADR [0044](../../../docs/adr/0044-a-fleet-and-a-rule-the-ring.md),
[0045](../../../docs/adr/0045-the-stop-halts-the-ring.md) and
[0046](../../../docs/adr/0046-a-persons-console-asks-the-fleets-custodians.md), the
operator's guide in [A fleet](../../../docs/operator/11_fleet.md), the limits in
[Known limits](../../../KNOWN_ISSUES.md#fleets).

## The machines

In three clouds, each on an AMD SEV-SNP chip:

| Cloud | Servers | Custodians |
| --- | --- | --- |
| Google Cloud | server 1 (europe-west4), server 4 (us-central1), server 5 (europe-west3): `n2d-standard-8` | custodian 1 (europe-west4): `n2d-standard-2` |
| AWS, us-east-2 | server 2: `m6a.2xlarge` | custodian 2: `m6a.large` |
| Azure, westeurope | server 3: `Standard_DC8as_v5` | custodian 3: `Standard_DC4as_v5` |

Servers run `acp-bootstrap` and custodians `sagvd failover`. The operator's console,
`vgconsole`, runs on your computer. The model starts on server 1. In the layout
`one-cloud` every machine is on Google Cloud, and the servers are `n2d-standard-4`.

## What it needs

- `gcloud`, signed in to a project. Quotas of 32 vCPUs across regions and 16 N2D
  vCPUs in a region suffice; the kit reads them first and makes nothing if they do
  not.
- for `three-clouds`, `aws` and `az`, signed in. It takes 10 vCPUs on AWS and 12 of
  the DCasv5 family on Azure, 16 while a refused host is held; the kit does not read
  these quotas
- Go, `git`, `python3`, `ssh`, `rsync`, `curl` and `openssl`
- 65 minutes for the mode `ring` and 23 to 44 for any other; in one cloud 84, and 23
  to 40

## Run it

```bash
export VG_GCP_PROJECT=<gcp-project>
scripts/hardware-test/fleet-ring/run.sh <mode> <three-clouds|one-cloud>
```

| Variable | Default | What it sets |
| --- | --- | --- |
| `VG_AWS_REGION`, `VG_AZURE_LOCATION` | `us-east-2`, `westeurope` | the regions |
| `VG_AZURE_ZONES`, `VG_AZURE_ROUNDS` | `1 2 3`, 18 | the zones asked for a machine on Azure, and how many times at most |
| `VG_MAX_RUN` | 240 | the minutes after which each cloud ends a machine by itself |
| `VG_TEMPO` | 6 | how many times longer than on one computer the kit waits |

## The modes

| Mode | What it does, and what must follow |
| --- | --- |
| `ring` | Destroys the primary three times in a row; each time the model goes on at another server. Before each move the likeliest next server is made worse, by a copy that falls behind or by memory taken from it, and every custodian leaves it out. In the third move the operator stops everything; nothing moves until the stop is lifted. |
| `stale` | Holds back the copy of the next server on the list. The model goes to another. |
| `split` | Sends the shares of one move to two servers. One gives its share up, and the key comes together at the other. |
| `stranger` | Gives another chip a server's sealed files: it cannot open them. Another server answers at that server's address: no custodian believes it. |
| `stop` | Stops everything, then destroys the primary. Nothing moves. |
| `lift` | Stops everything, then lifts the stop. The model halts, then goes on at the same server in the same turn. |
| `cut` | Cuts the primary off from the custodians. Its sentinel halts by itself before any of them decides. Once they are heard again, the model moves. |
| `replace` | Loses a custodian between moves. The machine of the reserve takes its place and releases a share in the next move. |
| `renew` | Brings the operator's next policy to one machine after another. The model pauses only while its own server starts again, and the next move is made under the new policy. |

Without a cloud, the tests `TestLiveRing_*` in
[`test/integration`](../../../test/integration) hold the programs to the same
scenarios.

## What it does

1. Builds the programs and makes the machines, each reached over ssh under keys made
   for the run, from your address alone. The kit asks `checkip.amazonaws.com` for it.
2. Each machine makes its keys, seals them and prints its identity; no key leaves it.
   Each server arms its sentinel's tripwire on the record.
3. The operator signs the policy: the servers as they printed themselves, the
   custodians and the rule. Every machine on Google Cloud and Azure is given AMD's
   certificates for the chips there; EC2's reports carry their own.
4. The servers and custodians start, and the operator opens the fleet's pass at the
   console.
5. The mode runs. The kit does only what an operator and an adversary do: it presses
   Stop and Resume, destroys a primary, cuts a machine off. Sealed copies and shares
   go from machine to machine without it.
6. The record is gathered and checked. What the console showed, read once a second,
   must agree with the logs of the machines.
7. Every machine and rule is removed, after a failure too.

## What to know

- A move takes about a minute from the loss of the primary, 30 seconds of it the
  alarm. After a stop in the middle of a move the next decision waits until those the
  stop closed have run out: 15 minutes.
- Azure chooses the host, and some have firmware the verifier refuses. The kit gives
  such a machine up and asks for another in the next zone. The AMD bulletins whose
  fixes no host there shows are accepted by name
  ([`accept-without.txt`](../../../deploy/azure/accept-without.txt)).
- On EC2 a report names no chip: a server there is pinned to the provider and its
  measurement.
- Google Cloud offers SEV-SNP in few regions; `us-east4` refuses it in every zone.
- If your computer goes down during a run, the clouds end the machines after
  `VG_MAX_RUN` minutes; on Azure disks and addresses stay.

## On one computer

`dry-run.sh <mode>` runs a mode without a cloud: every machine is a folder and its
processes, the chip is simulated, and a tree of files stands for the model. It shows
the rules, not real chips, sealed keys, the model or the times. The mode `ring` takes
half an hour, any other two to five minutes.

## Evidence files

| In `evidence/<layout>/<mode>/<UTC time>/` | |
| --- | --- |
| `steps.txt`, `moves.txt`, `degraded.txt` | each step with its time, each move, each server made worse |
| `operator/` | the policy, the identities, the stop lists, the fleet's pass, and `screen.jsonl`: what the console showed |
| `server-N/` | its configuration, identity, arming and log, and of each chain the heartbeats and seal records |
| `custodian-N/` | its report and log, and its audit log with the key it verifies under |
| `machines.txt`, `left-after-the-run.txt` | the machines, and what the clouds list after the run |

No bundle, key or share is in it, and nothing names whoever ran it. The last line of a
good run begins with `RUN (<mode>, <layout>): PASS`. `check.sh <record>` checks any
record again and replays the custodians' logs with
[`tools/auditor`](../../../tools/auditor), which has nothing of the product in it. The
runs on record are in
[`runs/fleet-ring`](https://github.com/vault-genome/evidence/tree/main/runs/fleet-ring).
