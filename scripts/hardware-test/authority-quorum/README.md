# authority-quorum: any two of three custodians give the key back

No machine holds a genome's key. The primary's sentinel deals each generation's key
in three shares, one for each custodian the policy names. The kit destroys the
primary and a custodian at once. The two left each decide by themselves and release
their shares to the standby, which restores the last generation under its gate and
goes on training. With a machine in reserve the set is then made whole with nobody
acting, and survives a second such loss.

Claim [C63](../../../VERIFIABLE-CLAIMS.md#c63) stands on this kit. The design is in
ADR [0042](../../../docs/adr/0042-the-authority-is-a-set-of-custodians.md) and
[0043](../../../docs/adr/0043-the-sentinels-arming-is-on-the-record.md), the
operator's guide in [Failover](../../../docs/operator/07_failover.md), the limits in
[Known limits](../../../KNOWN_ISSUES.md#custodians).

## The machines

Each attests with its own AMD SEV-SNP chip. On Google Cloud A and B are
`n2d-standard-8` and the custodians `n2d-standard-2`.

| Machine | `one-cloud`, the default | `three-clouds` |
| --- | --- | --- |
| A, the primary: the training and its sentinel | europe-west4 | the same |
| B, the standby: `acp-bootstrap` and the gate | us-central1 | the same |
| R1, a custodian: `sagvd failover` | europe-west4 | the same, with a vTPM |
| R2, a custodian | europe-west3 | AWS us-east-2, `m6a.large` |
| R3, a custodian | asia-southeast1 | Azure westeurope, `Standard_DC4as_v5` |
| R4, the reserve, in the modes named `replace` | us-central1 | europe-west3 |

In three clouds a plain `e2-small`, the postman, carries files between the run's
bucket and R2 and R3; it holds no key.

## What it needs

- `gcloud`, signed in to a project. At most 24 vCPUs run at once, 10 of them N2D
  in one region.
- for `three-clouds`, `aws` and `az`, signed in, with DCasv5 quota on Azure
- Go, `git` and `python3`
- half an hour to 51 minutes, and a few dollars at list prices

## Run it

```bash
scripts/hardware-test/authority-quorum/run.sh <gcp-project> [<mode>] [one-cloud|three-clouds]
```

| Variable | Default | What it sets |
| --- | --- | --- |
| `VG_ZONES_A`, `VG_ZONES_B`, `VG_ZONES_R2`, `VG_ZONES_R3`, `VG_ZONES_R4`, `VG_ZONES_C`, `VG_ZONES_X`, `VG_ZONES_P` | in `run.sh` | the zones asked for the machine, in order; R1's are A's, P is the postman |
| `VG_AWS_REGION`, `VG_AWS_TYPE` | `us-east-2`, `m6a.large` | where R2 stands |
| `VG_AZURE_LOCATION`, `VG_AZURE_SIZE`, `VG_AZURE_ZONE` | `westeurope`, `Standard_DC4as_v5`, Azure's choice | where R3 stands |

## The modes

| Mode | What it does, and what must follow |
| --- | --- |
| `quorum`, the default | Destroys A and R1 at once. R2 and R3 give the key, and generation 2 comes back EXACT. B goes on and seals generation 3, and both take their shares of it. |
| `alone` | R2 is away too, and R3's share alone is no key. R3, killed in mid-failover, goes on from its own log; once R2 is back, the two give the key. |
| `behind` | B has only generation 0, and R2 has lost its record of it. The keys to it were kept, and it comes back. |
| `quarantine` | The policy distrusts the last four minutes. B names the generation sealed before them, and it comes back. |
| `restart` | The sentinel is killed, its tripwire touched and the model changed. Started again, it reports that and seals nothing; generation 2 comes back. |
| `rearmed` | The tripwire is armed again without a new policy, and a changed model is sealed as generation 3. R2 and R3, killed and started again meanwhile, refuse it; generation 2 comes back. |
| `word` | The network keeps the sentinel's last word from R2 and R3. They refuse nothing and ask again; once it comes through, generation 2 comes back. |
| `follows` | Only A is lost. R3 finds its share spoiled, takes the right one from B and gives it. R2 has lost the key of its share: it gives nothing, follows the others, and holds a share of what B seals next. |
| `replace` | After `quorum`, R4 takes R1's place and the shares are dealt anew; no key is assembled. The operator's next policy makes B the primary and a new machine, C, the standby. B and R2 are destroyed at once; R3 and R4 give C the key. |
| `replace-alone` | One cloud only. A, R1 and R3 are destroyed at once. R2 alone gives no key and brings no machine in. |
| `replace-stranger` | One cloud only. Machine X, which no policy names, answers at R4's address under R4's certificate. R2 and R3 refuse it; then R4 comes in. |
| `preflight` | Three clouds only, to be run first. Makes the custodians and the postman: each chip is admitted, each custodian makes its keys. |

## What it does

1. Makes the machines, in three clouds the custodians first. Each holds its own chip
   to the release's verifier before anything else.
2. Each custodian makes its keys and seals them to its chip. A arms its sentinel's
   tripwire.
3. The operator, on your computer, signs the policy: three custodians in three
   places, a threshold of two, the sentinel and its arming, the standby, an alarm
   after 30 seconds of silence, an EXACT gate.
4. Each custodian gives the sentinel a key for its next share, under its signature
   and its chip's report. A seals three generations of a LoRA of
   Qwen2.5-0.5B-Instruct.
5. Each custodian destroys the keys the policy lets go, once the standby holds a
   later generation whole.
6. The mode runs. A destroyed machine loses its power and is deleted.
7. The restored model gives the primary's answer, token for token. The standby signs
   a receipt that names the two releases.
8. The record is checked. Every machine, rule and bucket is deleted, after a failure
   too.

## What to know

- Azure chooses the host, and the verifier refuses one whose firmware is below AMD's
  floor. The run then ends within minutes: run it again, or name another zone.
- Google Cloud offers SEV-SNP in few regions. us-east4 and us-east1 have refused it,
  and are the last choice for R4 in `one-cloud` and for C.
- The three clouds' accounts are one operator's here. Custodians under separate
  administrations are for a deployment to arrange.

## On one computer

`dry-run.sh`, with the same mode and layout, runs the machines' scripts with a
simulated chip and a tree of files for the model. It says nothing about real chips or
times.

## Evidence files

| In `evidence/`, by layout, mode and UTC time | |
| --- | --- |
| `runner.log` | each step, and each check with its verdict |
| `operator/` | the policy, and the anchors for each family of chip |
| `primary/`, `standby/` | seal records, heartbeats, the receipt, the answers |
| `custodian-N/` | its report and log, and its audit log with its offline verification |
| `operator-destroy.txt` | the destroyed machines, as their cloud saw them |

It holds no adapter, optimizer state, share or key. A good run ends with
`RESULT: PASS`; `check.sh <record>` checks a record of the same revision again. The
runs on record are in
[`runs/authority-quorum`](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum).
