# failover-negatives: one attack, eight policies, seven refusals

The [failover drill](../gcp-failover/README.md) shows the authority moving a model.
This kit shows it refusing to. A model is attacked once on a real AMD SEV-SNP
machine, and the operator puts eight policies, one after another, before the
authority. It must refuse seven, each for its own reason, and carry out one: a
move to the newest state whose bytes match the sentinel's signed record.
Claim [C22](../../../VERIFIABLE-CLAIMS.md#c22) stands on it.

The design is [ADR 0012](../../../docs/adr/0012-sentinel-and-policy-driven-failover.md)
with [ADR 0017](../../../docs/adr/0017-limits-on-the-primarys-word.md); the
operator's guide is [Failover](../../../docs/operator/07_failover.md).

## What it needs

- A Google Cloud project with room for two Confidential VMs with AMD SEV-SNP
  (Milan), `n2d-standard-8` and `n2d-standard-4`, for about 13 minutes. That
  costs a few cents. The kit tries the zone it was given, then others in Europe
  and America, in rounds until one has room.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
bash scripts/hardware-test/failover-negatives/run.sh <gcp-project> [zone]   # europe-west4-a unless given
```

## What it does

The primary ([`primary.sh`](../gcp-failover/primary.sh) of the failover drill)
fine-tunes Qwen2.5-0.5B-Instruct, its sentinel seals generations 0 and 1, and it
is attacked. The standby ([`standby-negatives.sh`](standby-negatives.sh)) holds the
authority, `sagvd`, and the destination, `acp-bootstrap`. It asks the authority
eight times, against the one compromise report:

| # | The operator's policy | What the authority must do | Exit |
| - | - | - | - |
| 1 | stands for 45 s, and has expired when the report comes | decline: *expired* | 3 |
| 2 | allows at most 1 s of lost state (`--max-rpo 1s`) | decline: *the policy allows at most 1s* | 3 |
| 3 | quarantines a day (`--quarantine 24h`) | decline: *no genome in the verified chain … checks out* | 3 |
| 4 | is good, but the operator's stop list stops everything | verify the standby's chip, then deny the key: *operator stop in force* | 1 |
| 5 | pins another machine as the standby | verify the standby's chip, then deny the key: *releases only to its standby* | 1 |
| 6 | is good; one byte of the newest bundle has been flipped in the copy | set generation 1 aside (*hashes to …, the record says …*), restore generation 0, gate it, confirm the receipt | 0 |
| 7 | is policy 6 again | refuse it at the door: *already carried out a failover* | 1 |
| 8 | is signed by a stranger under the operator's key id | refuse it at the door: *signature does not verify under the operator key* | 1 |

Policies 1 to 6 leave their events on one signed audit log. In 4 and 5 the
standby's SEV-SNP report has already verified (`CROSS_CLOUD_ATTESTATION_VERIFIED`)
when the key is refused (`KEY_RELEASE_DENIED`): the refusal is the operator's, not
the hardware's. Policies 7 and 8 leave no event, because the authority refuses a
spent policy and one it cannot verify before it acts on them.

The script stops at the first answer with another exit code or, but for the
eighth, another reason. Both machines and the bucket are deleted at the end, also
when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/failover-negatives`](https://github.com/vault-genome/evidence/tree/main/runs/failover-negatives).

| | |
| - | - |
| `standby/` | `steps.txt`: each answer with its exit code. `policy-1.json` to `policy-7.json`, each with what `acpctl failover verify` says of it; the seventh is the stranger's. `stop-1.json` to `stop-3.json`: the operator's stop lists. `report-1.json` to `report-6.json` and `failover-1.log` to `failover-8.log`: the answers. `tamper.txt`: the byte flipped. `audit-events.jsonl`, `audit-verify.json`: the log, verified offline |
| `primary/` | `sentinel.json`: the compromise report under the chip's report. `attack-at.txt` |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that each of the seven refusals was for the reason of its case, that the one move
set the spoiled generation aside and brought back the one before it, which passed
the gate, and that the audit log verifies and has every decision. The record holds
no key, seed, token or configuration.

## Scope

A stolen sentinel's seed used on a machine of another type is refused in the
[failover drill](../gcp-failover/README.md), and a primary that falls silent is
the trigger of [`failover-region-loss`](../failover-region-loss/README.md). Two
refusals are proven by tests and not on hardware: a stop that comes after the
decision and before the release
(`TestLiveCustody_AStopIssuedWhileADecisionIsOpenStopsTheNextRelease`, with three
custodians), and a forged chip report ([C7](../../../VERIFIABLE-CLAIMS.md#c7)).
