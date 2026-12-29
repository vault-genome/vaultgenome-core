# closed-turn: a standby goes on by itself

A model is being trained on one AMD SEV-SNP machine, and it answers. The machine is
lost. The last sealed generation comes back on a standby under a gate that must be
EXACT, and from there nobody does anything: the standby trains on, seals what it
trains under a sentinel of its own, and answers, each answer naming the genome it came
from. The authority, on a third machine, records the chain the standby continues and
goes on watching it ([C62](../../../VERIFIABLE-CLAIMS.md#c62)).

The design is [ADR 0041](../../../docs/adr/0041-a-standby-goes-on-by-itself.md); the
operator's guide is [Failover](../../../docs/operator/07_failover.md).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for three
  Confidential VMs (AMD Milan, SEV-SNP): two `n2d-standard-8` in one zone, which take
  16 N2D vCPUs of its region's quota, and one `n2d-standard-4` in another region. A run
  takes 31 minutes, a negative one 18, and costs under two dollars by list prices.
- `gcloud`, signed in; Go, `git` and `python3`.
- For `dry-run.sh`: Go and a Python with the worker's runtime and `pytest`, named by
  `VG_PYTHON`.

## Run it

```bash
bash scripts/hardware-test/closed-turn/dry-run.sh                      # no cloud: the standby's part, on a workstation
bash scripts/hardware-test/closed-turn/run.sh <gcp-project>            # three SEV-SNP machines
bash scripts/hardware-test/closed-turn/run.sh <gcp-project> negative   # a standby whose gate cannot be passed
bash scripts/hardware-test/closed-turn/check.sh <evidence directory>   # hold a record to the checks again
```

After the mode `run.sh` takes the zones of the primary and the standby, then those of
the authority: two lists with commas, tried in order. They are in europe-west4 and
us-central1 unless given; not every zone offers SEV-SNP on `n2d`.

## What it does

The primary ([`primary.sh`](primary.sh)) trains and answers. The authority
([`authority.sh`](authority.sh)) runs `sagvd failover` alone. The standby
([`standby.sh`](standby.sh)) runs `acp-bootstrap`, configured with one command to run
after a restore that passed its gate: [`go-on.sh`](go-on.sh).

1. The standby makes its own sentinel's key, seals it to its chip and gives the operator
   the public half.
2. The primary takes the first 80 steps of the
   [`training-continuity`](../training-continuity/README.md) recipe. The operator signs a
   v2 failover policy: it names the standby's own sentinel before any failure, moves
   the model only after 30 s without a heartbeat, and requires EXACT.
3. The primary goes on to step 160, generation 1, answers a question from it, and cuts
   its own power on the way to step 240. `run.sh` deletes the machine.
4. The authority releases generation 1's key to the standby and confirms the restore.
   It does not exit.
5. `acp-bootstrap` runs `go-on.sh`, once. It moves no key. It starts the standby's
   sentinel, the model's answers (`vg-genome answer --listen`) and the training,
   `finetune --continue` to step 240. The kit's own script only asks the question again
   and again. The answers come from step 160, with the tokens the primary gave, then
   from step 240.
6. The standby's sentinel seals generation 2, with its chip's report and generation 1 as
   its parent. The authority writes `CHAIN_CONTINUED` to its audit log.
7. Generation 2's key is released to the standby again. The copy restored from it gives
   the listener's tokens, and nothing is started a second time.
8. `replay`, and the recipe run in one go, show that what the standby trained is the
   recipe. `run.sh` stops the authority and deletes the machines, the firewall rule and
   the bucket, also when a step has failed.

In the negative run the standby's base model has one byte more in its `config.json`. The
genome pins its base, so the restore must fail at the gate: nothing may start, no file of
the genome may stay, and the authority must leave with 1 and the standby's reason.

`dry-run.sh` holds `go-on.sh` to eleven checks with a simulated TEE and a tiny model. It
says nothing about real chips or timings.

## Evidence files

The kit writes to `evidence/<stamp>/` and `evidence/negative/<stamp>/`, which git leaves
out. The runs kept are in
[`runs/closed-turn`](https://github.com/vault-genome/evidence/tree/main/runs/closed-turn).

| | |
| - | - |
| `runner.log` | every step, and every check with its verdict |
| `primary/` | `answer-1.json`, `replay-1.json`, `generation-1.seal.json`: generation 1 |
| `authority/` | `failover-policy.json`, `report.json`, `report-continued.json`: the policy, the failover, the chain continued. `audit-events.jsonl`, `audit-verify.json`: the log, verified offline |
| `standby/` | `go-on.log`, `services.log`: the command and what it started. `answers.jsonl`: every answer. `generation-2.seal.json`, `chain.txt`: the chain. `replay.json`, `compare.txt`: the recipe. `nothing-started.txt`, `cut-short.txt`: the negative run |

`run.sh` says `RESULT: PASS` or `RESULT: FAIL` after its checks. It exits with 4 when
something of the run is left in the cloud, and names it. The record holds digests,
answers and token IDs: no adapter, optimizer state or key.

## Scope

- One policy serial performs one failover. A model that goes on from server to server is
  [`fleet-ring`](../fleet-ring/README.md).
- `go-on.sh` starts transient systemd units, which do not come back after a reboot. Units
  that do are the operator's to write.
- The listener is on loopback behind a bearer token, and the kit asks it one question.
- Answers and training share the standby's eight vCPUs: an answer takes 10.9 s instead of
  3.2 s. A model that must answer quickly while it trains needs cores for its answers.
