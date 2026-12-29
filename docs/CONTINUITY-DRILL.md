# The Continuity Drill

A continuity drill takes away the machine a model runs on and asks three
questions. Does the model go on at another machine? Is it the same model? Who
allowed it to go there? What travels is the model's genome: the hash of its base
model, the fine-tune as an encrypted delta, and the recipe that made it.

There are eleven, each run by a kit on machines of its own in public clouds. The
first only carries a model to other hardware. In the others a machine is attacked,
goes dark or is deleted. An attack is a change to a file that nobody should touch,
then to the model itself; a machine goes dark with no shutdown and no signal to
anything on it. Every figure in the table below is from the record of its run in
[`vault-genome/evidence`](https://github.com/vault-genome/evidence), whose page says
how to verify a record on your own computer.

## How a drill is judged

When the model of a lost server moves, four things have to hold, and the record
has to show them:

1. The operator signed where the model may go: once, to one standby
   ([Failover](operator/07_failover.md)), or among the servers of a fleet, one
   move for each loss ([A fleet](operator/11_fleet.md)). The software carries that
   policy out and cannot add a machine to it.
2. The release authority gives the genome's key only to a machine the policy names,
   once its chip has proved what it runs. In X and XI the authority is three
   custodians, who hold the key in shares; two are enough, each deciding by itself.
   The decision is on the signed audit log before a key moves, and the operator's
   stop overrides every policy.
3. The gate puts the prompts sealed in the genome to the restored model, 16 in
   every drill but VI, and compares every value of its outputs with the sealed one.
   EXACT is every output byte for byte. EQUIVALENT, what another kind of processor
   gives, is every value within a tolerance declared before: 1e-2 absolute and 1e-3
   relative. The policy says which of the two it requires, and a restore that falls
   short is not confirmed.
4. The chip of the machine that restored signs a receipt with the gate's verdict,
   and the audit log verifies offline (`acpctl audit verify`).

Two times are measured; a row that counts from another moment says so.

- Back after, the recovery time (RTO): from the alarm of a tripwire, or from the
  last heartbeat heard before a silence, to a restore that has passed the gate and
  is confirmed. The policy says how long a silence must last to count as a loss,
  and that wait is part of the time: 15 s in Drill VII, 30 s from Drill VIII on.
- Work lost, the recovery point (RPO): the age of the restored state at that alarm
  or heartbeat.

The decisions behind it: [the sentinel and policy-driven
failover](adr/0012-sentinel-and-policy-driven-failover.md), [a standby goes on by
itself](adr/0041-a-standby-goes-on-by-itself.md), [the authority is a set of
custodians](adr/0042-the-authority-is-a-set-of-custodians.md), [a fleet and a
rule](adr/0044-a-fleet-and-a-rule-the-ring.md), [the operator's stop halts the
ring](adr/0045-the-stop-halts-the-ring.md).

## The drills

| Drill | What was lost | From → to | Back after | Work lost | The gate | Claim | Record |
| - | - | - | - | - | - | - | - |
| I | nothing: a model is carried to other hardware as a genome of 2.2 MB | AMD SEV-SNP → NVIDIA L4 and Intel Xeon | – | – | EXACT where it was sealed, EQUIVALENT on the other two | [C1](../VERIFIABLE-CLAIMS.md#c1) to [C5](../VERIFIABLE-CLAIMS.md#c5) | [run](https://github.com/vault-genome/evidence/tree/main/runs/gcp-drill/20260914T234359Z) |
| II | the server at work, under attack | AMD SEV-SNP → AMD SEV-SNP | 16.81 s | 9.00 s | EXACT | [C8](../VERIFIABLE-CLAIMS.md#c8) | [run](https://github.com/vault-genome/evidence/tree/main/runs/gcp-failover/20260915T021334Z) |
| III | the server at work, under attack | AMD SEV-SNP, Google Cloud → NVIDIA H100, Azure | 24.99 s | 12.00 s | EQUIVALENT | [C18](../VERIFIABLE-CLAIMS.md#c18) | [run](https://github.com/vault-genome/evidence/tree/main/runs/failover-cgpu/20260916T150456Z) |
| IV | the server at work, under attack | AMD SEV-SNP, europe-west4 → Intel TDX, us-central1 | 24.09 s | 12.00 s | EQUIVALENT | [C21](../VERIFIABLE-CLAIMS.md#c21) | [run](https://github.com/vault-genome/evidence/tree/main/runs/failover-tdx/20260916T181528Z) |
| IV | the same, with the release authority on Intel TDX too | the same | 20.27 s | 12.00 s | EQUIVALENT | [C23](../VERIFIABLE-CLAIMS.md#c23) | [run](https://github.com/vault-genome/evidence/tree/main/runs/failover-tdx-authority/20260916T200841Z) |
| V | the server at work, under attack; of eight policies the authority refuses seven | AMD SEV-SNP → AMD SEV-SNP | 12.06 s after the authority sees the report | 270.0 s, to the newest state whose copy is intact | EXACT | [C22](../VERIFIABLE-CLAIMS.md#c22) | [run](https://github.com/vault-genome/evidence/tree/main/runs/failover-negatives/20260916T191033Z) |
| VI | the release authority's server, deleted in the middle of a job | AMD SEV-SNP → AMD SEV-SNP, a new server | 236.1 s after the deletion, 50.5 s after the new server's packages are installed | – | EXACT, on 6 prompts | [C28](../VERIFIABLE-CLAIMS.md#c28) | [run](https://github.com/vault-genome/evidence/tree/main/runs/authority-loss/20261023T221256Z) |
| VII | the server at work, gone dark without a word | AMD SEV-SNP, Google Cloud, us-central1 → NVIDIA H100, Azure, West Europe | 26.24 s | 21.00 s | EQUIVALENT | [C35](../VERIFIABLE-CLAIMS.md#c35) | [run](https://github.com/vault-genome/evidence/tree/main/runs/failover-region-loss/20261016T210544Z) |
| VIII | the server in the middle of training, gone dark | AMD SEV-SNP → AMD SEV-SNP | 40.30 s | 105.0 s | EXACT | [C61](../VERIFIABLE-CLAIMS.md#c61) | [run](https://github.com/vault-genome/evidence/tree/main/runs/training-continuity/20261111T135725Z) |
| IX | the same; the standby trains, seals and answers by itself | AMD SEV-SNP → AMD SEV-SNP | 40.85 s | 111.0 s | EXACT | [C62](../VERIFIABLE-CLAIMS.md#c62) | [run](https://github.com/vault-genome/evidence/tree/main/runs/closed-turn/20261118T014101Z) |
| X | the server at work and one of three custodians at once, twice in a row | europe-west4 → us-central1 → europe-west4, all AMD SEV-SNP; the custodians in three clouds | 43.14 s, then 42.41 s | 177.0 s, then 33.0 s | EXACT, both times | [C63](../VERIFIABLE-CLAIMS.md#c63) | [run](https://github.com/vault-genome/evidence/tree/main/runs/authority-quorum/three-clouds/replace/20261128T171901Z) |
| XI | the server at work, three times in a row | Google Cloud, europe-west4 → Google Cloud, europe-west3 → Amazon EC2, us-east-2 → Google Cloud, us-central1, all AMD SEV-SNP | from the loss to the model at work: 45.9 s, then 50.3 s; the third move waits under the operator's stop and comes 13 min 1 s after the lift | 123 s at most | EXACT, each time | [C64](../VERIFIABLE-CLAIMS.md#c64) | [run](https://github.com/vault-genome/evidence/tree/main/runs/fleet-ring/three-clouds/ring/20261227T055351Z) |

In VIII and IX training goes on at the standby from the step the genome carries,
and ends at the files of a run that was never cut, byte for byte.

What must not happen is tried as well:

- Seven orders move nothing: a policy that has expired, one that allows less
  lost work than there is, one that trusts nothing sealed in the last day, one
  under the operator's stop, one that names another machine, one already carried
  out, and one signed by a stranger ([C22](../VERIFIABLE-CLAIMS.md#c22)).
- A standby that cannot prove the model starts nothing and keeps nothing
  ([C62](../VERIFIABLE-CLAIMS.md#c62)).
- One custodian alone gives no key, and another machine at the reserve's address
  gets no share ([C63](../VERIFIABLE-CLAIMS.md#c63)).
- A primary cut off from the custodians halts by itself. A server whose copy is old
  is left out, and another chip at a server's address is not heard
  ([C64](../VERIFIABLE-CLAIMS.md#c64)).

## How to run one

Each drill has a kit: a script that makes the machines in your own cloud accounts,
runs the drill on them, writes the record under the kit's `evidence/` and deletes
the machines, also when a step fails.

```bash
bash scripts/hardware-test/gcp-failover/run.sh <gcp-project>
bash scripts/hardware-test/authority-quorum/run.sh <gcp-project> replace three-clouds
VG_GCP_PROJECT=<gcp-project> bash scripts/hardware-test/fleet-ring/run.sh ring three-clouds
```

These are Drills II, X and XI; every other is called as the first. A kit's page
says what it needs, what it does, which zones and modes it takes and which checks
have to pass.

| Drill | Kit | About | Needs beside Google Cloud |
| - | - | - | - |
| I | [`gcp-drill`](../scripts/hardware-test/gcp-drill/README.md) | 15 min | |
| II | [`gcp-failover`](../scripts/hardware-test/gcp-failover/README.md) | 15 min | |
| III | [`failover-cgpu`](../scripts/hardware-test/failover-cgpu/README.md) | 25 min | Azure, with a confidential H100 |
| IV | [`failover-tdx`](../scripts/hardware-test/failover-tdx/README.md) and [`failover-tdx-authority`](../scripts/hardware-test/failover-tdx-authority/README.md) | 15 min each | |
| V | [`failover-negatives`](../scripts/hardware-test/failover-negatives/README.md) | 15 min | |
| VI | [`authority-loss`](../scripts/hardware-test/authority-loss/README.md) | 10 to 25 min | |
| VII | [`failover-region-loss`](../scripts/hardware-test/failover-region-loss/README.md) | 25 min | Azure, with a confidential H100 |
| VIII | [`training-continuity`](../scripts/hardware-test/training-continuity/README.md) | 30 min | |
| IX | [`closed-turn`](../scripts/hardware-test/closed-turn/README.md) | 31 min | |
| X | [`authority-quorum`](../scripts/hardware-test/authority-quorum/README.md) | 51 min | Amazon EC2 and Azure |
| XI | [`fleet-ring`](../scripts/hardware-test/fleet-ring/README.md) | 65 min | Amazon EC2 and Azure |

A record holds measurements, digests, public identities and logs, and no private
key.

Without a cloud, `go run ./cmd/acp-demo` shows the gate on a simulated chip: one
restore EXACT, one EQUIVALENT, and a corrupted genome refused.

## Limits

What the drills do not show: [known limits](../KNOWN_ISSUES.md), above all under
[models](../KNOWN_ISSUES.md#models), [one
standby](../KNOWN_ISSUES.md#one-standby), [custodians](../KNOWN_ISSUES.md#custodians)
and [fleets](../KNOWN_ISSUES.md#fleets).
