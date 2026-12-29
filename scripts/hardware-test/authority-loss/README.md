# authority-loss: the authority's machine is deleted, and a fresh one becomes it

The [failover drill](../gcp-failover/README.md) loses the machine that trains the
model. This kit loses the release authority itself: `sagvd`, which signs every
verdict and holds the escrow key. Its machine is deleted in the middle of a job,
and a fresh AMD SEV-SNP machine becomes the same authority, with the same signing
keys, the same escrow key and the same audit chain. Its first verdict comes about
50 s after its runtime is ready. From the deletion, with the machine made anew, it
has taken 224 to 237 s, and 489 and 514 s with a slow package mirror
([C28](../../../VERIFIABLE-CLAIMS.md#c28)). The escrow key comes back under the
suite of the profile ([C40](../../../VERIFIABLE-CLAIMS.md#c40)).

An operator does the same by
[scenario 4 of the disaster-recovery runbook](../../../docs/operator/runbooks/disaster_recovery.md#scenario-4-vault-authority-sagvd-unreachable).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `n2d-standard-4` Confidential VM (AMD Milan, SEV-SNP) at a time. The kit makes
  two, one after the other, and takes 8 to 23 minutes.
- `gcloud`, signed in; Go, `git` and `python3`.

## Run it

```bash
bash scripts/hardware-test/authority-loss/run.sh <gcp-project> [zone] [profile]
```

The zone is `us-central1-c` unless given. The profile is `general` unless given, or
`fips` or `cnsa`: the escrow key and the operator's recovery key are made under its
suite ([ADR 0029](../../../docs/adr/0029-kem-suites-and-the-cryptographic-profile.md)).

## What it does

1. Machine A ([`authority-a.sh`](authority-a.sh)) is the authority and its worker.
   Its key material goes to the operator's safe, an object in the run's private
   bucket, and each key file is then sealed to its chip. `sagvd escrow-provision`
   makes the escrow key, seals it and wraps it to the operator's recovery key; the
   envelope goes to the safe.
2. A seals a tiny model and runs gate jobs. When a job is accepted, and again when
   it is done, A copies its audit log, genomes and job store to the bucket.
3. After three jobs comes the one that A is lost with. Once `sagvd` has given it to
   the worker, the worker is stopped, so that the job cannot end before the machine
   does. When the copy holds the job, the runner deletes A without warning.
4. Machine B ([`authority-b.sh`](authority-b.sh)), made at that moment, installs the
   runtime, takes the keys from the safe and the state from the last copy, verifies
   the copied chain and seals the keys to its own chip. The recovery ceremony
   (`acpctl escrow recover | sagvd escrow-provision -stdin`) seals the escrow key
   there.
5. `sagvd` on B finds the lost job in the job store and takes it up by itself, under
   the same job id and request id
   ([ADR 0026](../../../docs/adr/0026-the-job-queue-on-disk.md)). A new job follows,
   and the whole chain, A's events and B's, is verified under the one audit key.
6. The runner compares the two records, prints the times and deletes both machines
   and the bucket, also when a step has failed.

What A wrote after its last copy is lost.

| Time to B's first verdict | From | What it stands for |
| - | - | - |
| RTO cold | the deletion of A | B made on demand: the machine, its boot, the runtime |
| RTO from B's first line | the start of B's script | a bare image |
| RTO warm | B's runtime ready | a standby that has the runtime |

The runtime takes about 80 s to install, and 330 to 360 s from a slow mirror.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/authority-loss`](https://github.com/vault-genome/evidence/tree/main/runs/authority-loss).

| | |
| - | - |
| `timeline.txt` | the times, and what is the same on A and B |
| `a-markers.txt`, `runner-timeline.txt` | the jobs A submitted and finished; the runner's own times |
| `a/`, `b/` | each machine's `steps.txt`, `sagvd-identity.json`, `seal-keys-*.json`, jobs and logs. The escrow key: `escrow-provision.json` in the first, `escrow-reprovision.json` in the second |
| `b/audit-verify-replica.json`, `b/audit-verify.json` | the chain as copied, and the whole chain |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that B has the signing keys and the escrow key of A, that the copied log holds a job
accepted and not finished, that B finished that job by itself and then a new one,
both EXACT, and that the whole audit log verifies. The record holds no key, seed,
token or configuration.

## Scope

- The safe is an object the machines can read. In production it is a store wrapped
  by a KMS or an HSM, and the recovery key stays off every release host.
- The copy is a tar for each job, not a stream.
- An authority that is a set of custodians goes on when one machine is lost:
  [`authority-quorum`](../authority-quorum/README.md).
