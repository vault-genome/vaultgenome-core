# gcp-sev-snp/returnpath-parallel: sessions in parallel on one machine

One authority serves several workers at once on an AMD SEV-SNP Confidential VM.
The kit runs the same jobs twice, one session at a time and then one session for
each worker, and times both. With three workers, 27.7 s became 17.2 s, and all
twelve jobs gated EXACT ([C32](../../../../VERIFIABLE-CLAIMS.md#c32)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `n2d-standard-8` Confidential VM (AMD Milan, SEV-SNP), for about ten
  minutes.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
VG_WORKERS=3 scripts/hardware-test/gcp-sev-snp/returnpath-parallel/run.sh <project> [zone]
```

| | |
| - | - |
| `zone` | `us-central1-c` unless given |
| `VG_WORKERS` | the workers, N; 3 unless set |
| `VG_MACHINE` | the machine type; `n2d-standard-8` unless set |

## What it does

1. Prepares the machine as [`returnpath-e2e`](../returnpath-e2e/README.md) does,
   up to a small fine-tuned genome, sealed.
2. Runs one round with `sagvd` at `runtime.max_sessions: 1`: N workers, each
   restoring on the CPU, and 2N queued jobs.
3. Runs the same round with `runtime.max_sessions` at N.
4. Verifies the audit log, which holds both rounds on one chain.
5. Deletes the VM and the bucket, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-sev-snp/returnpath-parallel`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/returnpath-parallel).

`steps.txt` has one line for each round: the time from the first submission to
the last verdict, the jobs done and those that gated EXACT, the peak of
`sagvd_sessions_active`, the queue depth, the refusals (busy) and every
session's `handshake_ms`. Beside it are each job's view, the daemons' logs and
metrics, and the verified audit log.

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It
asks that the authority had one session open at a time in the first round and
one for each worker in the second, that it refused no worker, that every job was
EXACT, and that the audit log verifies and holds every release.

## What to know

- The workers share the machine's cores with the authority, so the time of a job
  is that of this host. A fleet puts workers on machines of their own.
- The host answers one request for a chip's report at once and lets others wait:
  [Load](../../../../KNOWN_ISSUES.md#load). The same rounds on Intel TDX, where
  nothing waits, are in
  [`gcp-tdx/returnpath-parallel`](../../gcp-tdx/returnpath-parallel/README.md).
