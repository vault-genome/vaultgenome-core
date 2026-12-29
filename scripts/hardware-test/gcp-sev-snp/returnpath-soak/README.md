# gcp-sev-snp/returnpath-soak: one authority under load for hours

One authority on an AMD SEV-SNP Confidential VM serves N workers without a pause
and is measured every minute. The kit has shown:

- 1607 jobs in sixty minutes, every one EXACT, nothing refused or failed
  ([C33](../../../../VERIFIABLE-CLAIMS.md#c33));
- the authority's own memory flat over two hours and 3223 jobs, never above
  13.8 MB ([C34](../../../../VERIFIABLE-CLAIMS.md#c34));
- the audit log closed into segments under the same load, five in an hour, all
  verified as one chain in 2.5 s
  ([C38](../../../../VERIFIABLE-CLAIMS.md#c38)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `n2d-standard-8` Confidential VM (AMD Milan, SEV-SNP), for the length of the
  soak and about fifteen minutes more.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
VG_WORKERS=3 VG_SOAK_MINUTES=60 scripts/hardware-test/gcp-sev-snp/returnpath-soak/run.sh <project> [zone]
```

| | |
| - | - |
| `zone` | `us-central1-c` unless given |
| `VG_WORKERS` | the workers, N; 3 unless set |
| `VG_SOAK_MINUTES` | the length of the soak; 60 unless set |
| `VG_MACHINE` | the machine type; `n2d-standard-8` unless set |
| `VG_SEGMENT_EVENTS` | closes the audit log into segments of so many events ([ADR 0027](../../../../docs/adr/0027-the-audit-log-in-closed-segments.md)); 0, off, unless set |
| `VG_RETAIN_SECONDS` | lets finished jobs expire after so many seconds; 0, off, unless set |

C38 stands on a run with `VG_SEGMENT_EVENTS=5000` and `VG_RETAIN_SECONDS=1200`.

## What it does

1. Prepares the machine as [`returnpath-e2e`](../returnpath-e2e/README.md) does,
   up to a small fine-tuned genome, sealed.
2. Starts `sagvd` with `runtime.max_sessions` at N and N workers, each restoring
   on the CPU, and keeps 2N jobs in flight for the whole time.
3. Writes a line for every finished job, and every minute the daemons' memory
   and open descriptors, the load, the sessions, the queue and the refusals.
4. Verifies the audit log of the whole soak and counts it by kind.
5. With segments on, moves the oldest archive away: the verifier must refuse the
   log, and verify it with `--from-tip`. A copy with one byte added to an archive
   must be refused too.
6. Starts `sagvd` again over the log and times how long it takes to be ready.
7. Deletes the VM and the bucket, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-sev-snp/returnpath-soak`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/returnpath-soak).

| | |
| - | - |
| `steps.txt` | the jobs done and those that gated EXACT, each check's exit code, `restart_ready_seconds` |
| `jobs.csv` | every job with the time it waited, ran and took in all |
| `snapshots.csv` | the state of each minute, with the sizes of the log, its archives and the job store |
| `audit-verify.json`, `archives.txt` | the log verified, across its archives |
| `audit-verify-shipped.json`, `audit-verify-from-tip.json`, `audit-verify-tampered.json` | the three checks of step 5 |

This derives the percentiles, the rate and the drifts from the two tables into
`summary.json`:

```bash
python3 scripts/hardware-test/gcp-sev-snp/returnpath-soak/summarize.py <evidence dir>
```

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that every job was EXACT and none was left waiting, that the authority was
watched all the time, refused no worker and did not grow in memory with the work,
that the audit log verifies and holds every release, and that the authority
started again over it finds it whole. With segments on it asks for the three
checks of step 5 too.

## What to know

The rate is that of one host, which the workers share with the authority. On
this chip part of the handshakes wait for the host:
[Load](../../../../KNOWN_ISSUES.md#load). The same soak on Intel TDX is in
[`gcp-tdx/returnpath-soak`](../../gcp-tdx/returnpath-soak/README.md), and the
tables of both in [the measured limits](../../../../docs/operator/limits.md).
