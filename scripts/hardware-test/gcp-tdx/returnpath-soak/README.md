# gcp-tdx/returnpath-soak: one authority under load for hours on Intel TDX

One authority on a Google Cloud Confidential VM with Intel TDX serves N workers
without a pause and is measured every minute. The kit has shown:

- 2429 jobs in sixty minutes, every one EXACT, nothing refused or failed
  ([C33](../../../../VERIFIABLE-CLAIMS.md#c33));
- the authority's own memory flat over two hours and 4901 jobs, never above
  14.6 MB ([C34](../../../../VERIFIABLE-CLAIMS.md#c34)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `c3-standard-8` Confidential VM (Intel TDX), for the length of the soak and
  about ten minutes more.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
VG_WORKERS=3 VG_SOAK_MINUTES=60 scripts/hardware-test/gcp-tdx/returnpath-soak/run.sh <project> [zone]
```

| | |
| - | - |
| `zone` | `us-central1-a` unless given |
| `VG_WORKERS` | the workers, N; 3 unless set |
| `VG_SOAK_MINUTES` | the length of the soak; 60 unless set |
| `VG_MACHINE` | the machine type; `c3-standard-8` unless set |

## What it does

The machine is prepared as [`returnpath-e2e`](../returnpath-e2e/README.md) does
it. Then `sagvd` runs with `runtime.max_sessions` at N, N workers restore on the
CPU, and 2N jobs are kept in flight for the whole time. Every finished job gets a
line, and every minute the daemons' memory and open descriptors, the load, the
sessions, the queue and the refusals. The audit log of the whole soak is verified
and counted by kind at the end, and the VM and the bucket are deleted.

The audit log stays one file here. Closing it into segments under load is
measured by
[`gcp-sev-snp/returnpath-soak`](../../gcp-sev-snp/returnpath-soak/README.md).

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-tdx/returnpath-soak`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-tdx/returnpath-soak):
`steps.txt`, `jobs.csv` with every job, `snapshots.csv` with every minute,
`handshake_ms` of every session and `audit-verify.json`. This derives the
percentiles, the rate and the drifts into `summary.json`:

```bash
python3 scripts/hardware-test/gcp-sev-snp/returnpath-soak/summarize.py <evidence dir>
```

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that every job was EXACT and none was left waiting, that the authority was
watched all the time, refused no worker and did not grow in memory with the work,
and that the audit log verifies and holds every release. The rate is that of one
host, which the workers share with the authority; the tables of both chips are in
[the measured limits](../../../../docs/operator/limits.md).
