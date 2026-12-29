# gcp-tdx/returnpath-parallel: sessions in parallel on Intel TDX

One authority serves several workers at once on a Google Cloud Confidential VM
with Intel TDX. The kit runs the same jobs twice, one session at a time and then
one session for each worker, and times both. With three workers, 23.7 s became
9.8 s, and all twelve jobs gated EXACT
([C32](../../../../VERIFIABLE-CLAIMS.md#c32)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `c3-standard-8` Confidential VM (Intel TDX), for about ten minutes.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
VG_WORKERS=3 scripts/hardware-test/gcp-tdx/returnpath-parallel/run.sh <project> [zone]
```

| | |
| - | - |
| `zone` | `us-central1-a` unless given |
| `VG_WORKERS` | the workers, N; 3 unless set |
| `VG_MACHINE` | the machine type; `c3-standard-8` unless set |

## What it does

The machine is prepared as [`returnpath-e2e`](../returnpath-e2e/README.md) does
it, and the two rounds, their files and the way to read them are those of
[`gcp-sev-snp/returnpath-parallel`](../../gcp-sev-snp/returnpath-parallel/README.md):
N workers and 2N jobs with `runtime.max_sessions` at 1, then at N.

On this chip a burst of attestation requests does not wait: three sessions that
opened at once took 83 to 223 ms each. On AMD SEV-SNP it does:
[Load](../../../../KNOWN_ISSUES.md#load).

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-tdx/returnpath-parallel`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-tdx/returnpath-parallel).

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It
asks that the authority had one session open at a time in the first round and
one for each worker in the second, that it refused no worker, that every job was
EXACT, and that the audit log verifies and holds every release.
