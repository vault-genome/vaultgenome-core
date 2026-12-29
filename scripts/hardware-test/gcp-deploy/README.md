# gcp-deploy: the one-button deployment on Google Cloud

This kit runs the button, [`deploy/gcp`](../../../deploy/gcp/README.md), as a
newcomer would, then resets the machine four times in a row and gives it a
second job: what tells a deployment from a demo.

It has shown, on AMD SEV-SNP and on Intel TDX, that one command stands up the
signed release, 251 s and 287 s from the command to `PROVEN`, and that the
deployment comes back from a hard reset by itself, with its keys, its session
and one unbroken audit log ([C55](../../../VERIFIABLE-CLAIMS.md#c55),
[C56](../../../VERIFIABLE-CLAIMS.md#c56)).

## What it needs

- A Google Cloud project with room for one Confidential VM, `n2d-standard-4`
  (AMD SEV-SNP) or `c3-standard-4` (Intel TDX), for about 12 minutes.
- `gcloud`, signed in; `curl`, `git`, `python3`, `cosign` and
  `slsa-verifier`.

## Run it

```bash
scripts/hardware-test/gcp-deploy/run.sh <project> [tag] [zone]      # AMD SEV-SNP
scripts/hardware-test/gcp-deploy/run.sh <project> [tag] [zone] tdx  # Intel TDX
```

Without a tag it takes the release this checkout stands at, else the latest
one. Without a zone it tries `us-central1-c`, `-b`, `-a` and `-f` in turn. To
leave one of the two out before `tdx`, give `''`.

On Intel TDX name a release after 0.16.0. The key files of an earlier one do not
open after the third reset
([Sealing the key files](../../../docs/operator/01_preflight.md#sealing-the-key-files)).

## What it does

1. Runs `deploy.sh`: the release is verified on your machine, the VM created,
   the deployment stood up on it with `acpctl provision`, both daemons started
   as systemd services, a first genome gated and the audit log verified.
2. Resets the VM four times in a row, each a reboot in place, on the same chip.
   After each the services come back by themselves, the sealed key files open
   again (under the chip's key on SEV-SNP, by the vTPM on TDX), and the worker's
   session must open on the new boot. Four, because the vTPM takes a hard reset
   for a wrong guess at a password, and locks the keys it guards at the third.
3. Submits a second job over ssh with `vg submit`. It must come back EXACT,
   and `vg verify` must find one valid chain, longer than before the resets.
4. Deletes the VM, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-deploy`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-deploy).

| | |
| - | - |
| `deploy/` | the record `deploy.sh` keeps. `verify/` has what was verified of the release: `tag.txt`, `cosign.txt`, `checksums.txt`, `slsa.txt`. `guest/` has the guest's own record: `provision.json`, both identities and configurations, `sealed-files.txt`, `chip.txt`, `job.json`, `audit-verify.json`, `audit-events.jsonl`, `steps.txt`, `timeline.txt`, the daemons' logs and metrics |
| `deploy.out` | what a person sees, the `PROVEN` summary in it |
| `after-reboot/` | the boots and the last one's journal (`boots.txt`, `journal-this-boot.txt`), what the vTPM counts where it seals the keys (`tpm-<n>.txt`), the services (`health.txt`), the second job (`submit.txt`), the audit log again, and `pause.txt`: `vg` pauses both services while it reads the live log |
| `summary.txt`, `runner.log`, `sha256sums.txt` | the figures, the kit's own log, the hash of every file |

The kit has passed when it prints a line that begins with `evidence:`. A check
that fails ends it before that, and what the run has collected is kept under
`.cache/vaultgenome/gcp-deploy` in your home directory. Keys, seeds and the API
token stay on the VM and go with it.
