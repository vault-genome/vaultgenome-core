# gcp-sev-snp: Google Cloud's SEV-SNP machines

The kits that run Vault Genome on AMD SEV-SNP Confidential VMs of Google Cloud.
The kit of this folder runs `acpctl` alone and no daemon: it takes a report from
the chip and verifies it to AMD's root
([C7](../../../VERIFIABLE-CLAIMS.md#c7)), then seals a language model, restores
it byte for byte and compares its answers. The folders beside it are kits of
their own.

| Kit | What it runs |
| - | - |
| [`keyrelease-e2e`](keyrelease-e2e/README.md) | a genome's key released to a machine that proves its chip |
| [`returnpath-e2e`](returnpath-e2e/README.md) | the Return Path between two daemons on the chip |
| [`returnpath-parallel`](returnpath-parallel/README.md) | several sessions at once on one authority |
| [`returnpath-soak`](returnpath-soak/README.md) | one authority under load for hours |
| [`returnpath-rats`](returnpath-rats/README.md) | the appraisal delegated to a Verifier on another machine |
| [`provision-e2e`](provision-e2e/README.md) | a deployment stood up by one command |
| [`boot-chain`](boot-chain/README.md) | the boot held to the chip's report through the vTPM |

## What it needs

- A Google Cloud project with the Compute Engine API on, and the right to create
  N2D Confidential VMs (`compute.instanceAdmin`) that run as the project's default
  service account (`iam.serviceAccountUser`).
- `gcloud`, signed in; `terraform >= 1.5`; Go, to build `acpctl`.
- About 30 minutes, and about $0.10 for one `n2d-standard-4` (4 vCPU, 16 GB).

## Run it

From the root of the tree:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/acpctl ./cmd/acpctl
TF_VAR_project_id=<gcp-project> scripts/hardware-test/gcp-sev-snp/examples/full-test-run.sh
```

| | |
| - | - |
| `ACPCTL` | the binary for the VM; `bin/acpctl` of the tree unless set |
| `ZONES` | the zones to try in turn. Unset, four in `us-central1` and three in `europe-west4`: a zone without free machines is passed over |
| `TF_VAR_zone` | one zone and no other |

## What it does

The runner creates the VM with Terraform, copies `scripts/` and `acpctl` to it
and runs the steps there:

1. The bootstrap script installs Go, pinned by hash, and Ollama 0.40.4, whose
   installer is pinned by hash.
2. `02-capture-attestation.sh` reads the 1184-byte report from `/dev/sev-guest`.
3. `03-demo1-single-bundle.sh` seals a model (Llama 3.2 3B, about 2 GB),
   restores and verifies it. With one byte changed, `acpctl` refuses the bundle.
4. `02b-cryptographic-attestation.sh` asks for a report over the SHA-512 of a
   manifest that names what was sealed, and verifies it with VirTEE's `snpguest`:
   ARK, ASK, VCEK, report, binding.
5. `04-demo2-chain.sh` seals six generations, walks their lineage and goes back
   to one in the middle.
6. `05-inference-test.sh` asks the original and the restored model one question
   with the same seed. The answers must be the same bytes.
7. `06-pack-evidence.sh` packs the results. The runner downloads them and
   destroys the VM.

If a step fails, what the VM holds by then is downloaded, and the VM is destroyed.
With `VG_KEEP_ON_FAILURE=1` the VM of a failed run stays, and the run prints the
command that destroys it.

## Evidence files

The runner prints `evidence:` and the path of the archive it downloaded, in
`terraform/`. The run has passed when the policy summary of the report reads
`ALL POLICY CHECKS PASSED`, `demo1-tamper.txt` holds the refusal and the two
answers are equal. The runs kept are in
[`runs/gcp-sev-snp`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp),
each with a page that reads its files.

## What to know

- When AMD's key service cannot be reached, step 4 keeps the report, the other
  steps run, and the runner ends with exit code 2.
  `scripts/02c-deferred-vcek-fetch.sh`, given the report's folder, completes the
  check later on any machine with a network.
- `scripts/07-cross-vm-matrix.sh`, given a folder with one folder for each VM,
  `01-VM1-<zone>`, `02-VM2-<zone>` and so on, writes `CROSS-VM-MATRIX.md`: whether
  the chips differ, what was verified and what each report binds.
