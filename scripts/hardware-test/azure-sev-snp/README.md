# azure-sev-snp: Azure's SEV-SNP machines and their two chains of proof

This kit takes the AMD SEV-SNP report of an Azure Confidential VM and verifies it
twice: to AMD's root, and through Microsoft's attestation service. It binds a
manifest of what was sealed to that report, then seals, restores and compares a
language model on the VM. Claim [C7](../../../VERIFIABLE-CLAIMS.md#c7) stands on a
run of [`returnpath-e2e`](returnpath-e2e/README.md), in this folder, which runs the
daemons on the same machine.

## What it needs

- `az`, signed in to a subscription with quota for one `Standard_DC4as_v5` (4
  vCPUs of the DCasv5 family)
- `terraform` 1.6 or later, `ssh`, `scp`, `curl`, and Go to build `acpctl`
- an ssh key pair, `~/.ssh/id_ed25519` unless `SSH_KEY` names another
- about 25 minutes, and about $0.07

## Run it

From the root of the tree:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/acpctl ./cmd/acpctl
export TF_VAR_location=westeurope
scripts/hardware-test/azure-sev-snp/examples/full-test-run.sh
```

`ACPCTL` names another binary; it runs on the VM, so it must be one for Linux.
Without `TF_VAR_location` the VM is in `eastus2`. Its port 22 is open to your
computer's address alone, as `api.ipify.org` sees it; `SSH_FROM=<address>/32`
names another.

## Where Azure keeps the report

The guest has no `/dev/sev-guest`. Azure's paravisor stands between the guest and
the chip, and leaves the report AMD's chip signed in the vTPM, at NV index
`0x1400001`. These 2900 bytes are the HCL report:

| Offset | Size | What it is |
| --- | --- | --- |
| 0 | 32 | the header: `HCLA`, version, report size, request type, status |
| 32 | 1184 | the SEV-SNP report |
| 1216 | 20 | the header of the runtime data, with its size |
| 1236 | as stated there | the runtime data: a JSON document with the vTPM's AK and EK public keys and the VM's configuration |

The report's REPORT_DATA is the SHA-256 of the runtime data, followed by 32 zero
bytes. It binds the report to this vTPM, and a caller cannot put a value of its own
there. What the caller wants bound goes through the vTPM: its attestation key is named
in the runtime data, and that key signs a quote over the caller's hash.

## What it does

1. Terraform creates the VM. Go is installed on it, pinned by hash, VirTEE's
   `snpguest`, pinned by commit, and Ollama 0.40.4, whose installer is pinned by
   hash.
2. `02-capture-attestation.sh` reads the HCL report and refuses one whose
   REPORT_DATA is not the hash of its runtime data.
3. `03-demo1-single-bundle.sh` seals Llama 3.2 3B, restores and verifies it. A
   copy with one byte changed does not open.
4. `02b-cryptographic-attestation.sh` writes a manifest of what was sealed, as
   `acpctl` measured it, and has the vTPM's attestation key sign a quote over its
   hash. It then verifies ARK, ASK, VCEK and the report with `snpguest`. The chip's
   certificate comes from AMD's key service and from Azure's own endpoint, and the
   two must carry the same key. The product line, Milan or Genoa, is read from the
   report; `SNP_CHIP` overrides it when you run the script yourself on the VM.
5. `02f-capture-maa-jwt.sh` sends the report to Microsoft Azure Attestation and
   verifies the token that comes back. The token's REPORT_DATA and launch
   measurement must be the report's.
6. `04-demo2-chain.sh` seals six generations, walks their lineage and rewinds to
   one in the middle. `05-inference-test.sh` compares the answers of the original
   and the restored model, which must be the same bytes.
7. The results are packed and downloaded, and the VM is destroyed.

If a step fails, what the VM holds by then is downloaded, and the VM is destroyed.
With `VG_KEEP_ON_FAILURE=1` the VM of a failed run stays, and the run prints the
command that destroys it.

## Evidence files

The runner prints `evidence:` and the path of the archive it downloaded, in
`terraform/`. The run has passed when two files in its `attestation-validation/`
say so:

| File | Its result |
| --- | --- |
| `11-policy-validation-summary.txt` | `AMD CHAIN VALIDATION PASSED` |
| `20-maa-validation-summary.txt` | `MAA CHAIN VALIDATION PASSED` |

The runs on record are in
[`runs/azure-sev-snp`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sev-snp).
A report from such a VM is also in the tree, in `test/captures/azure-sev-snp/live`,
and `internal/shared/tee/azure_sev_snp_verify_test.go` verifies it offline with
the product's own verifier.
