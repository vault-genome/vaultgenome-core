# azure-sgx: an Intel SGX quote on Azure and its two chains of proof

This kit has an Intel SGX enclave on an Azure VM sign a quote over a manifest of
what was sealed. It verifies the quote to Intel's root with two verifiers on the
VM, and through Microsoft's attestation service. The same run seals, restores and
compares a language model on the VM.

It captures and checks evidence; it deploys nothing. The daemons do not
support Intel SGX ([Known limits](../../../KNOWN_ISSUES.md#chips-and-clouds)). The
deployment on Azure is an AMD SEV-SNP Confidential VM,
[`deploy/azure`](../../../deploy/azure/README.md), and its kit is
[`azure-sev-snp`](../azure-sev-snp/README.md).

## What it needs

- `az`, signed in to a subscription with quota for one `Standard_DC4s_v3`: 4 vCPUs
  of the DCsv3 family, in a region that has it (East US, East US 2, West Europe)
- `terraform` 1.6 or later, `ssh`, `scp`, `curl`, and Go to build `acpctl`
- an ssh key pair, `~/.ssh/id_ed25519` unless `SSH_KEY` names another
- about 30 minutes, and well under a dollar

## Run it

From the root of the tree:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/acpctl ./cmd/acpctl
scripts/hardware-test/azure-sgx/examples/full-test-run.sh
```

`ACPCTL` names another binary; it runs on the VM, so it must be one for Linux. The
VM is in `eastus2` unless `TF_VAR_location` names another region. Its port 22 is
open to your computer's address alone, as `api.ipify.org` sees it;
`SSH_FROM=<address>/32` names another.

## What it does

1. Terraform creates the VM. `01-bootstrap-vm.sh` installs Intel's DCAP libraries,
   pinned by the fingerprint of their signing key, and the Open Enclave SDK and Go,
   pinned by hash, and Ollama 0.40.4, whose installer is pinned by hash. Intel's
   quote provider is set up as Microsoft documents it for Azure: the chip's
   certificate comes from Azure's own service, the rest of the collateral from
   Intel.
2. `02-capture-attestation.sh` makes a first quote with `oeutil`.
3. `03-demo1-single-bundle.sh` seals Llama 3.2 3B, restores and verifies it. A
   copy with one byte changed does not open.
4. `02b-cryptographic-attestation.sh` writes a manifest of what was sealed, as
   `acpctl` measured it. It builds the enclave of
   [`sgx-quote-binding`](sgx-quote-binding/README.md), which signs a quote over the
   manifest's SHA-256, and verifies that quote to the Intel SGX Root CA twice: with
   Intel's own library and with Open Enclave's `oeverify`.
5. `02f-capture-maa-jwt.sh` sends the quote to Microsoft Azure Attestation and
   verifies the token that comes back. The token's MRENCLAVE, MRSIGNER and
   REPORT_DATA must be the quote's, and it must say that the enclave is not
   debuggable.
6. `04-demo2-chain.sh` seals six generations, walks their lineage and rewinds to
   one in the middle. `05-inference-test.sh` compares the answers of the original
   and the restored model, which must be the same bytes.
7. The results are packed and downloaded, and the VM is destroyed.

If a step fails, what the VM holds by then is downloaded, and the VM is destroyed.
With `VG_KEEP_ON_FAILURE=1` the VM of a failed run stays, and the run prints the
command that destroys it.

## Evidence files

The runner prints `evidence:` and the path of the archive it downloaded, in
`terraform/`. Two files in its `attestation-validation/` hold the results:

| File | The result of a good run |
| --- | --- |
| `11-policy-validation-summary.txt` | `CHAIN VALIDATED BY BOTH LOCAL VERIFIERS (QVL AND oeverify) AND WORKLOAD BINDING ESTABLISHED` |
| `20-maa-validation-summary.txt` | `MAA CHAIN VALIDATION PASSED` |

The run fails unless both local verifiers accepted the chain; the result line then
says which one did not. A TCB status such as `SW_HARDENING_NEEDED` is Intel's
advice for the platform: the chain is valid.

The runs on record are in
[`runs/azure-sgx`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx).
