# Vault Genome — Azure Confidential Computing (Intel SGX) Hardware Validation Package

Reproducible end-to-end validation kit for running the Vault Genome
continuity layer on Azure VMs with Intel SGX (DCsv3 series).

This package lets a recipient — typically an acquirer's technical
evaluation team or a customer running a proof-of-concept — provision a
real SGX-capable VM in their own Azure subscription, run the full Vault
Genome test suite, capture **two independently-rooted** attestation
chains (Intel SGX Quote/PCK + Microsoft Azure Attestation JWT), and
bundle everything into a single tar archive ready for review. Total
reproduction time: ~30 minutes including model download.

This is the **Intel SGX track** — companion kit to
[`core/scripts/hardware-test/azure-sev-snp/`](../azure-sev-snp/) which
provides the AMD SEV-SNP track. Both run on Azure; choose based on
your TEE policy:

| Aspect | Azure SGX (this kit) | Azure SEV-SNP |
|--------|----------------------|---------------|
| Silicon | Intel Xeon Scalable + SGX | AMD EPYC + SEV-SNP |
| VM family | DCsv3 (e.g. Standard_DC4s_v3) | DCasv5 (e.g. Standard_DC4as_v5) |
| Trust boundary | Process-level enclave (within VM) | Whole-VM (Confidential VM) |
| Attestation | Intel SGX Quote → PCK → SGX Root CA + MAA JWT | AMD ARK→ASK→VCEK + MAA JWT |
| Best for | Smallest TCB, individual processes | Largest TCB, lift-and-shift workloads |

## The run of 2026-10-15

[`runs/azure-sgx/20261015T004844Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx/20261015T004844Z) holds one end-to-end run of this kit on a fresh
`Standard_DC4s_v3` in East US 2: the quote, the Intel chain validated locally
by `oeverify` with the workload binding, the MAA token with its claims, Demo 1
with the tamper refusal, Demo 2, the byte-identical inference comparison and
the runner's log. Its README reads the files. [`runs/azure-sgx/20261015T010027Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx/20261015T010027Z) is
the same run an hour later with the workload manifest naming what Demo 1
sealed, as acpctl measured it, bound into the quote and attested by MAA (#83).
[`runs/azure-sgx/20261015T035830Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx/20261015T035830Z) is the run of 03:58Z with the binding enclave
signed as a **release enclave** (`enc.conf` `Debug=0`; the quote's attributes
`INIT | MODE64BIT`, no `DEBUG` — the earlier runs' enclave was a debug
enclave), MAA's `x-ms-sgx-is-debuggable: false`, and the token's claims
checked against the quote's own bytes by `02f` (MRENCLAVE, MRSIGNER,
REPORT_DATA, the debug flag). In that run the kit's own QVL caller still
returned `0xE03A` (TCB-info chain) with the Azure DCAP client's collateral
while `oeverify` validated the same quote's chain.
[`runs/azure-sgx/20261015T043607Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sgx/20261015T043607Z) is the run of 04:36Z with **Intel's quote
provider** configured as Microsoft documents it for Azure (the PCK
certificate from THIM, the rest of the collateral from Intel PCS) in place
of the Azure DCAP client: the kit's QVL caller validates the chain
(`SW_HARDENING_NEEDED` — the chain valid, Intel's current TCB status for the
platform an advisory — within the collateral's validity), `oeverify` two of
two, both chains PASSED; its `qpl-selection.txt` is the measurement of five
provider configurations behind the choice. Each run's README says what its
files show.

## What's special about Azure SGX

Like Azure SEV-SNP, this is a **dual-PKI** track:

1. **Intel SGX-rooted chain** (`oeutil verify` / `sgx_dcap_verify`):
   Quote signed by chip-specific PCK certificate, PCK signed by Intel SGX
   Root CA (Provisioning Certification Service)
2. **Microsoft-attested chain** (MAA JWT):
   Quote claims signed by Azure-PKI, anchored at Microsoft's MAA root

Both must verify for `production_grade: true`. Single-vendor PKI risk
mitigated by the second independent verifier.

## What this kit produces

After running the kit end-to-end, you will have:

1. A real Intel SGX VM (DCsv3) in your Azure subscription
2. A captured SGX **quote** (variable-size CBOR/EPID or DCAP, typically
   ~2-4 KB) generated via Open Enclave SDK's `oeutil`
3. The chip-specific PCK certificate fetched from Intel's PCS
4. Intel SGX Root CA chain verified locally (PCS root → Platform CA → PCK)
5. An MAA JWT proving Azure-attested SGX execution (Azure-specific 2nd verifier)
6. Demo 1 evidence — Llama 3.2 3B sealed/restored byte-identical
7. Demo 2 evidence — chain of 6 generations
8. Tamper detection evidence
9. (Optional) Inference comparison

## Prerequisites

- Azure subscription with billing enabled
- A region that supports DCsv3 (eastus, eastus2, westeurope, etc.)
- Subscription quota: ≥ 4 vCPU of "Standard DCSv3 Family vCPUs"
- IAM role / RBAC to create VMs / Storage / Network
- `az` CLI authenticated (`az login`)
- `terraform >= 1.6` installed
- ~30 minutes of wall time
- About $1-2 of compute (a couple of hours on `Standard_DC4s_v3`)

## Quick start

```bash
git clone https://github.com/vault-genome/vaultgenome-core
cd vaultgenome-core/scripts/hardware-test/azure-sgx/
./examples/full-test-run.sh
```

## Step-by-step

```bash
# 1. Provision VM
cd terraform/
terraform init && terraform apply

# 2. SSH in
ssh azureuser@<public-ip>

# 3. Bootstrap (installs Intel SGX DCAP + Open Enclave + Ollama + Go)
./scripts/01-bootstrap-vm.sh

# 4. Capture the quote, run Demo 1, then both attestation chains
./scripts/02-capture-attestation.sh           # SGX quote via oeutil
./scripts/03-demo1-single-bundle.sh           # seals the model; writes evidence/demo1-inspect.json
./scripts/02b-cryptographic-attestation.sh    # Intel chain (PCK + Root CA); the manifest names what Demo 1 sealed
./scripts/02f-capture-maa-jwt.sh              # Microsoft MAA JWT — Azure-specific 2nd verifier

# 5. Run the remaining workloads
./scripts/04-demo2-chain.sh
./scripts/05-inference-test.sh

# 6. Pack evidence
./scripts/06-pack-evidence.sh

# 7. Tear down
exit
cd terraform/ && terraform destroy
```

## Cohort matrix

For multi-VM cohort matrix, see `scripts/07-cross-vm-matrix.sh`.
Reference matrix: [`runs/azure-sgx/CROSS-VM-MATRIX.md`](https://github.com/vault-genome/evidence/blob/main/runs/azure-sgx/CROSS-VM-MATRIX.md).

## Production deployment

There is none for SGX. The Azure SGX adapter is scaffolding: `sagvd`'s
verifier registry and all three daemons refuse the family
([KNOWN_ISSUES](../../../KNOWN_ISSUES.md) #1), and this kit captures and
checks evidence without deploying the platform. The deployment on Azure is an
AMD SEV-SNP confidential VM, [`deploy/azure/`](../../../deploy/azure/README.md).

## See also

- [`../azure-sev-snp/`](../azure-sev-snp/) — Azure AMD SEV-SNP companion kit
- [`deploy/azure/`](../../../deploy/azure/README.md) — the deployment on Azure (AMD SEV-SNP)
- [`docs/operator/runbooks/azure-day2.md`](../../../docs/operator/runbooks/azure-day2.md) — day-2 runbook
- [`docs/security/threat_model.md`](../../../docs/security/threat_model.md) — threat model

---

_**The Capital Index LLC** · AGPL-3.0-or-later (kit + tools) · NDA-scoped artifacts_
