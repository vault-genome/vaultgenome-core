# azure-cgpu: a model on a confidential GPU, and the Return Path that carries it

An Azure Confidential VM with an NVIDIA H100 attests three ways for one challenge:
AMD's report on the processor, a quote by the VM's vTPM, and NVIDIA's evidence on
the GPU. On it a language model is trained, sealed, restored and proven, then
carried between `sagvd` and `acp-compute`, which attest to each other as
`azure-cgpu`. The kit has shown:

- a 7B model restored on the H100 in confidential-computing mode ([C17](../../../VERIFIABLE-CLAIMS.md#c17)), and a 32B model ([C26](../../../VERIFIABLE-CLAIMS.md#c26));
- the verifier's own evaluation of the H100's report ([C20](../../../VERIFIABLE-CLAIMS.md#c20));
- the same path under the certified cryptographic module with enforcement on ([C44](../../../VERIFIABLE-CLAIMS.md#c44)).

The operator's guide is
[Azure confidential GPU](../../../docs/operator/runbooks/real-tee-azure-cgpu.md).

## What it needs

- `az`, signed in to a subscription with quota for one
  `Standard_NCC40ads_H100_v5` (40 vCPUs of the family `StandardNCCads2023Family`)
  in a region that has it, such as West Europe
- Go, `git`, `python3`, `curl` and an SSH key
- about 25 minutes with the 7B model, at about $9 an hour

## Run it

```bash
scripts/hardware-test/azure-cgpu/run.sh [resource-group] [location]
```

| Argument or variable | Default | What it sets |
| --- | --- | --- |
| `resource-group` | `vg-cgpu-weu` | made if it is not there |
| `location` | `westeurope` | the region |
| `VG_BASE_REPO`, `VG_BASE_REV` | Qwen2.5-7B-Instruct | another base model on Hugging Face and its revision; set both. A 32B model in bfloat16 fits the GPU |
| `VG_FIPS` | unset | `1`: the programs are built on the certified Go module and run under `GODEBUG=fips140=only` |
| `VG_PROFILE` | `general`; `fips` with `VG_FIPS=1` | the cryptographic profile |
| `VG_SIGSUITE` | the profile's | the signature suite, such as `ecdsa-p384-sha384` |
| `VG_SSH_PUB` | `~/.ssh/id_ed25519.pub` | the public key for the VM |
| `VG_SSH_FROM` | this computer, as `api.ipify.org` sees it | who may reach port 22 of the VM, as `<address>/32` |
| `VG_KEEP_ON_FAILURE` | unset | `1` keeps the VM after a failed run. Delete it yourself |

## What it does

1. Builds the programs from this tree.
2. Creates the VM, open to your address for SSH alone, and prepares it with
   Microsoft's onboarding package ([`guest.sh`](guest.sh)): the kernel and NVIDIA's
   driver.
3. Captures the evidence ([`cgpu-capture.sh`](cgpu-capture.sh)): the SEV-SNP report
   and attestation key in the vTPM, the chip's certificates, two quotes over PCRs
   0–14, and the GPU's report with the verdict of NVIDIA's service. A run whose GPU
   NVIDIA does not confirm ends here.
4. Trains an adapter on the H100, seals and restores it, runs the door on the GPU,
   measures the model again and replays the training.
5. Runs the Return Path on the same VM ([`returnpath-cgpu.sh`](returnpath-cgpu.sh)).
   The daemons' key files and the escrow key are sealed to the vTPM, the escrow key
   again through the recovery ceremony. A worker with a simulated TEE is refused.
   The worker pinned by launch measurement and by boot is admitted once `sagvd` has
   verified NVIDIA's tokens and evaluated the GPU's report itself
   (`gpu_policy.evaluation: "both"`). A gate job restores the model on the H100,
   and the audit log is verified.
6. Deletes the VM, its disk and its network, after a failure too. The resource
   group stays.

A good run ends with `PASS: the confidential GPU under` and the profile: the gate
was EXACT, the simulated worker refused, the escrow key sealed twice and the log
verified.

## What to know

- Ubuntu's signed kernel modules for NVIDIA's 595 driver are built against one
  version of its userspace. The runner pins that version; left alone, `apt` takes a
  newer one and fails.
- After Microsoft's kernel step, wait until `/proc/sys/kernel/random/boot_id`
  changes: the first SSH session that answers may still be the old boot. A guest
  that has just restarted can answer once and then be silent for a minute.
- [`gpu-token.py`](gpu-token.py) is the command the daemons run for the GPU's
  evidence. It needs Python 3 and the driver, so the package's third script, which
  installs a verifier, is not run.
- Each daemon accepts the other's chip without the AMD bulletins named in
  [`accept-without.txt`](../../../deploy/azure/accept-without.txt), whose fixes
  Azure's hosts do not show.

## Evidence files

`evidence/<UTC time>/` holds the capture, and the folder beside it that ends in
`-returnpath` the Return Path, each with `steps.txt`, its logs and checksums. No key
or seed is among them. The runs on record are in
[`runs/azure-cgpu`](https://github.com/vault-genome/evidence/tree/main/runs/azure-cgpu).

The verifier's tests run on such a capture without a network:
`go test -count=1 -run 'AzureCGPU|HCL|TPMQuote|NRAS' ./internal/shared/tee/`.
