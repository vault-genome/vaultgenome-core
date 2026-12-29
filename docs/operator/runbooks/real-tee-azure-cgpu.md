# An Azure confidential GPU VM (`azure-cgpu`)

A `Standard_NCC40ads_H100_v5` is an AMD SEV-SNP guest under Azure's paravisor
with an NVIDIA H100 in confidential-computing mode. With `tee.provider`
`"azure-cgpu"` the daemons attest all of it
([ADR 0019](../../adr/0019-a-confidential-gpu-worker-on-azure.md)). The Evidence
carries three signatures: the chip's report from the vTPM's HCL report, a TPM
quote over the handshake's challenge, and NVIDIA's attestation tokens for the
GPU under the same challenge.

The verifier runs anywhere. It needs the AMD chain of the chip's product
(Genoa), AMD KDS for the VCEK and NVIDIA's key set; the last two are cached. The
CPU half is that of [`azure-sev-snp`](real-tee-azure-sev-snp.md), and what that
page says of the boot, the PCRs and the bulletins holds here.

## A. The VM

You need quota for the family `StandardNCCads2023Family` (40 vCPU for each VM)
in a region that has the SKU: West Europe, East US 2.

```bash
az vm create -g <rg> -n <name> -l westeurope \
  --image Canonical:ubuntu-24_04-lts:cvm:24.04.202607310 --size Standard_NCC40ads_H100_v5 \
  --security-type ConfidentialVM --os-disk-security-encryption-type DiskWithVMGuestState \
  --enable-secure-boot true --enable-vtpm true --os-disk-size-gb 200 \
  --admin-username <user> --ssh-key-values @~/.ssh/id_ed25519.pub
```

Then run Microsoft's `cgpu-onboarding-package` (V4.4.1, pinned by SHA-256 in
`scripts/hardware-test/azure-cgpu/run.sh`):

1. `step-0-prepare-kernel.sh` upgrades the system and reboots. Wait for the new
   boot.
2. `step-1-install-gpu-driver.sh` installs `nvidia-driver-595-server-open` with
   Ubuntu's signed kernel modules. Pin the 595 userspace to the version the
   modules were built against, which
   `apt-cache depends linux-modules-nvidia-595-server-open-$(uname -r)` names;
   otherwise apt picks a newer one from `noble-updates` and fails.

The package's `step-2-attestation.sh` is not needed. The verifier that it
installs does not read the report of driver 595.112.13, and says of a good GPU
that the attestation failed.

Copy `scripts/hardware-test/azure-cgpu/gpu-token.py` to the VM, install
`tpm2-tools`, and check:

```bash
nvidia-smi conf-compute -q      # CPU CC Capabilities: AMD SEV-SNP(vTOM Mode); GPU CC Capabilities: CC Capable; CC GPUs Ready State: Ready
sudo tpm2_nvreadpublic | grep -A3 0x1400001
sudo python3 gpu-token.py "$(openssl rand -hex 32)" | cut -c1-40   # {"nras": [["JWT", "…: NVIDIA's service answers for a nonce
```

## B. What is pinned

`identity` prints `tee_provider: azure-cgpu` and:

| What | What it covers | Where the peer pins it |
| --- | --- | --- |
| `tee_measurement_hex`, 48 bytes | Azure's paravisor and firmware, the same for every VM of one generation | `tee.peer.measurement_path` |
| `vtpm.pcr_digest_hex` | this boot: the OS and the driver | `pcr_digests`, required: a configuration without it does not start |

The GPU's own software is pinned in `gpu_policy`, by what NVIDIA reports of it.

## C. Configuration

The daemon runs as root, or as a user that may read the vTPM and ask the GPU's
driver:

```json
"tee": {
  "provider": "azure-cgpu", "workload_descriptor": "acp-compute-v1",
  "vtpm_quote_pcrs": "sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14",
  "vtpm_seal_pcrs": "sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14",
  "gpu_attest_command": ["/usr/bin/python3", "/opt/vg/gpu-token.py"],
  "peer": { "provider": "azure-cgpu",
            "measurement_path": "/etc/acp/pins/vault.measurement",
            "pcr_digests": ["<the peer's vtpm.pcr_digest_hex>"],
            "amd_cert_chain_path": "/etc/acp/crosscloud/amd-genoa-cert_chain.pem",
            "vcek_cache_dir": "/var/lib/acp/vcek-cache",
            "nras_cache_dir": "/var/lib/acp/nras-cache",
            "sev_snp": { "accept_without": ["AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3059", "AMD-SB-3061"] },
            "gpu_policy": { "hw_models": ["GH100"], "driver_versions": ["595.71.05"] } } }
```

- `gpu_attest_command` gets a nonce as its last argument (64 hex characters),
  obtains NVIDIA's tokens for it and prints NRAS's response on stdout.
  `gpu-token.py` does this: it asks the driver, through the library that comes
  with it, for the GPU's report and certificate chain, and sends them to
  `https://nras.attestation.nvidia.com/v4/attest/gpu`. It needs Python 3 and no
  package.
- `amd_cert_chain_path` is the Genoa ASK+ARK chain (AMD KDS
  `/vcek/v1/Genoa/cert_chain`, or Azure's IMDS THIM `certificateChain`). A Milan
  chain refuses a Genoa VCEK.
- `vcek_cache_dir` and `nras_cache_dir`: fill them at deploy time, by one
  handshake. With both empty and both services out of reach the verifier
  refuses.
- `vtpm_quote_pcrs`, `vtpm_seal_pcrs`, `pcr_digests` and
  `sev_snp.accept_without` are those of
  [`azure-sev-snp`, §C](real-tee-azure-sev-snp.md#c-configuration). Set the two
  selections before `identity` and `seal-keys`, and seal and start after
  `systemd-pcrphase.service`. A driver update changes the boot as a kernel
  update does. Widen the TPM's guard before you seal
  ([01](../01_preflight.md#sealing-the-key-files)).
- `tpm2_tools_dir` and `ak_handle` are optional: tpm2-tools are looked for on
  PATH, and the attestation key among the persistent handles (such as
  `0x81000003`).
- Where a destination is reached by its address and its certificate names it
  otherwise, `crosscloud.transport_tls.server_name` at the authority is the name
  to verify.

### The GPU's policy

| `gpu_policy` | What it does |
| --- | --- |
| `hw_models`, `driver_versions`, `vbios_versions` | pin what NVIDIA reports, such as `GH100`, `595.71.05`, `96.00.9F.00.04` |
| `allow_secure_boot_off`, `allow_debug`, `allow_unsigned_rim` | relax the defaults: secure boot on, debugging off, both reference manifests signed |
| `evaluation` | whose evaluation of the GPU's report the verdict rests on: `nras` (the default), `both` or `own` |
| `rim_cache_dir`, `rim_service_url` | where NVIDIA's reference manifests are kept (one there that does not hold is asked for anew), and a service in place of NVIDIA's |
| `nvidia_device_root_path`, `nvidia_rim_root_path` | replace the pinned roots; an empty file is refused |
| `revocation`, `ocsp_url` | `ocsp`, the default under `both` and `own`, asks NVIDIA's responder (`http://ocsp.ndis.nvidia.com`, or `ocsp_url`) about the GPU's certificate chain; `off` does not, and the record says `revocation_checked: false` |

- `nras` rests on NVIDIA's signed tokens. Nothing then reads the settings of the
  manifests, the roots or revocation, and one of them beside it is refused at
  start.
- `own` rests on this verifier's evaluation alone
  ([ADR 0021](../../adr/0021-the-verifiers-own-evaluation-of-the-gpu.md)): the
  report's signature and nonce, the chain to NVIDIA's device root, the firmware
  id, every measurement against NVIDIA's signed driver and VBIOS manifests, and
  the lowest security versions that these name.
  Of NVIDIA's services the verifier asks only the one for the manifests, where
  `rim_cache_dir` does not have them, and the revocation responder. The host with
  the GPU still asks NRAS for its token at each handshake: without one it sends
  nothing. The verifier reads no token, so the three `allow_*` settings,
  `nras_jwks_url` and `nras_cache_dir` are refused beside it at start.
- `both` asks for the two. That the GPU started securely and is out of debug
  mode is said by NVIDIA's tokens alone, so `both` is the stronger policy where
  NRAS can be reached.

Under `both` and `own` the peer's `gpu_attest_command` must print the full form
(`{"nras": …, "gpu_evidence": […]}`, as `gpu-token.py` does), or the handshake
is refused for want of a report.

Under `ocsp` the BROM certificate, the Provisioner ICA and the GH100 Identity CA
are each asked about by their issuer, with a nonce, and the answers are kept a
day under `rim_cache_dir`. A revoked, unknown, stale or unverifiable answer
refuses the handshake. The responder does not serve the certificate of the
single GPU: its issuers' status stands for it. An `ocsp_url` beside `off` is
refused.

### What the record says

The `TRUST_EVALUATED` event that admits the worker carries `peer_detail`: the
chip's product and id, the reported TCB, the quote's PCR selection and digest,
each GPU with who vouched for it (`issuer`: NVIDIA's token or `own evaluation`),
and under `both` and `own` this verifier's `evaluations`, check by check.
`acpctl audit query` prints it. The log line `sagvd session opened` has it in
brief: `peer_provider`, `peer_product`, `peer_pcrs`, `peer_gpus`,
`peer_gpu_evaluations`.

## D. A destination for a key release

Run `acp-bootstrap` with
`"tee": { "provider": "azure-cgpu", "gpu_attest_command": [...], "vtpm_quote_pcrs": "sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14" }`,
which leaves out PCR 10: [it moves while the machine runs](real-tee-azure-sev-snp.md).
Set it before `identity`. On the source, put the measurement on the allow-list under `"azure-cgpu"`, and add a
registry entry with `provider`, `expected_measurement_hex`,
`amd_cert_chain_path`, `vcek_cache_dir`, `nras_cache_dir`, `gpu_policy` and
`pcr_digests`, which is required. Take the digest from `acp-bootstrap identity`
on the machine as it runs, after its last reboot.

For a failover the registry also needs an entry for the primary's TEE family, by
which `sagvd failover` verifies the primary's reports ([07](../07_failover.md)).

## E. The kits

- [`azure-cgpu`](../../../scripts/hardware-test/azure-cgpu/README.md): the
  capture (the HCL report, the VCEK and Genoa chain, TPM quotes, NVIDIA's
  tokens), and the Return Path with both daemons on `azure-cgpu` and the gate on
  the H100. The verifier's tests read the capture, offline.
- [`failover-cgpu`](../../../scripts/hardware-test/failover-cgpu/README.md): a
  failover from a SEV-SNP primary on Google Cloud to this destination
  ([C18](../../../VERIFIABLE-CLAIMS.md#c18)).

## F. The escrow key: sealed to the vTPM; cleanup

The TEE gives the guest no derived key. The key files are sealed to the vTPM
with tpm2-tools, under a policy of the PCRs in `tee.vtpm_seal_pcrs`: the escrow
key by `sagvd escrow-provision`, the seeds, TLS keys and tokens by
`sagvd seal-keys`, `acp-compute seal-keys` and `acp-bootstrap seal-keys`.

The VM costs about $9 an hour while it exists. Delete it after the run.
