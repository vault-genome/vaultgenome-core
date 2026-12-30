# An Azure SEV-SNP Confidential VM (`azure-sev-snp`)

On Azure a SEV-SNP guest runs under a paravisor, which has the chip issue its
report at boot and keeps it in the vTPM, inside the HCL report. There is no
`/dev/sev-guest` and no configfs-tsm. With `tee.provider` `"azure-sev-snp"`, or
`"auto"`, `sagvd`, `acp-compute` and `acp-bootstrap` attest with that report and
with a TPM quote, by the vTPM's attestation key, over the handshake's challenge.

It is for a `Standard_DC4as_v5`, an `ECasv5`, or any Azure Confidential VM on
AMD SEV-SNP without a GPU; one with an H100 is
[`azure-cgpu`](real-tee-azure-cgpu.md). The verifier runs anywhere. It needs the
AMD chain of the chip's product (Milan or Genoa) and, for the VCEK, AMD KDS or a
cache.

## A. The VM

You need quota for the family `StandardDCASv5Family` (or `ECASv5`) in a region
that has the SKU. The hosts of Azure's datacenters differ in their firmware, and
the verifier refuses the older ones: `--zone` names the datacenter, and
[the chip Azure gives](../../../deploy/azure/README.md#the-chip-azure-gives) says
which one to take in West Europe and how its number is found.

```bash
az vm create -g <rg> -n <name> -l westeurope --zone <zone> \
  --image Canonical:ubuntu-24_04-lts:cvm:24.04.202607310 --size Standard_DC4as_v5 \
  --security-type ConfidentialVM --os-disk-security-encryption-type DiskWithVMGuestState \
  --enable-secure-boot true --enable-vtpm true \
  --admin-username <user> --ssh-key-values @~/.ssh/id_ed25519.pub
```

Install `tpm2-tools`, and check the vTPM:

```bash
ls -l /dev/tpmrm0
sudo tpm2_nvreadpublic | grep -A3 0x1400001  # the HCL report's NV index
sudo tpm2_nvread -C o 0x1400001 | head -c 4  # "HCLA"
```

## B. What is pinned

`identity` prints `tee_provider: azure-sev-snp` and:

| What | What it covers | Where the peer pins it |
| --- | --- | --- |
| `tee_measurement_hex`, 48 bytes | Azure's paravisor and firmware, the same for every VM that starts on one version of them; nothing of the OS | `tee.peer.measurement_path` |
| `vtpm.pcr_digest_hex` | this boot: the digest TPM2_Quote computes over the PCRs of `tee.vtpm_quote_pcrs` | `pcr_digests`, required: a configuration without it does not start |

The boot is a property of one VM, not of its image. Pin each host from its own
`identity`, taken after its last reboot. A kernel update is a new boot, and so is
newer firmware of Azure's, on which a VM may start after a stop: the host is
refused until its new digest is pinned beside the old one, and with new firmware
its measurement. Remove the old one once no host runs it. `acpctl provision` pins each side's boot, the worker's in
`pin-worker`.

The report was issued at boot, so its REPORT_DATA is Azure's: the SHA-256 of the
vTPM's runtime data, which names the attestation key. What is fresh is the
quote, whose extraData is the SHA-256 of the challenger's nonce. The verifier
takes the report only with a quote by the key it names, for the nonce it sent.

## C. Configuration

The daemon runs as root, or as a user that may read the vTPM:

```json
"tee": {
  "provider": "azure-sev-snp", "workload_descriptor": "acp-compute-v1",
  "vtpm_quote_pcrs": "sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14",
  "vtpm_seal_pcrs": "sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14",
  "peer": { "provider": "azure-sev-snp",
            "measurement_path": "/etc/acp/pins/vault.measurement",
            "pcr_digests": ["<the peer's vtpm.pcr_digest_hex>"],
            "amd_cert_chain_path": "/etc/acp/crosscloud/amd-genoa-cert_chain.pem",
            "vcek_cache_dir": "/var/lib/acp/vcek-cache",
            "sev_snp": { "accept_without": ["AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3059", "AMD-SB-3061"] } } }
```

- `vtpm_quote_pcrs` and `vtpm_seal_pcrs` are the PCRs that the quote covers and
  that the key files are sealed to. Set both, to the same, as `acpctl provision`
  does, before `identity` and `seal-keys`: a pin taken under one selection does
  not match a quote under another. The default, PCRs 0 to 14, takes in PCR 10,
  IMA's runtime log, which the Ubuntu 24.04 Confidential VM image extends as
  files are first read. A pin or a seal over it does not hold across a restart:
  the daemons then end at each start with `the vTPM refused to unseal`. A
  selection is a list of single PCRs; a range (`0-9`) is refused.
- `amd_cert_chain_path` is the ASK+ARK chain of the chip's product. Azure may
  start the machine on Milan or on Genoa, so fetch both into one file:
  `acpctl tee fetch-amd-chain --product milan,genoa`. Azure's own endpoint
  (`169.254.169.254/metadata/THIM/amd/certification`) serves the chain and the
  VCEK of this chip. A chip of a line the file does not hold is refused by its
  name.
- `vcek_cache_dir`: fill it at deploy time, by one handshake. With it empty and
  AMD KDS out of reach the verifier refuses.
- `sev_snp.accept_without` names the AMD bulletins a chip is accepted without,
  on the record. The Azure hosts measured do not show the fixes of these four,
  and such a host is refused unless the four are named.
  `acpctl provision --accept-without AMD-SB-3037,AMD-SB-3038,AMD-SB-3059,AMD-SB-3061`
  writes them; the present list is in `deploy/azure/accept-without.txt`. A host
  that lacks more is refused all the same, and the refusal says what it lacks:
  `az vm redeploy` moves the VM to another host.
- `tee.sealer`: `auto`, the default, is the vTPM (`tpm2`). The paravisor gives
  the guest no derived key, so `"tee"` is refused.
- `tpm2_tools_dir` and `ak_handle` are optional: tpm2-tools are looked for on
  PATH, and the attestation key among the persistent handles (such as
  `0x81000003`).
- `gpu_attest_command`, `nras_*` and `gpu_policy` belong to `azure-cgpu` and are
  refused here.

Seal and start after systemd's PCR phase barrier. systemd extends PCR 11 with
the boot's phases (`systemd-pcrphase-sysinit.service`, then
`systemd-pcrphase.service`, and again at shutdown), and a file sealed under a
selection that includes PCR 11 opens only in the phase it was sealed in. Run
`seal-keys` and `acpctl provision` after `systemd-pcrphase.service` has
finished, and give the daemons' units
`After=network-online.target systemd-pcrphase.service`.

The audit record says what the verifier checked. The `TRUST_EVALUATED` event
that admits the worker carries `peer_detail`: the chip's product and id, the
reported TCB, the quote's PCR selection and digest.

## D. The kits

[`azure-sev-snp/returnpath-e2e`](../../../scripts/hardware-test/azure-sev-snp/returnpath-e2e/README.md)
runs the Return Path on one `Standard_DC4as_v5`: each daemon pins the other's
launch measurement and boot, a worker on another boot is refused, and a gate job
goes through ([C36](../../../VERIFIABLE-CLAIMS.md#c36),
[C54](../../../VERIFIABLE-CLAIMS.md#c54)).
[`azure-sev-snp`](../../../scripts/hardware-test/azure-sev-snp/README.md) reads
the HCL report from the vTPM and verifies it; its README has the layout.

## E. The escrow key: sealed to the vTPM; cleanup

`sagvd escrow-provision` and the three daemons' `seal-keys` seal to the vTPM
under the pinned boot. A file sealed on one VM does not open on another, nor
after a kernel update or on newer firmware of Azure's: hold the kernel against
the system's own upgrades, and widen the TPM's guard, which three power cuts in a
row lock ([01](../01_preflight.md#sealing-the-key-files)). On another VM or
another boot the escrow key comes back with the operator's recovery key, every other file
from the operator's copy of it as it was before it was sealed
([first deployment](../09_first_deployment.md), §3 step 2).

Delete the VM when you are done. `az vm delete` leaves the OS disk, the NIC, the
public IP, the security group and the virtual network: delete what carries the
VM's name (`az resource list -g <rg> --query "[?contains(name, '<name>')].id"`).
