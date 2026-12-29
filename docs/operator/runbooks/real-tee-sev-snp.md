# Real AMD SEV-SNP attestation

How to get a machine with AMD SEV-SNP on Google Cloud or Azure, see its report,
and run the daemons so that the chip attests them. Other hardware has its own
runbook:

| Hardware | Runbook |
| --- | --- |
| SEV-SNP on Google Cloud with the boot held to the vTPM (`gcp-sev-snp-vtpm`) | [real-tee-gcp-sev-snp-vtpm.md](real-tee-gcp-sev-snp-vtpm.md) |
| SEV-SNP on EC2 (`aws-sev-snp`) | [real-tee-aws-sev-snp.md](real-tee-aws-sev-snp.md) |
| A SEV-SNP Confidential VM on Azure (`azure-sev-snp`), and one with an H100 (`azure-cgpu`) | [real-tee-azure-sev-snp.md](real-tee-azure-sev-snp.md), [real-tee-azure-cgpu.md](real-tee-azure-cgpu.md) |
| Intel TDX (`gcp-tdx`) | [real-tee-tdx.md](real-tee-tdx.md) |

An AWS Nitro enclave is a destination of a key release and nothing else
(`acp-bootstrap`).

Without such hardware the daemons run on the simulated TEE, which proves
nothing. Each starts on it only with
`"tee": { "provider": "simulated", "insecure_simulation": true }`, and `sagvd`'s
verifier registry takes a simulated destination only with
`"crosscloud": { "insecure_simulated_destinations": true }`.

## A. GCP — direct SEV-SNP guest report

1. Launch a confidential VM on AMD Milan:

   ```bash
   gcloud compute instances create vg-sevsnp \
     --project <PROJECT> --zone us-central1-b \
     --machine-type n2d-standard-2 --min-cpu-platform "AMD Milan" \
     --confidential-compute-type SEV_SNP \
     --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
     --maintenance-policy TERMINATE
   ```

2. In the guest the kernel's configfs-tsm gives a raw report. To look at one,
   ask for it with a `REPORT_DATA` of your own:

   ```bash
   D=/sys/kernel/config/tsm/report/vg
   sudo mkdir -p $D
   printf '<64-byte REPORT_DATA>' | sudo tee $D/inblob >/dev/null
   sudo cat $D/outblob > report.bin       # 1184-byte SNP report
   ```

[`probe-vaultgenome.sh`](https://github.com/vault-genome/evidence/blob/main/runs/gcp-sev-snp/keybind/probe-vaultgenome.sh),
run as the VM's startup script, makes such a capture with a key bound to it:
`REPORT_DATA` is `SHA-512(pubkey_DER ‖ nonce)`, the nonce is taken from the
instance metadata attribute `vg-nonce`, and the files come out on the serial
console.

## B. Azure — SEV-SNP via the vTPM/HCL report

On Azure the paravisor stands between the guest and the chip: there is no
`/dev/sev-guest`, and configfs-tsm does not apply. The report AMD signed is
inside the HCL report, in the vTPM's NV index `0x1400001`. The daemons read it
there under `tee.provider` `"azure-sev-snp"` or `"azure-cgpu"`. To look at one:

1. Launch a confidential VM (East US offers only the `jammy` image for it):

   ```bash
   az group create -n vg-cvm-rg -l eastus
   az vm create -g vg-cvm-rg -n vg-sevsnp --size Standard_DC4as_v5 \
     --image "Canonical:0001-com-ubuntu-confidential-vm-jammy:22_04-lts-cvm:latest" \
     --security-type ConfidentialVM --enable-vtpm true --enable-secure-boot true \
     --os-disk-security-encryption-type VMGuestStateOnly \
     --admin-username azureuser --generate-ssh-keys --public-ip-sku Standard
   ```

2. Read the HCL report, 2900 bytes, with the authority of the owner hierarchy
   (`-C o`). With the index's own, or `-C <index>`, the answer is
   `TPM_RC_BAD_AUTH`:

   ```bash
   sudo apt-get install -y tpm2-tools
   sudo tpm2_nvread -C o 0x1400001 -o hcl.bin
   ```

3. Take the SNP report out. It begins at offset 32, after the `HCLA` header:

   ```bash
   dd if=hcl.bin of=report.bin bs=1 skip=32 count=1184 2>/dev/null
   ```

Azure sets `REPORT_DATA` to bind the HCL runtime data, which holds the vTPM's
attestation key, and no key of yours. The daemons bind the handshake's challenge
through that key, with a TPM quote.

## C. Verify the report chains to AMD

The verifier is the same for both clouds: the report's ECDSA-P384 signature
under the chip's VCEK, then VCEK → ASK → ARK. Two tests hold it to genuine
reports from each cloud, offline, on the captures in `test/captures`:

```bash
go test ./internal/shared/tee/ -run 'TestRealSEVSNP_VerifiesGenuine' -v
```

A pass says that the report parsed, its signature verified under the genuine
VCEK, and the VCEK chained to AMD's ARK-Milan; for Google Cloud, that
`REPORT_DATA` binds the key and the nonce as well.

## D. Run the key-release destination on real SEV-SNP

`acp-bootstrap` takes its reports through configfs-tsm (Linux 6.7 or later, such
as the Ubuntu 24.04 image of section A). On Google Cloud:

```json
"tee": { "provider": "gcp-sev-snp", "workload_descriptor": "acp-bootstrap-destination-v1" }
```

No seed is configured: the chip signs. `acp-bootstrap identity -config …` prints
the guest's 48-byte launch measurement. Put it on the source's allow-list under
`"gcp-sev-snp"`, and register the family in `sagvd`'s verifier registry, with
the AMD chain (`acpctl tee fetch-amd-chain`):

```json
{ "verifiers": [ {
  "provider": "gcp-sev-snp",
  "expected_measurement_hex": "<measurement_hex from acp-bootstrap identity>",
  "amd_cert_chain_path": "/etc/acp/crosscloud/amd-milan-cert_chain.pem",
  "vcek_cache_dir": "/var/lib/acp/vcek-cache",
  "min_reported_tcb": 0,
  "sev_snp": { "chip_ids": [ "<chip_id_hex from the destination's record>" ] }
} ] }
```

Set `vcek_cache_dir`. AMD KDS answers bursts with HTTP 429, and every
`crosscloud-restore` is a new process; with the cache each chip's VCEK is
fetched once, and is checked against the pinned chain on every use. The verifier
waits out a 429 a few times, as `Retry-After` asks, and then refuses. A host
that will lose its route to KDS fills the cache first, with
`acpctl tee prefetch --config <daemon config>` ([air_gap.md](air_gap.md)).

The verifier refuses a report that:

- is not signed by a VCEK that chains to AMD's root, or does not bind the
  handshake's challenge;
- comes from a guest that allows debugging or a migration agent, or was asked
  for at a VMPL other than 0;
- carries a TCB below `min_reported_tcb`;
- shows no fix for one of AMD's bulletins, unless the policy accepts the chip
  without it;
- comes from a chip that `chip_ids` does not name, where it names any.

What it read of the chip is on the record, under `sev_snp`.

### The chip's floors: `sev_snp`

Without `sev_snp` the verifier holds the chip to every SEV-SNP bulletin of AMD's
that prints a value a report shows, as the bulletins stood on the day they were
read ([the table](../../compliance/sev-snp-tcb-floors.md); `identity` prints
`sev_snp_policy` with that day). It looks at the versions of the boot loader,
the SNP firmware and the microcode in the current, reported, committed and
launch TCB; at the bits of the mitigation vector, current and at launch; and at
`ALIAS_CHECK_COMPLETE` and `ECC_EN` of the platform. A refusal names every
bulletin whose fix the report does not show.

| Setting | What it does |
| --- | --- |
| `accept_without` | names the bulletins a chip is accepted without; every other one still holds |
| `tcb_floor_by_variant` | puts versions of your own in the place of the bulletins', for the chips of one variant and each component it names: `{"Genoa": {"microcode": 92}}` |
| `tcb_floor` | the same for every chip at once. AMD counts the versions of each line apart, so it is for a destination whose chips are all of one line |
| `accept_below_bulletin` | `true` is needed where either floor is below the bulletins' |
| `chip_ids` | the only chips the destination may be |
| `require_smt_disallowed`, `require_iommu_write_safe`, `require_page_swap_disable` | ask for what their names say |

A chip the table does not name is refused unless `tcb_floor` names both its
`snp` and its `microcode`. A report older than version 3 names no chip, and is
always refused. The records say which floor a chip was held to and what it was
accepted without.

With a `genome` section (`bundle_dir`, `restore_dir`; see
[06](../06_cross_cloud_restore.md)) the destination also restores a sealed
genome once its key arrives, and has the chip sign a receipt that
`sagvd crosscloud-confirm` verifies. The kit
[`keyrelease-e2e`](../../../scripts/hardware-test/gcp-sev-snp/keyrelease-e2e/README.md)
runs this whole configuration (`run.sh <project>`).

## E. Run the Return Path on real SEV-SNP

`sagvd` and `acp-compute` attest with the chip in the same way. Each names its
own provider and pins the other's launch measurement:

```json
"tee": {
  "provider": "gcp-sev-snp", "workload_descriptor": "sagvd-v1",
  "peer": { "provider": "gcp-sev-snp",
            "measurement_path": "/etc/acp/pins/worker.measurement",
            "amd_cert_chain_path": "/etc/acp/crosscloud/amd-milan-cert_chain.pem",
            "vcek_cache_dir": "/var/lib/acp/vcek-cache" } }
```

`sagvd identity` and `acp-compute identity` print each side's 48-byte
`tee_measurement_hex`. Write it, as 48 raw bytes, to the other side's
`tee.peer.measurement_path`. The peer's report is held to the same checks as a
destination's (section D), and its REPORT_DATA to the handshake's challenge. A
peer whose Evidence does not verify never receives a job, and the refusal is on
`audit.log_path`. To have an outside RATS Verifier appraise the peer, see
[delegated-verifier.md](delegated-verifier.md).

Seal the secret files once after provisioning (`sagvd seal-keys`,
`acp-compute seal-keys`, `acp-bootstrap seal-keys`, `acpctl sentinel seal-key`;
`sagvd escrow-provision` seals the escrow key). They are sealed under a key the
firmware derives for this chip, this launch measurement and this guest policy
(`SNP_GET_DERIVED_KEY` on `/dev/sev-guest`), and open nowhere else.

The kit
[`returnpath-e2e`](../../../scripts/hardware-test/gcp-sev-snp/returnpath-e2e/README.md)
runs this whole configuration with a real `vg_genome` gate (`run.sh <project>`).

## Cleanup (cost hygiene)

Confidential VMs are billed by the hour. Destroy them after a capture:

```bash
gcloud compute instances delete vg-sevsnp --zone us-central1-b --quiet     # GCP
az group delete -n vg-cvm-rg --yes --no-wait                               # Azure
```
