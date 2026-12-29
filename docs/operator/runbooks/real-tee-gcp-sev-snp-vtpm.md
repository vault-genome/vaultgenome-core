# A Compute Engine SEV-SNP VM attested with its boot (`gcp-sev-snp-vtpm`)

On Compute Engine the chip's launch measurement covers Google's UEFI and nothing
after it. The boot loader, the kernel, its command line and its initrd are
measured into the VM's vTPM. With `tee.provider` set to `gcp-sev-snp-vtpm` the
daemons attest both
([ADR 0037](../../adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)). A
`gcp-sev-snp` peer is held to the chip alone; a `gcp-sev-snp-vtpm` peer to the
chip and to the boot the policy names.

The Evidence carries two signatures under one challenge: the chip's report,
whose REPORT_DATA is SHA-256 of the nonce, then SHA-256 of the vTPM's
attestation key; and a TPM quote by that key over the boot PCRs, with SHA-256 of
the nonce in extraData. Google's EK/AK CA certifies the key for this instance.

The verifier runs anywhere. It needs the AMD chain of the chip's product and,
for the VCEK, AMD KDS or a cache. Google's EK/AK root is pinned in the binary.

## A. The VM

As in [real-tee-sev-snp.md](real-tee-sev-snp.md), with the vTPM on:

```bash
gcloud compute instances create <name> --zone us-central1-c \
  --machine-type n2d-standard-4 --min-cpu-platform "AMD Milan" \
  --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --shielded-vtpm --shielded-integrity-monitoring
```

Install `tpm2-tools`. Check the vTPM and Google's attestation key:

```bash
ls -l /dev/tpmrm0 /sys/kernel/config/tsm/report
sudo tpm2_nvread -C o 0x01c10000 | openssl x509 -inform der -noout -issuer -subject
# issuer ... CN = EK/AK CA Intermediate; subject ... O = Google Compute Engine, OU = <project>, CN = <instance id>
```

Widen the vTPM's guard against guessing. A TPM takes a hard reset for a wrong
guess at a password. Compute Engine's locks at the third in a row, for 17
minutes at most, and while it is locked Google's attestation key signs no quote
and no daemon of this family starts. These are the values Windows uses, and the
vTPM keeps them:

```bash
sudo tpm2_dictionarylockout --setup-parameters --max-tries=32 --recovery-time=600 --lockout-recovery-time=1000
```

Let the image's first boot settle before you pin or seal. On the first boot the
image grows its root partition, which moves PCR 5, and GRUB settles its
environment. From the second boot on, a plain reboot moves no PCR of the
selection.

## B. What is pinned

`identity` prints `tee_provider: gcp-sev-snp-vtpm`, the 48-byte
`tee_measurement_hex` (Google's UEFI for this vCPU count) and
`vtpm.pcr_digest_hex`. The last is the digest TPM2_Quote computes over PCRs 0 to
9 of the SHA-256 bank (`tee.vtpm_quote_pcrs` can name others): 0–7 are the
firmware's, 8 holds GRUB's commands and the kernel's command line, 9 every file
GRUB read, the kernel and its initrd among them.

A peer or a destination entry pins both: the measurement, and in `pcr_digests`
the boots it may run. `pcr_digests` is required; no default accepts any boot.

```json
"peer": {
  "provider": "gcp-sev-snp-vtpm",
  "measurement_path": "/etc/vaultgenome/peer.measurement",
  "amd_cert_chain_path": "/etc/vaultgenome/amd-milan-chain.pem",
  "vcek_cache_dir": "/var/lib/vaultgenome/vcek",
  "pcr_digests": ["<vtpm.pcr_digest_hex of the peer's settled boot>"],
  "gce_project_ids": ["<the project the peer runs in>"]
}
```

`gce_project_ids` holds the peer to instances of your projects: the key's
certificate names the project, the zone and the instance. A certificate that is
not production's is refused.

## C. The key files

`tee.sealer: auto` is `both` here: a key file is sealed under the chip's derived
key (this chip, Google's firmware, the guest policy), and that inside a vTPM
object under a policy of the boot PCRs (0 to 9, unless `tee.vtpm_seal_pcrs`
names others). It opens on this chip under that boot, and on no other chip or
kernel.

## D. A kernel update

A new kernel is a new boot: its digest is not the one pinned, and the files
sealed under the old boot do not open under it. Hold the kernel, so that it comes
on the day you choose ([01](../01_preflight.md#sealing-the-key-files)). Before the
old boot is retired:

1. Boot the new kernel on a standby of the same image, run `identity` there, and
   add its `vtpm.pcr_digest_hex` to the `pcr_digests` of every peer and
   destination entry.
2. On each host, once it runs the new kernel, put the operator's copies of the
   key files in place and seal them again (`sagvd seal-keys`,
   `acp-compute seal-keys`, `acp-bootstrap seal-keys`), as on a new host. An
   escrow key has no such copy: it comes back with the operator's recovery key
   ([06](../06_cross_cloud_restore.md#escrow-no-key-on-the-sealing-machine)).
3. Remove the old digest from `pcr_digests` once no host runs that boot.

## E. What rests on Google

The vTPM of a Compute Engine SEV-SNP guest is Google's software, outside the
TEE. It holds the boot against anyone who can change the disk; Google itself is
trusted for it, as for the firmware the chip measures. On Intel TDX (`gcp-tdx`)
the kernel is in the hardware's own measurement.
