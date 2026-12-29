# ADR 0037 — The boot chain on SEV-SNP without a paravisor

**Status:** Accepted, 2026-10-24. Amended 2026-10-24 (decision 5) and 2026-10-28
(decision 6, PCR 10). Amends ADR 0016, 0019 and 0023.

## Context

A SEV-SNP launch measurement covers the guest's first pages, and the platform
decides what those are. What the measurement holds therefore differs by family:

| Family | What the launch measurement covers | What measures the boot after it |
| --- | --- | --- |
| `gcp-sev-snp`, `gcp-sev-snp-vtpm` | Google's UEFI, one value per count of vCPUs | the instance's vTPM, Google's software outside the TEE |
| `azure-sev-snp`, `azure-cgpu` | Azure's paravisor and firmware | the paravisor's vTPM, inside the TEE |
| `gcp-tdx` | SHA-384 over MRTD and RTMR0–3: the kernel, its initrd and command line too | the same registers |
| `aws-nitro` | the enclave's image | nothing more boots |

On a Compute Engine SEV-SNP guest any operating system on one chip has the same
launch measurement, and the chip's derived key opens a sealed file under each of
them. The chip alone cannot tell a pinned system from another.

## Decision

1. **The chip's report and the vTPM's quote answer one challenge.** The family
   `gcp-sev-snp-vtpm` carries both in one envelope
   (`vault-genome/gcp-sev-snp-vtpm/v1`), and the report names the key that signed the
   quote:

   | Where | What it holds |
   | --- | --- |
   | the report's REPORT_DATA, first half | SHA-256(nonce) |
   | the report's REPORT_DATA, second half | SHA-256 of the public key of the vTPM's attestation key |
   | the quote's extraData | SHA-256(nonce) |
   | the quote | the PCRs of `tee.vtpm_quote_pcrs`, `sha256:0-9` by default |

   PCRs 0–7 are the firmware's. PCR 8 holds GRUB's commands and the kernel's command
   line, and PCR 9 every file GRUB read, the kernel and its initrd among them.

2. **The verifier holds both.** The chip's report is judged as `gcp-sev-snp` is: the
   AMD chain, the attack record, the launch measurement. The attestation key's
   certificate must lead to Google's EK/AK root, pinned in the binary, name a
   production instance, and name a project of `gce_project_ids` where that is set.
   The quote must verify under that key, carry the nonce and cover the policy's
   selection, and its digest must be in `pcr_digests`. The policy has to name the
   boots: no default accepts any boot, and evidence without a quote is refused.

3. **A key file is sealed to both.** Under `tee.sealer: both`, which `auto` means for
   this family, the chip's key seals the file and the vTPM seals the result under its
   PCR policy. The file opens only on this chip, at this launch measurement and guest
   policy, and on a boot whose PCRs the policy names.

4. **The vTPM is the platform's, and the record says so.** On Compute Engine it is
   Google's software. The boot is held to it against everyone who can change the
   disk, and Google is trusted for it as for the firmware.

5. **The Azure families name their boot too.** `pcr_digests` is required for
   `azure-sev-snp` and `azure-cgpu`, in `tee.peer` of `sagvd` and `acp-compute` and in
   the verifier registry; a verifier is not built without it. `acpctl provision` pins
   each side's boot from its identity, and `pin-worker` the worker's.

6. **On Azure the selection leaves out PCR 10.** The images Azure ships run IMA, which
   measures every file into PCR 10 as it is first read or run. A pin over PCR 10 names
   one moment of one boot, and a seal over it does not open after a restart.

   | Family | Default selection | What `acpctl provision` writes |
   | --- | --- | --- |
   | `gcp-sev-snp-vtpm` | `sha256:0-9` | nothing: the runbook sets this family up |
   | `azure-sev-snp` | `sha256:0-14` | `sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14` |
   | `azure-cgpu` | `sha256:0-14` | nothing: the runbook sets this family up |

   It writes that value (`tee.TPMBootPCRsWithoutIMA`) as `tee.vtpm_quote_pcrs` and
   `tee.vtpm_seal_pcrs` before it takes the identities, and refuses a daemon whose
   identity quotes another selection. An Azure host configured by hand sets both
   fields itself. The record of what ran stays in IMA's log and in the audit log.

## Consequences

- An operating system swapped on the disk, or a kernel the operator did not name, gets
  no key and opens no sealed file, on the same chip as on another.
- A kernel update is an operator's act: the new boot's digest is pinned and the key
  files are sealed again before the old boot is retired.
- A boot belongs to one host. Two machines of one image measure different boots, so
  each pin is taken from the host's own `identity` (`vtpm.pcr_digest_hex`).
- The boot is pinned once the image's first boot has settled, because the root
  partition grows and moves PCR 5. Whatever seals to the vTPM or opens from it runs
  after `systemd-pcrphase.service`, because systemd extends PCR 11 with the phase of
  the boot.
- Only the built-in verifier judges these three families. A delegated RATS Verifier
  reads the chip's report and not the quote beside it, so it is refused for them.
- `gcp-sev-snp` remains a family of its own. It holds the firmware and the chip and
  not the boot ([Known limits](../../KNOWN_ISSUES.md#chips-and-clouds)).
- Setting up a Compute Engine host is in
  [its runbook](../operator/runbooks/real-tee-gcp-sev-snp-vtpm.md).
- Measured: another kernel refused on the same chip
  ([C53](../../VERIFIABLE-CLAIMS.md#c53)), an unpinned boot refused on Azure
  ([C54](../../VERIFIABLE-CLAIMS.md#c54)), pins and seals that hold across a restart
  there ([C57](../../VERIFIABLE-CLAIMS.md#c57)).

## Alternatives

- **The launch measurement alone, and a hash of the disk checked by the operator.** A
  disk swapped after the check boots unnoticed, and the chip's key still opens the
  files.
- **Google Cloud Attestation as the verifier.** Every key release would depend on a
  Google service and on the Internet.
- **Appraising the event log and not a digest.** It names what changed, but the vTPM's
  sealing policy can enforce only a digest, and the pin and the seal must hold the
  same thing.
- **Sealing to the vTPM alone (`tee.sealer: tpm2`).** The file would open on any chip
  whose vTPM state moved with the disk.
- **Measured direct boot.** The chip would measure the whole boot, but it needs the
  operator's own SEV-SNP host: Compute Engine runs Google's firmware only.
