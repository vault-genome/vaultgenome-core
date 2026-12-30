# ADR 0022 — The escrow key sealed to the vTPM

**Status:** Accepted, 2026-09-16. Amends ADR 0016
([the escrow key is sealed to the release host](0016-escrow-key-sealed-to-the-release-host.md)).
Amended by ADR 0037
([the boot chain on SEV-SNP without a paravisor](0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)):
the PCRs on Azure.

## Context

AMD SEV-SNP derives a sealing key for a guest inside the chip. Intel TDX gives a
Trust Domain none, and neither does Azure's paravisor give one to its guests.
Both give the guest a virtual TPM, and to hold a secret that only a machine in a
known state gets back is what a TPM is for.

## Decision

On `gcp-tdx`, `azure-sev-snp` and `azure-cgpu` the vTPM seals
([`vtpm_sealer.go`](../../internal/shared/tee/vtpm_sealer.go)). On an SEV-SNP
machine with a vTPM, `tee.sealer` set to `both` puts this seal around the chip's
(ADR 0037).

1. **A fresh key for every seal, held by the TPM.** `Seal` makes a random
   AES-256 key and gives it to the vTPM as a sealed object under a storage key of
   that TPM, with a policy that only this boot's PCR values satisfy. No password
   opens the object, and it belongs to this TPM and this parent. The key reaches
   `tpm2_create` on standard input, is zeroed after use and is never a file. It
   encrypts the plaintext with AES-256-GCM, bound to the caller's additional
   data: for the escrow key the TEE, the measurement, the key's tag and its suite.

2. **The storage key is of the endorsement hierarchy, and kept in the TPM.** It
   is a primary key, made at the first seal and kept at the handle `0x8101D647`.

   - The endorsement hierarchy is the one that a TPM is known by: the key that
     its maker certifies is of it. A file that is sealed under a key of it goes
     with that TPM.
   - A primary key can be made again at each use. It is the same one only while
     the TPM's program derives it in the same way, and a cloud can change the
     program of a virtual TPM. A key that is kept does not depend on that.
   - Whoever knows the storage key opens what is under it. So a key found at the
     handle is used only where its attributes and its qualified name show that
     this TPM derived it in that hierarchy and that it cannot leave the TPM.

3. **The blob describes itself.** `vault-genome/vtpm-sealed/v3` holds the PCR
   selection, the object's public and private parts and the ciphertext. Nothing
   in it opens without the TPM. The forms before it stand under a primary key of
   the owner hierarchy that is made for each use, and open as they did: `v2` of
   0.17.0, and `v1`.

4. **Unseal asks the TPM under the same policy.** On another boot, on another
   machine or after the TPM was cleared, the vTPM refuses. A blob whose selection
   is not the configured one is refused before the TPM is asked. Every refusal is
   a failure of integrity, but that of a locked TPM, which is named as that.

5. **The PCR selection is the operator's**, `tee.vtpm_seal_pcrs`: `sha256:` and
   a list of registers from 0 to 23.

   | Host | Selection |
   | --- | --- |
   | default | PCRs 0 to 14, those of the default quote |
   | an image that runs IMA, as Azure's Ubuntu 24.04 image does | the same without PCR 10: `sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14`. IMA extends PCR 10 as files are read, so a key sealed under it opens only until the next file is measured. `acpctl provision` writes this selection for the Azure families |

   systemd extends PCR 11 with the phase of the boot. Seal after its phase
   barrier.

6. **Nothing here is under the TPM's guard against guessing** (its
   dictionary-attack protection). A TPM takes a hard reset for a wrong guess at a
   password, and after a few it refuses for a time every key under that guard.
   There is no password to guess, so the sealed object and the storage key above
   it both have the attribute `noda`. The primary key of a `v1` blob, the form of
   0.16.0 and before, has it not: such a file does not open while the TPM is
   locked.

7. **No TPM library enters the build.** The tools are tpm2-tools, run as
   processes. The tests drive a fake TPM through the same seam and pin every
   invocation.

## Consequences

- A TDX host and an Azure confidential host can be the release authority. Their
  escrow key is sealed to the boot the operator pinned.
- The vTPM is another root than the TEE: a device that the cloud virtualises
  inside the confidential machine's boundary. The attestation is the TEE's; the
  seal rests on the vTPM keeping its own seed and the storage key to itself and
  with the machine, and on the policy. An operator who does not accept the
  provider's vTPM has no sealed key on these hosts.
- A new kernel is another boot, and so is new firmware, which is the cloud's: a
  VM that was stopped may start on it. The key comes back from the operator's
  recovery envelope, by the ceremony of ADR 0016
  ([known limits](../../KNOWN_ISSUES.md#keys)).
- Measured with an authority on TDX that moved a model
  ([C23](../../VERIFIABLE-CLAIMS.md#c23)).
