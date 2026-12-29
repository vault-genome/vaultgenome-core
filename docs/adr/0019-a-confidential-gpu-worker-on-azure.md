# ADR 0019 — A confidential GPU worker on Azure

**Status:** Accepted, 2026-09-16. Amended by ADR 0021
([the verifier's own evaluation of the GPU's report](0021-the-verifiers-own-evaluation-of-the-gpu.md)),
ADR 0022
([the escrow key sealed to the vTPM](0022-the-escrow-key-sealed-to-the-vtpm.md))
and ADR 0037
([the boot chain on SEV-SNP without a paravisor](0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)):
the pinned boot is required.

## Context

Azure's `NCC H100 v5` is an AMD SEV-SNP guest with an NVIDIA H100 in
confidential-computing mode: the GPU's memory is encrypted, and the GPU signs a
statement of its firmware and driver. Two things set it apart from an SEV-SNP
guest on bare configfs-tsm:

- There is no `/dev/sev-guest`. Azure's paravisor takes the chip's report at
  boot and keeps it in the vTPM (NV index `0x01400001`, the HCL report). Its
  `REPORT_DATA` is not a caller's nonce: it names the vTPM's attestation key. A
  challenge has to be bound through that key.
- The GPU is a second root of trust, with NVIDIA's certificates, manifests and
  attestation service (NRAS).

## Decision

### One Evidence, three signatures

`tee.provider: "azure-cgpu"` answers a nonce with one envelope,
`vault-genome/azure-cgpu-evidence/v1`:

| Part | What it is |
| --- | --- |
| the HCL report | the SEV-SNP report, signed by the chip's VCEK, and the runtime data it hashes |
| a TPM quote | by the attestation key the report names, over the PCRs of `tee.vtpm_quote_pcrs` (0 to 14 by default), with `SHA-256(nonce)` in `extraData` |
| NVIDIA's tokens | for the same `SHA-256(nonce)`, which the guest gets with its `tee.gpu_attest_command` |
| the GPU's evidence | the GPU's own report and certificate chain, for ADR 0021 |

The measurement is the chip's launch measurement, 48 bytes. It covers Azure's
paravisor and firmware and says nothing of the operating system, so a peer or a
registry entry has to pin the boot as well: `pcr_digests`. Without it the
configuration is refused.

### The verifier, in the order it checks

1. The envelope's schema and the HCL report's layout; and that `REPORT_DATA` is
   the SHA-256 of the runtime data, without which the report vouches for no key.
2. The SEV-SNP report to AMD, for the chip's own product line (Genoa here): the
   VCEK, the operator's chain to a root in the binary (ADR 0024,
   [vendor trust anchors pinned in the binary](0024-vendor-trust-anchors-pinned-in-the-binary.md)),
   the signature, no DEBUG, VMPL 0, the TCB floor and the policy of ADR 0033
   ([the attack record in the verifier's policy](0033-the-attack-record-in-the-policy.md)).
3. The attestation key from the runtime data, the quote's layout and its
   signature under that key, `extraData`, and the quote's PCR digest against
   `pcr_digests`.
4. The GPU. NVIDIA's overall token and every GPU's token verify (ES384) under
   NVIDIA's key set, inside their validity, for this nonce. For each GPU: the
   measurements match, the manifests of driver and VBIOS are signed, secure boot
   is on, debug is off, and the model and versions are in the operator's lists
   where given. `gpu_policy.evaluation` adds the verifier's own evaluation, or
   rests the verdict on it alone (ADR 0021).
5. The launch measurement, against the pin.

A refusal names its step. An operator may relax `allow_secure_boot_off`,
`allow_debug` and `allow_unsigned_rim`. NVIDIA's key set is kept in
`nras_cache_dir`; with no network and no cache the verifier refuses.

### Sealing

The guest has no key of the chip's to seal with. Its vTPM seals the escrow key
and the key files to the boot (ADR 0022).

## Consequences

- Under the default policy NVIDIA's word is taken for the GPU's evaluation and
  for nothing else. ADR 0021 takes it back into the verifier.
- Two services are on the path when Evidence is verified, both cached: AMD KDS
  and NVIDIA's key set. NRAS is on the path when it is produced: a guest that
  cannot reach it cannot attest.
- A digest of the PCRs names one boot. PCR 10 grows while files are read
  wherever IMA runs, so the operator has the boot quoted and sealed to without it
  (`tee.vtpm_quote_pcrs`, `tee.vtpm_seal_pcrs`), and the pin holds across a
  restart.
- The producer runs tpm2-tools and NVIDIA's package as commands. The verifier
  needs neither.
- Evidence holds no secret.
- Measured on an NCC H100 v5: a 7B model restored for a gate job
  ([C17](../../VERIFIABLE-CLAIMS.md#c17)), and the standby of a failover
  ([C18](../../VERIFIABLE-CLAIMS.md#c18)).
