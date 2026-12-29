# ADR 0018 — Intel TDX on the Return Path

**Status:** Accepted, 2026-09-16. Amended by ADR 0022
([the escrow key sealed to the vTPM](0022-the-escrow-key-sealed-to-the-vtpm.md)):
a TDX host seals. Extended by ADR 0025
([any hardware](0025-any-hardware-rats-roles-not-cloud-adapters.md)): the
Evidence on the wire, and an appraisal by a Verifier outside.

## Context

An Intel TDX Trust Domain attests with a quote. Its structure, its signing chain
and its notion of a measurement are not those of an AMD SEV-SNP report. To be a
worker, an authority or a destination of a key, a TDX machine needs a producer
that asks for quotes and a verifier that holds them to Intel's root and to
Intel's word on the platform.

## Decision

### The measurement: MRTD and the four RTMRs together

TDX measures a guest in five registers: MRTD, the virtual firmware it starts
from, and RTMR0 to RTMR3, extended at boot with the firmware's configuration,
the kernel, the initrd and the command line. The measurement is the SHA-384 of
`MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 ‖ RTMR3`: 48 bytes that name the firmware and the
whole boot. `sagvd identity` and `acp-compute identity` print the five registers
beside it, so an operator can compute it again.

### The producer

`tee.provider: "gcp-tdx"` asks configfs-tsm (`tdx_guest`, Linux 6.7 or later)
for a quote with `SHA-256(nonce) ‖ 32 zero bytes` in REPORTDATA. It reads the
registers from its first quote and refuses to serve one in which they differ.

### The verifier, in the order it checks

1. The quote's layout: version 4, an ECDSA-P256 attestation key, TEE type TDX, a
   PCK certificate chain.
2. That chain, to the Intel SGX Root CA pinned in the binary.
3. The attestation key's signature over the header and the TD report, the PCK
   leaf's signature over the QE report, and that the QE report names the
   attestation key.
4. The PCK certificate's SGX extension: the platform's family (FMSPC), the PCE
   ID, the CPU SVNs and the PCE SVN.
5. Intel's TCB info for that family and the QE identity, from Intel PCS or
   `pcs_url`. Each document's signature is checked under a chain to the pinned
   root before a byte of it is read, and one past its `nextUpdate` is not used.
6. The platform, the TDX module and the Quoting Enclave, each held to the levels
   Intel rated.
7. The three statuses: each has to be an accepted one.
8. The guest's attributes: one that allows DEBUG is refused, because the host
   can read its memory.
9. REPORTDATA binds the challenger's nonce.
10. The measurement is a pinned one.

A refusal names its step.

### The settings of a TDX peer

A peer of the Return Path (`tee.peer`) and an entry of the cross-cloud verifier
registry take the same three fields beside the measurement:

| Field | Meaning |
| --- | --- |
| `pcs_url` | a mirror of Intel PCS, or a PCCS; by default `https://api.trustedservices.intel.com` |
| `pcs_cache_dir` | keeps Intel's two documents between runs; each is checked on every use like a fresh one |
| `acceptable_tcb_statuses` | the statuses that are accepted, `UpToDate` alone by default. A list takes the default's place: it names `UpToDate` too, and may name `SWHardeningNeeded`, `ConfigurationNeeded` and `ConfigurationAndSWHardeningNeeded` |

`OutOfDate`, `OutOfDateConfigurationNeeded` and `Revoked` are never accepted: a
configuration that lists one is refused at start. So is a TDX pin with AMD's
fields, or an AMD pin with Intel's.

### Sealing

TDX gives a guest no sealing key of its own. The guest's vTPM seals the escrow
key and the daemons' key files to the boot it measured (ADR 0022).

## Consequences

- A kernel or initrd update changes the measurement. The pin is taken again from
  `identity` after every change of the image.
- Intel is on the path when a quote is verified. With no usable document in the
  cache and no answer from Intel, the verifier refuses.
- The root of trust is in the binary. Another root is another build, not a field
  in a file (ADR 0024,
  [vendor trust anchors pinned in the binary](0024-vendor-trust-anchors-pinned-in-the-binary.md)).
- Measured on hardware: both ends of the Return Path
  ([C15](../../VERIFIABLE-CLAIMS.md#c15)), a failover to a TDX standby
  ([C21](../../VERIFIABLE-CLAIMS.md#c21)), and an authority that runs on TDX
  ([C23](../../VERIFIABLE-CLAIMS.md#c23)). The tests run against captured
  quotes, offline.
