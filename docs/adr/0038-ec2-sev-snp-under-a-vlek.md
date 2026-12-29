# ADR 0038 — EC2 on AMD SEV-SNP under a VLEK

**Status:** Accepted, 2026-10-29. Extends ADR 0025 ([any
hardware](0025-any-hardware-rats-roles-not-cloud-adapters.md)) and ADR 0033 ([the
attack record](0033-the-attack-record-in-the-policy.md)).

## Context

Amazon EC2 runs AMD SEV-SNP on `m6a`, `c6a` and `r6a` instances (AMD Milan) in US
East (Ohio) and Europe (Ireland). Its evidence differs from that of a Compute Engine
machine:

| | Compute Engine (`gcp-sev-snp`) | EC2 |
| --- | --- | --- |
| What signs the report | the chip's own key, a VCEK | a VLEK, a key AMD issues to the provider for a product line and a TCB (FLAGS.SIGNING_KEY is 1) |
| CHIP_ID | names the chip | is all zero |
| Where the signer's certificate is | at AMD's Key Distribution Service (KDS), by CHIP_ID and TCB | on the host, in the certificate table beside the report; KDS serves only the chain above it |
| The key the firmware derives for a guest | the chip's | the fleet's: the same on three hosts in two zones, across a reboot and two stop/starts |

On both, the launch measurement is the cloud's firmware, and the operating system is
not in it.

## Decision

1. **A family of its own: `aws-sev-snp`.** The evidence is a JSON envelope (schema
   `vault-genome/aws-sev-snp/v1`, media type
   `application/vnd.vault-genome.aws-sev-snp-evidence`) with the 1184-byte report and
   the VLEK in DER. The certificate travels with the report on every path, so no
   verifier has to ask anyone for it. A report alone is refused by name.

2. **The producer refuses a host that is not this family.** On its first report it
   requires SIGNING_KEY = 1 and a VLEK in the certificate table, and it holds that
   VLEK to the report. A host whose reports a VCEK signs is told to run as
   `gcp-sev-snp`. `auto` tells the two apart by the machine's DMI vendor,
   `Amazon EC2`, because the kernel's name for both is `sev_guest`.

3. **The verifier holds the VLEK to the report before it trusts a signature.**

   | What is read | What it must be |
   | --- | --- |
   | subject | `SEV-VLEK` |
   | issuer | `SEV-VLEK-<product>`, for the product the report's CPUID names |
   | `productName` | that product |
   | `hwID` | absent: only a VCEK has one |
   | the SPLs of the bootloader, the TEE, SNP and the microcode | equal to REPORTED_TCB |
   | validity | not before its start, not after its end |
   | CSP_ID | present, and one of `csp_ids` where the policy names any |
   | chain | VLEK ← ASVK ← ARK, the root one this build pins; an ASK does not vouch for a VLEK |

   Then come the report's ECDSA P-384 signature under the VLEK, and everything
   `gcp-sev-snp` holds a report to: the DEBUG bit, the VMPL, the minimum TCB, the
   attack record, the nonce, HOST_DATA and the launch measurement.

4. **The provider is a policy; the chip is not.** `csp_ids`, in `tee.peer` and on a
   registry entry, names the providers whose VLEK may sign the report, as the
   extension spells them: one per AWS region, such as
   `CN=cc-us-east-2.amazonaws.com`. Without it any VLEK that leads to AMD's root is
   accepted, and the record says whose it was. `acpctl provision` writes the pin into
   both configurations and refuses an identity that names no provider.
   `sev_snp.chip_ids` is refused for this family at start. The record carries the
   signer's kind (`signing_key`), the firmware's name for this boot (`report_id_hex`)
   and what the VLEK said (`vlek`).

5. **The chain is the operator's file, fetched for the right signer.** For this peer
   `amd_cert_chain_path` is the ASVK and ARK, which
   `acpctl tee fetch-amd-chain --signer vlek` takes from KDS
   (`/vlek/v1/<product>/cert_chain`) and holds to the pinned roots. The daemons
   refuse a VCEK's chain, `vcek_cache_dir` and `amd_kds_url` for it at start. The
   verifier never speaks to KDS for this family.

6. **The launch measurement is AWS's published firmware, and the pin can be
   computed.** `sev-snp-measure --mode snp --vcpus N --vmm-type ec2` over the UEFI
   binary AWS publishes (<https://github.com/aws/uefi>) gives the value the chip
   reports. `acpctl provision` pins the measurement on first use, and the runbook and
   the kit compute it, so the pin rests on AWS's publication and not on the first
   report alone. The family has no vTPM in this build, so the boot is not pinned.

7. **The sealer is the firmware's derived key, and the record says what it binds.**
   `tee.sealer` `auto` and `tee` give `sev-snp-derived-key`; `tpm2` and `both` are
   refused. A sealed file opens on any EC2 SEV-SNP guest of the same launch
   measurement and guest policy. It therefore survives a move to another host, and it
   is not held to one machine. Its header names the family, so it never opens as a
   `gcp-sev-snp` file, nor one of those here.

8. **A delegated Verifier is refused for this family** (`tee.peer.verifier`): it reads
   the report and not the VLEK beside it.

9. **The differential corpus takes reports signed by a VLEK.** Its manifest has a
   `signer` column, the VLEK is taken from beside the report and never fetched, and
   the chain is kept per product and signer (`chains/Milan-vlek.pem`).

## Consequences

- On EC2 a policy holds the firmware and the provider, and neither a machine nor a
  boot. A deployment that has to pin one of those has the families of Compute Engine
  and Azure ([Known limits](../../KNOWN_ISSUES.md#chips-and-clouds)).
- A policy of custodians is refused when as many of them as its threshold run on
  families whose sealing key is not one machine's ([The authority is a set of
  custodians](0042-the-authority-is-a-set-of-custodians.md)).
- A configuration written by an earlier release has no `csp_ids`.
  [Upgrading](../operator/08_upgrading.md) says where to add it.
- A new release of AWS's UEFI is a new measurement: compute it and add it to the
  policy before the machines move.
- A new TCB is a new VLEK from AWS. The policy pins the provider and not the
  certificate, so nothing changes in it.
- The steps are in [the runbook](../operator/runbooks/real-tee-aws-sev-snp.md).
- Measured: a deployment provisioned, sealed and gated on EC2 with the measurement
  equal to the published UEFI's ([C58](../../VERIFIABLE-CLAIMS.md#c58)), and the same
  from one button, before and after a move to another host
  ([C59](../../VERIFIABLE-CLAIMS.md#c59)).

## Alternatives

- **EC2 as `gcp-sev-snp`.** That verifier fetches the signer's certificate by CHIP_ID,
  and an EC2 report names no chip.
- **NitroTPM beside SEV-SNP.** A vTPM would pin the boot and seal to a host; whether
  one EC2 instance can have both is not established here.
