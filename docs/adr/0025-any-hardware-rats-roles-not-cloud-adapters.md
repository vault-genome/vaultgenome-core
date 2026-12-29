# ADR 0025 — Any hardware: the daemons are RATS roles, not cloud adapters

**Status:** Accepted, 2026-10-15; amended 2026-10-16 (decision 4) and 2026-10-17
(decision 2). Extends ADR 0002
([multi-TEE adapter dispatch by provider](0002-multi-tee-adapter-dispatch.md)).
Extended by ADR 0037
([the boot chain on SEV-SNP without a paravisor](0037-the-boot-chain-on-sev-snp-without-a-paravisor.md))
and ADR 0038
([EC2 on AMD SEV-SNP under a VLEK](0038-ec2-sev-snp-under-a-vlek.md)).

## Context

A customer runs the product on the hardware it has. What differs from one
machine to another is narrower than a cloud: how a guest obtains its evidence,
how the evidence is appraised, and what can seal a secret to the host. Linux 6.7
and later gives AMD SEV-SNP, Intel TDX and Arm CCA guests one interface for
reports, configfs-tsm. The IETF's architecture for remote attestation (RATS, RFC
9334) names the parties by their roles: an Attester gives Evidence, a Verifier
appraises it, a Relying Party acts on the result. Its Conceptual Message Wrapper
(CMW, RFC 9999) names the format of a piece of Evidence, and the EAT Attestation
Result (EAR) carries a verdict in one form for any hardware.

## Decision

Each daemon is an Attester towards its peer and the Relying Party for it. The
Verifier is a role that the daemon plays itself or delegates.

1. **A provider names a family of evidence.** The table in ADR 0002 lists them.
   `sev-snp`, `tdx` and `nitro` are accepted as names for `gcp-sev-snp`,
   `gcp-tdx` and `aws-nitro`; identities, audit records and the wire carry the
   longer ones.
2. **With `tee.provider` set to `auto` the host names its family.**
   `sagvd identity` and `acp-compute identity` print the answer.

   | What the host shows | Family |
   | --- | --- |
   | configfs-tsm, provider `sev_guest` | `gcp-sev-snp`, or `aws-sev-snp` where the firmware names Amazon EC2 |
   | configfs-tsm, provider `tdx_guest` | `gcp-tdx` |
   | configfs-tsm, provider `arm_cca_guest` | none: refused by name |
   | no configfs-tsm, and a vTPM that holds Azure's HCL report | `azure-sev-snp` |

   `azure-cgpu`, `gcp-sev-snp-vtpm` and `aws-nitro` are set by name. So is the
   family of a peer: `auto` is an answer about the daemon's own host.
3. **The Verifier has two implementations**, and `tee.peer.verifier.mode`
   chooses. `builtin`, the default, is the daemon's own: it works offline, with
   the roots in the binary (ADR 0024) and the vendors' collateral from its
   caches. `rats` sends the peer's record to a RATS Verifier over Veraison's
   challenge-response API and judges the EAR that comes back: its signature
   (ES256) under the key on file, its nonce, its status against `accept`
   (`affirming` by default), and the policy and the submodule, where they are
   set. The pin stays here: the daemon reads the measurement from the very
   record it sent. So `rats` serves peers of `gcp-sev-snp`, `gcp-tdx` and
   `simulated`. The EAR stands in `TRUST_EVALUATED`, and without a verdict
   nobody is admitted. The reference values are the Verifier's own: its operator
   puts them there. [The runbook](../operator/runbooks/delegated-verifier.md) has
   the settings.
4. **Evidence names its format on the wire.** Since wire 1.1 of the Return Path
   each evidence field is a CMW record in JSON, whose type names the family:

   | Family | Media type |
   | --- | --- |
   | `gcp-sev-snp`, `gcp-tdx` | `application/vnd.veraison.tsm-report+json`: the kernel's report, the certificates beside it and the provider's name |
   | the others | `application/vnd.vault-genome.` with `gcp-sev-snp-vtpm-evidence`, `aws-sev-snp-evidence`, `azure-sev-snp-evidence`, `azure-cgpu-evidence`, `nitro-attestation-document` or `simulated-evidence` |

   A record of another family than the one that is required, or a report of
   another provider, is refused by name before a verifier runs. A peer of wire
   1.0 is refused at the first frame.
5. **The host seals with what it has**, in this order: the TEE's own key, then a
   TPM 2.0 under the PCR policy of ADR 0022. `tee.sealer` chooses among `auto`
   (the default), `tee`, `tpm2` and `both`; the table in ADR 0016 says what each
   family gets. A sealed key file names its sealer; the escrow key's names the TEE.
6. **Weaker hardware is called weaker.** A server with a TPM and no TEE encrypts
   no memory and proves no running program. No daemon attests from one. What
   each family leaves unproven stands in the
   [known limits](../../KNOWN_ISSUES.md#chips-and-clouds).

## Consequences

- A machine of a listed family runs the released binaries as they are. Another
  family is added by the steps of ADR 0002.
- The interface of ADR 0001 is unchanged: the delegated Verifier is one more
  implementation of `Verifier`, and returns the measurement in the same bytes.
- A delegated Verifier has an availability and a trust of its own. Its key is
  pinned as a vendor's root is, and `builtin` needs no network.
- Measured: a live Veraison on a genuine report
  ([C30](../../VERIFIABLE-CLAIMS.md#c30)), both daemons delegating over mutual
  TLS ([C31](../../VERIFIABLE-CLAIMS.md#c31)), and `azure-sev-snp`
  ([C36](../../VERIFIABLE-CLAIMS.md#c36)).

## Alternatives

- **An adapter for each customer's hardware, written on demand.** Every new
  customer would wait for one.
- **A vendor's attestation service as the only verifier.** It ties a deployment
  to that service and to the Internet.
- **A library operating system that puts the daemons into SGX enclaves.** It is
  a large dependency, and the measurement of the enclave would be that of the
  library system, not of the daemon.
