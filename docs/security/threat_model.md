# Vault Genome — STRIDE threat model

| Last updated | 2026-10-28 (last review 2026-10-14: [record](review-2026-10.md)) |
|--------------|------------|
| Owner        | The maintainers (`GOVERNANCE.md`) |
| Audience     | Enterprise security teams, regulators, auditors |
| Methodology  | STRIDE per platform + Vault Genome control plane (Microsoft 2002) |
| Shipped backends | `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `gcp-tdx`, `azure-sev-snp`, `azure-cgpu`; `aws-nitro` as a key-release destination; `simulated` for tests only. Azure SGX and Intel SGX bare metal are measurement kits (`scripts/hardware-test/`), not shipped verifiers (`VERIFIABLE-CLAIMS.md`); `azure-sev-snp` is the `azure-cgpu` section without its GPU rows |

This document is the formal threat model for Vault Genome. Each
section identifies:

1. **Trust boundaries** for the platform under analysis.
2. **Assets** that cross those boundaries.
3. **Threats** per STRIDE category (Spoofing, Tampering, Repudiation,
   Information disclosure, Denial of service, Elevation of privilege).
4. **Mitigations** mapped to specific Vault Genome controls
   (`VG-NNN` from [`compliance/controls.md`](../compliance/controls.md))
   or to the underlying TEE primitive.

## Table of contents

- [Vault Genome control plane](#vault-genome-control-plane)
- [AWS Nitro Enclaves (aws-nitro)](#aws-nitro-enclaves-aws-nitro)
- [Azure Confidential Computing — SGX (azure-sgx)](#azure-confidential-computing--sgx-azure-sgx)
- [GCP Confidential VMs — SEV-SNP (gcp-sev-snp, gcp-sev-snp-vtpm)](#gcp-confidential-vms--sev-snp-gcp-sev-snp-gcp-sev-snp-vtpm-with-the-boot-chain)
- [AWS EC2 — SEV-SNP under a VLEK (aws-sev-snp)](#aws-ec2--sev-snp-under-a-vlek-aws-sev-snp)
- [Intel SGX bare metal (intel-sgx-dcap)](#intel-sgx-bare-metal-intel-sgx-dcap)
- [GCP Confidential VMs — Intel TDX (gcp-tdx)](#gcp-confidential-vms--intel-tdx-gcp-tdx)
- [Azure confidential GPU VM (azure-cgpu, azure-sev-snp)](#azure-confidential-gpu-vm--sev-snp-vtpm-and-an-h100-azure-cgpu)
- [Simulated backend (simulated)](#simulated-backend-simulated)
- [Cross-platform residual risks](#cross-platform-residual-risks)

---

## Vault Genome control plane

This section covers threats above the TEE layer — the orchestrator,
audit log, validation pipeline, and operator-facing surfaces.

### Trust boundaries

```
              ┌─────────────────────────────────────────┐
              │ Operator console (acpctl, REST API)     │
              ├─────────────────────────────────────────┤  ← TLS + ACL
              │ sagvd authority daemon                  │
              │  ├── job queue                          │
              │  ├── HTTP API server                    │
              │  ├── return-path listener (4-frame)     │  ← TEE attestation
              │  ├── validation pipeline                │
              │  ├── audit log (bbolt, append-only)     │
              │  └── keystore (in-memory, sealed at rest)│
              ├─────────────────────────────────────────┤  ← TEE measurement
              │ acp-compute worker (in TEE)              │
              └─────────────────────────────────────────┘
```

Assets crossing each boundary: session secrets, model weights, audit
event chain, attestation evidence, sealed material.

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker presents a forged worker certificate to sagvd | mutual TLS via worker registry (VG-002, VG-014); attestation in handshake (VG-002, VG-008); MRENCLAVE / PCR0 / launch-MEASUREMENT pinning (per platform) |
| **S** Spoofing | Attacker spoofs an operator API call | mTLS + bearer token on `/v1/jobs` (VG-014); rate-limited + audit-logged (VG-004) |
| **T** Tampering | Attacker modifies audit log entries | append-only bbolt with hash chain (VG-004); doctrine invariant `TestInvariant_07` blocks any non-allowlisted write sink (VG-005) |
| **T** Tampering | Attacker tampers with sealed key material | AAD-bound sealing with hardware-rooted key (VG-003); unseal authentication failure raises Integrity error (handled by `internal/vault/incident/`) |
| **T** Tampering | Attacker modifies validation result on the wire | every validation verdict signed by validator's signing key (VG-019); receiver verifies via `recvvalidator` — doctrine invariant `TestInvariant_06` |
| **R** Repudiation | Operator denies submitting a job they actually submitted | every API call recorded in append-only log with operator identity (VG-004); commit timestamp and request hash bound into hash chain |
| **R** Repudiation | Worker denies producing a candidate output they actually produced | candidate output frame is signed by worker's TEE-bound signing key (VG-002); signature pinned to worker's MRENCLAVE / PCR0 |
| **I** Information disclosure | Operator-side secrets leak via logs | structured `slog.Logger` with `LogValuer` redaction on key material (`internal/vault/keys/`); doctrine invariant `TestInvariant_07b` blocks `os` / `net` / `log` imports inside `vault/disclosure` |
| **I** Information disclosure | Genome plaintext leaks through a non-vault sink | doctrine invariant `TestInvariant_07_NoRawExport` rejects any `os.WriteFile` / `os.OpenFile` / `io.Copy` outside allowlisted paths (VG-005) |
| **I** Information disclosure | Side-channel from sagvd memory (cold-boot, swap) | TEE-protected memory (per platform); systemd hardening `MemoryDenyWriteExecute=true`, `LockPersonality=true` (VG-014); zeroization on `Daemon.Zeroize()` shutdown |
| **D** DoS | Attacker floods `/v1/jobs` to exhaust queue | bounded `JobQueue` capacity + 429 response when full; rate limit at the ingress (operator's responsibility per BAA) |
| **D** DoS | Attacker submits jobs designed to make validation hang | per-stage timeouts in `internal/validation/operational`; circuit breakers in `internal/validation/service` |
| **D** DoS | Attacker forces sagvd to allocate large attestation buffers | `tee.NonceMinBytes` enforces lower bound; per-adapter upper bound on `Evidence` size in `Verify` (e.g., AWS Nitro 64 KiB cap) |
| **E** Elevation of privilege | Worker compromises sagvd by exploiting a return-path deserialisation bug | every protobuf field validated by `recvvalidator` before use (VG-010); doctrine invariant `TestInvariant_06_NoBypassOfReturnValidator` |
| **E** Elevation of privilege | Operator gains worker-level capability | one-way trust: sagvd can issue jobs to workers but cannot execute their code; workers attest into sagvd, not the other way round |

---

### Since 2026-05-06

Decisions that moved the control plane's boundary, each with its record:

| Change | Boundary it touches | Record |
|--------|---------------------|--------|
| Every Return Path decision is on an append-only record before it takes effect; a log that cannot take an event stops the decision | authority ↔ worker; the audit chain | [ADR 0014](../adr/0014-return-path-on-the-record-and-on-hardware.md) |
| The sentinel and policy-driven failover: one policy serial authorises at most one move, the operator's stop list overrides any policy, the primary's word is bounded by the chip's report | authority ↔ standby; the operator | [ADR 0012](../adr/0012-sentinel-and-policy-driven-failover.md), [0017](../adr/0017-limits-on-the-primarys-word.md) |
| The escrow key sealed to the release host's TEE, or to the vTPM where the TEE gives no sealing key | authority ↔ its storage | [ADR 0016](../adr/0016-escrow-key-sealed-to-the-release-host.md), [0022](../adr/0022-the-escrow-key-sealed-to-the-vtpm.md) |
| Every daemon key file sealed to the host, the key's name in the AEAD's associated data | authority and worker ↔ their storage | [ADR 0023](../adr/0023-the-daemons-key-files-sealed-to-the-host.md) |
| Refusals are recorded, with the peer, the phase and the reason | every boundary | [ADR 0010](../adr/0010-operator-stop-and-recorded-refusals.md) |
| The worker restores the genome and computes through the integer door; the gate's verdict is signed | worker ↔ authority | [ADR 0013](../adr/0013-worker-restores-the-genome.md), [0020](../adr/0020-the-integer-door-for-the-lora-worker.md), [0008](../adr/0008-equivalence-gate.md) |

---

## AWS Nitro Enclaves (`aws-nitro`)

A key-release destination ([ADR 0035](../adr/0035-the-aws-nitro-verifier-from-the-specification.md),
[0036](../adr/0036-the-nitro-enclave-as-a-key-release-destination.md); proven
across clouds, VERIFIABLE-CLAIMS C50, C51, C52): `acp-bootstrap` runs in a
production-mode enclave and receives a genome key from a source `sagvd`
that verified the enclave's attestation document against its policy.
`sagvd` and `acp-compute` do not run in an enclave.

### Trust boundaries

```
┌──────────────────────────────────────────────────────────────┐
│ AWS account                                                  │
│  ┌──────────────────────────────────────────────────────────┐│
│  │ Parent EC2 instance                                      ││  ← untrusted: forwards bytes, holds the role's credentials
│  │  ├── TCP ↔ vsock forwarder to acp-bootstrap's API        ││  ← carries TLS; sees ciphertext
│  │  ├── vsock proxy to AWS KMS                              ││  ← carries TLS; sees ciphertext
│  │  └── ┌──────────────────────────────────────────────────┐││
│  │      │ Nitro Enclave (production mode)                  │││  ← PCR0 = SHA-384 of the image, pinned by the source
│  │      │  ├── /dev/nsm: attestation documents             │││  ← signed under the AWS Nitro Enclaves Root CA G1
│  │      │  ├── acp-bootstrap: TLS ends here (AF_VSOCK)     │││
│  │      │  └── TLS key, bearer token: released by KMS      │││
│  │      │      to this image only (aws-kms-attested)       │││
│  │      └──────────────────────────────────────────────────┘││
│  └──────────────────────────────────────────────────────────┘│
│ AWS KMS: Decrypt only for a document whose image the key     │
│ policy names (kms:RecipientAttestation:ImageSha384)          │
└──────────────────────────────────────────────────────────────┘
  Source: sagvd on another TEE — verifies the document, releases
  the key, confirms the restore from the enclave's receipt
```

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Something other than a Nitro enclave presents a document | the document is a COSE_Sign1 envelope whose protected header names ES384 and no `crit` parameter; its signing certificate chains, at the verifier's clock and without revocation as AWS specifies, to the AWS Nitro Enclaves Root CA G1 pinned in the binary (`aws_nitro_roots.go`), and `cabundle[0]` must be that root (`verifyNitroCertChain`); the ECDSA P-384 signature is checked over the Sig_structure (`verifyCOSESignature`) |
| **S** Spoofing | A debug-mode enclave of the same image | refused by its all-zero PCR0 (`isDebugAttestation`); pins on PCR3 and PCR4 cannot stand in for PCR0, because a debug-mode enclave keeps its parent's (ADR 0036, decision 5; C51) |
| **S** Spoofing | A captured document replayed | the challenge is mandatory: a document without the challenger's nonce, or with another, is refused (`nonceMatches`); the document's timestamp must lie within the skew of the verifier's clock (five minutes by default, `nitro.max_clock_skew_seconds`) |
| **T** Tampering | Bytes crafted to attack the parser | the CBOR and COSE codec is written in the tree from AWS's specification and RFC 9052 (`aws_nitro_cbor.go`, `aws_nitro_cose.go`): the document's subset only, at most 64 KiB, nesting 8 and 4096 items, a closed set of fields; anything else is a refusal before a signature is checked (ADR 0035) |
| **T** Tampering | The enclave image rebuilt with other code | PCR0 is the measurement: the source's registry entry and allow-list name it (`expected_measurement_hex`), and the policy may pin PCR1, 2, 3, 4 and 8 besides (`nitro.pcrs`, `AWSNitroPolicyConfig`); a pin narrows what PCR0 admits and never replaces it |
| **T** Tampering | The parent swaps the genome bundle on its way in | the bundle travels sealed, the key comes only from the release, and the enclave's receipt names the bundle's digest, which the source holds to its own (ADR 0011; ADR 0036, decision 3) |
| **T** Tampering | The KMS key policy is loosened | the condition `kms:RecipientAttestation:ImageSha384` binds Decrypt to the image; the data key's encryption context names the image and the secret, so a file sealed for one image or one secret does not open as another (`aws_nitro_sealer.go`); the policy is the account owner's, and CloudTrail records every call (C51) |
| **R** Repudiation | A release or a restore is denied | `sagvd` writes what it read of the document — the PCRs, the module id, the timestamp (`AttestationDetail.nitro`) — on the admission and release records before the release takes effect; the restore receipt is signed in the enclave with the NSM and verified by `sagvd crosscloud-confirm` against the release (C52) |
| **I** Information disclosure | The parent reads the enclave's traffic | TLS terminates inside the enclave for its API and for KMS; the parent's forwarder and proxy carry ciphertext (ADR 0036, decision 2; `internal/shared/vsock`, `internal/shared/awskms`) |
| **I** Information disclosure | The parent reads the enclave's memory | the Nitro hypervisor isolates the enclave's memory; accepted as AWS's design (residual) |
| **I** Information disclosure | The enclave's secrets at rest | the enclave has no disk: the TLS server key and the bearer token come in as sealed files — AES-256-GCM under a KMS data key — and open only in the enclave, through KMS Decrypt with the enclave's own document as the recipient; KMS answers in CMS that only the enclave's ephemeral key opens (`aws_nitro_sealer.go`, `internal/shared/cms`; C50, C51) |
| **I** Information disclosure | Side channels | accepted residual risk (cross-platform table) |
| **D** DoS | The parent stops forwarding, or KMS or the NSM does not answer | the enclave cannot be reached or cannot open its secrets, and receives no key: a refusal, not a pass; the producer attests itself at start — a document over a random nonce, verified whole by the shipping verifier — and stops before it serves when the device answers wrongly (ADR 0036, decision 1) |
| **E** Elevation of privilege | The parent's role credentials used against KMS | the enclave signs its KMS requests (Signature Version 4, `internal/shared/awssigv4`) with credentials the parent holds anyway; the key policy protects: Decrypt answers only for a recipient document whose image it names, and sealing (`kms:GenerateDataKey`) is the operator's role's, not the instance's (ADR 0036, decision 4; C51) |
| **E** Elevation of privilege | The hypervisor or the Nitro firmware compromised | the platform's: its version is not in the document and is not held (C52 scope); trusted with the AWS root |

### Trust assumptions specific to AWS Nitro

- **Trusted**: the Nitro hypervisor and the NSM, the AWS Nitro Enclaves
  Root CA G1 (pinned), AWS KMS's evaluation of the key policy.
- **Untrusted**: the parent EC2 instance — its operating system, its
  forwarder and proxy, the credentials of its role.
- **Not held**: the hypervisor's version; an older sealed file of the
  same secret for the same image, which the parent can hand the enclave
  (ADR 0036, part three; C51, C52 scope).

---

## Azure Confidential Computing — SGX (`azure-sgx`)

> **Kit, not product.** The tree ships no verifier for this backend
> (`VERIFIABLE-CLAIMS.md`, "What we do not claim"); the section states the
> boundary and the properties a verifier would have to establish, and is
> what the measurement kit under `scripts/hardware-test/azure-sgx` is checked
> against.

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker forges an SGX quote | quote signed by platform's PCK chained to Intel SGX Root CA; verified locally (DCAP) or via MAA JWT signed by Microsoft (MAA mode) |
| **S** Spoofing | MAA endpoint impersonation | TLS to `*.attest.azure.net` with HSTS; JWT verification against MAA's published JWKS pinned in config |
| **T** Tampering | Attacker rebuilds enclave with malicious code | MRENCLAVE changes; verifier's `AcceptableMRENCLAVES` set rejects unpinned values; `MRSIGNER` enforced if non-empty |
| **T** Tampering | Attacker swaps Quoting Enclave (QE) for malicious one | QE identity verified as part of DCAP collateral; PCCS-served collateral pinned to Intel-published QE identities |
| **R** Repudiation | Workers in different DCsv2 regions claim the same identity | MRENCLAVE alone is insufficient — Vault Genome combines MRENCLAVE with Microsoft-issued attestation token's `x-ms-policy-hash` claim |
| **I** Information disclosure | Side-channel against SGX (Spectre, Foreshadow, MDS, Plundervolt) | Intel publishes microcode + ISVSVN updates; verifier's `MinISVSVN` floor rejects revoked enclave versions; operators must update the floor on each Intel TCB Recovery Event |
| **I** Information disclosure | Operator-side memory dump of the worker process leaks SGX-derived keys | impossible — SGX sealing key is in protected memory; the only externally-visible bytes are sealed ciphertext |
| **D** DoS | MAA endpoint unavailable | DCAP fallback mode (offline verification) supported; verifier mode set per-deployment via `AzureSGXVerifierConfig.Mode` |
| **D** DoS | PCCS unavailable in DCAP mode | operator's responsibility to mirror collateral; refresh interval `CollateralRefreshInterval` tuneable; cached collateral usable until expiry |
| **E** Elevation of privilege | Attacker leverages a known SGX TCB vulnerability | enforce minimum TCB via `MinISVSVN`; revocation visible through MAA `x-ms-tcb-status` claim; verifier rejects "OutOfDate" or "Revoked" status |

---

## GCP Confidential VMs — SEV-SNP (`gcp-sev-snp`; `gcp-sev-snp-vtpm` with the boot chain)

On Compute Engine the chip's launch MEASUREMENT is Google's UEFI — Google
precomputes it per vCPU count and signs it in its launch endorsement — and the
operating system is read from the disk after launch, so the boot after the
firmware is not in it. `gcp-sev-snp-vtpm` (ADR 0037) holds that boot too: the
vTPM's quote of GRUB, the kernel, its command line and initrd, by an
attestation key Google certifies for the instance and the chip's report names.
Trusted: AMD (the chip, its firmware at the attack record's floors) and Google
(its UEFI, which the chip measures; under `gcp-sev-snp-vtpm`, its vTPM, which
measures the boot and is software outside the TEE).

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker forges a SEV-SNP report | report signed by VCEK (per-CPU AMD-issued cert); VCEK chains to AMD Root CA (ARK); `verifyAMDChain` checks against pinned `AMDRootPEM` |
| **S** Spoofing | Attacker presents a stale report | `REPORT_DATA[:32] = SHA-256(nonce)` binds report to challenger nonce; verifier checks `nonceMatchesReportDataSEV` |
| **T** Tampering | Attacker rebuilds VM image with malicious code | `gcp-sev-snp-vtpm`: the boot the vTPM measured — GRUB, the kernel, its command line and initrd in PCRs 8–9 — must be one the policy names (`pcr_digests`, required), and the key files are sealed to the chip and to that boot (`tee.sealer` both), so another kernel gets no key and opens no file on the same chip (C53). The launch MEASUREMENT (SHA-384 of the guest pages at launch, `AcceptableMeasurements`) holds the firmware: Google's UEFI under `gcp-sev-snp`, the same whatever the disk holds; HOST_DATA pinning available for hypervisor-set context |
| **S** Spoofing | Another instance's vTPM quote presented beside this chip's report | `REPORT_DATA[32:] = SHA-256` of the attestation key that signs the quote; the key's certificate chains to Google's pinned EK/AK root and names the instance, its project (`gce_project_ids`) and that it is production |
| **T** Tampering | The vTPM's boot measurement is forged | the vTPM is Google's: it is trusted for the boot as Google is for the firmware the chip measures; against everyone else, its quotes carry the challenger's nonce and are signed by the key Google certified |
| **T** Tampering | Attacker swaps the VCEK for an attacker-controlled one | the certificate must chain to AMD's pinned root through an intermediate AMD has not revoked, and be the report's own: its hardware id is the report's CHIP_ID, its SPLs the REPORTED_TCB, its validity holds at the verifier's clock (`checkVCEK`; ADR 0024, amendment) |
| **R** Repudiation | Two VMs with same image claim different chip IDs | CHIP_ID is unique per AMD CPU + VM instance UUID; sagvd records CHIP_ID + REPORT_ID per session on the signed, hash-chained audit log (VG-004), kept in closed segments the daemon never deletes (VG-021); where the archives are copied and for how long is the deployer's |
| **I** Information disclosure | Hypervisor reads guest memory | SEV-SNP hardware encrypts guest memory under per-VM key derived from chip; HV cannot decrypt |
| **I** Information disclosure | Side-channel via shared L3 cache between guests | AMD publishes SEV-SNP security model; we accept "AMD is honest" trust assumption; for stricter isolation deploy on Intel SGX bare metal with PRMRR or AWS Nitro with dedicated CPU |
| **D** DoS | AMD KDS unavailable when fetching VCEK | per-CHIP_ID + per-TCB cache (`vcekCache`), which keeps a certificate once a report has verified under it, so forged reports fill nothing; GCP mirrors KDS at `confidentialcomputing.googleapis.com`; air-gapped operators can pre-populate the cache via `--amd-kds-url` override |
| **D** DoS | Attacker triggers CPU PRECONDITIONS via flood of report requests | `/dev/sev-guest` rate-limited at kernel level; per-Quote producer mutex serialises calls |
| **E** Elevation of privilege | SEV-SNP TCB rollback to vulnerable firmware | each of AMD's SEV-SNP bulletins is held by default against the report's four TCBs, its mitigation vectors and the platform's word (ADR 0033, [the table](../compliance/sev-snp-tcb-floors.md)); an operator raises the floor of a chip's variant with `sev_snp.tcb_floor_by_variant`, or of every chip with `sev_snp.tcb_floor`; a report that shows no fix is refused with an Integrity error that names the bulletins, and so is one that does not say which chip it is of |

---

## AWS EC2 — SEV-SNP under a VLEK (`aws-sev-snp`)

An EC2 instance on AMD SEV-SNP (`m6a`, `c6a`, `r6a`; ADR 0038) runs the same
chip firmware as Compute Engine, held to the same attack record (ADR 0033)
and the same pinned AMD root (ADR 0024), with three differences a reader of
the record must know. The report is signed by a **VLEK** — the key AMD issues
to the provider for a product line and a TCB, loaded on every host of the
fleet — not by the chip's VCEK; the host shows the VLEK beside the report and
the evidence carries it, since no key server serves it. **CHIP_ID is zero:**
the report names the provider (the VLEK's CSP_ID, `CN=cc-<region>.amazonaws.com`),
not a machine; REPORT_ID names the boot. And the firmware's **derived key is
the fleet's**, not a chip's: a sealed file opens on any EC2 SEV-SNP guest of
the same launch measurement and guest policy. The launch measurement is AWS's
published UEFI per vCPU count, computable from the binary; the operating
system is not in it, and this build offers no vTPM on EC2 to pin the boot.
Trusted: AMD (the chip, its firmware at the floors, its issuance of the VLEK
to AWS), and AWS (its UEFI, which the chip measures; its custody of the VLEK;
its fleet, within which a sealed file is portable).

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker forges a report | the report is signed by the VLEK the evidence carries; the VLEK chains VLEK ← ASVK (`SEV-VLEK-<product>`) ← ARK to the pinned root (`realVerifyAMDChainVLEK`); an ASK chain is refused by name |
| **S** Spoofing | A VLEK of another product, TCB or provider beside the report | the VLEK's AMD extensions are held to the report: product name, the four SPLs equal to REPORTED_TCB, no hardware id; its CSP_ID is held to `tee.peer.csp_ids` when set and recorded always; validity checked |
| **S** Spoofing | A VCEK-signed report presented as this family, or the reverse | FLAGS.SIGNING_KEY must be 1 here and 0 under `gcp-sev-snp`; the sealed-file header names the family (`tee: aws-sev-snp`) |
| **T** Tampering | Attacker edits the report | ECDSA P-384 under the VLEK over report[:0x2A0]; the signature block's reserved bytes must be zero, as under the VCEK |
| **R** Repudiation | Two guests claim to be one machine, or one guest denies a session | no machine identity exists (CHIP_ID zero) — the record says so, carrying `signing_key: vlek`, the VLEK's facts and REPORT_ID per boot; the policy names the provider, not a chip (residual: a machine cannot be pinned on EC2) |
| **I** Information disclosure | Hypervisor reads guest memory | SEV-SNP encrypts guest memory; the host is outside the trust boundary, as on GCP |
| **I** Information disclosure | A sealed key file taken to another EC2 host | opens there when the launch measurement and guest policy match — the derived key is the fleet's; the file does not leave the fleet (residual, on the record and in KNOWN_ISSUES 19); an operator who needs host binding runs GCP or Azure |
| **D** DoS | AMD KDS unavailable | not consulted at verification: the VLEK travels with the report; the ASVK+ARK chain is the operator's file, fetched once |
| **E** Elevation of privilege | TCB rollback to vulnerable firmware | the attack record's floors per variant (ADR 0033), the mitigation vector, ALIAS_CHECK_COMPLETE, `MinReportedTCB` — as under `gcp-sev-snp`; a new TCB is a new VLEK from AWS |
| **E** Elevation of privilege | A guest with DEBUG, or at another VMPL | refused as under `gcp-sev-snp` |

## Intel SGX bare metal (`intel-sgx-dcap`)

> **Kit, not product.** The tree ships no verifier for this backend
> (`VERIFIABLE-CLAIMS.md`, "What we do not claim"); the section states the
> boundary and the properties a verifier would have to establish, and is
> what a measurement kit for this backend would be checked against. The tree
> has none yet; `scripts/hardware-test/azure-sgx` measures SGX on Azure.

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | Attacker presents a quote from a non-attested SGX system | DCAP local verification chains to Intel SGX Root CA (`IntelRootPEM`); failed chain validation returns Integrity error |
| **S** Spoofing | Attacker uses an unsigned enclave | MRSIGNER pinning rejects unblessed signers; `AcceptableMRSIGNERS` is the operator's policy |
| **T** Tampering | Operator with physical access reads SGX-sealed data | hardware-defended; even with physical access the sealing key is bound to the chip's fuses and PRMRR. Defence-in-depth: wrap the SGX-sealed blob with HSM key (`hsmWrap` / `IntelSGXSealer.hsmSlot`) |
| **T** Tampering | PCCS serves stale collateral | `CollateralRefreshInterval` enforces freshness; operators must mirror Intel's published TCB info + QE identity + PCK CRL on schedule |
| **R** Repudiation | Operator denies an enclave produced a particular output | quote includes ISVPRODID + ISVSVN + REPORT_DATA; sagvd's audit log records every release with the verified MRENCLAVE |
| **I** Information disclosure | Side-channel attacks (Foreshadow, RIDL, ZombieLoad, MDS, Plundervolt) | enforce minimum TCB via `MinISVSVN`; operators required to disable SMT for high-risk deployments (banking config); HSM-wrap defence-in-depth |
| **I** Information disclosure | Cold-boot attack on RAM | SGX integrity tree validates RAM contents on each access; PRMRR-protected pages encrypted with chip-resident key |
| **D** DoS | PCCS down → no fresh collateral | operator runs PCCS locally (sovereign deployment requirement); cached collateral usable until configured expiry |
| **D** DoS | SGX driver wedge under high load | per-Producer mutex serialises ECALLs; daemon health probe surfaces stuck Quote calls (operator alerts via Prometheus `vg_tee_attestation_total{result="error"}`) |
| **E** Elevation of privilege | Privileged OS user calls into the enclave with crafted parameters | enclave EDL declares parameter directions explicitly (`[in]`, `[out]`, `[user_check]`); no `[user_check]` in our enclave; ECALL signature verified by SGX SDK |

### Trust assumptions specific to Intel SGX bare metal

- **Trusted**: Intel SGX hardware, Intel SGX Root CA, operator's
  PCCS server, operator's HSM (if HSM-wrap enabled).
- **Untrusted**: BIOS / firmware (verified at boot via TXT/measured
  boot, deployment responsibility), OS kernel (relative to the
  enclave's running code).
- **Compromised at deployment time**: an attacker with bare-metal
  physical access who has not yet observed an enclave run can
  potentially extract sealing keys via cold-boot or chip-decap
  attacks — operators with this threat model must combine SGX with
  HSM-wrap (`IntelSGXSealer.hsmSlot`) and physical security controls
  (locked cage, intrusion sensors).

---

## GCP Confidential VMs — Intel TDX (`gcp-tdx`)

Added 2026-10-14 ([ADR 0018](../adr/0018-intel-tdx-on-the-return-path.md),
shipped 2026-09-16; proven on a Trust Domain, VERIFIABLE-CLAIMS C21, C23).

### Trust boundaries

```
┌─────────────────────────────────────────────────────────────┐
│ GCP project                                                  │
│  ┌────────────────────────────────────────────────────────┐ │
│  │ Trust Domain (confidential VM, Intel TDX)               │ │  ← TD memory encrypted; host hypervisor untrusted
│  │  ├── MRTD ‖ RTMR0..3 = the measurement the peer pins    │ │
│  │  ├── configfs-tsm (tdx_guest): quotes for REPORTDATA    │ │  ← quote signed by the host's Quoting Enclave
│  │  ├── vTPM: the escrow key and key files sealed (0022/23)│ │
│  │  └── sagvd / acp-compute / acp-bootstrap                │ │
│  └────────────────────────────────────────────────────────┘ │
│  Intel PCS (or a PCCS mirror): TCB info, QE identity         │  ← signed documents, cached
└─────────────────────────────────────────────────────────────┘
```

Assets crossing the boundaries: the handshake nonce and the quote; the
measurement pin; Intel's TCB and QE documents; the escrow key and the
daemons' key files (sealed, ADR 0022/0023).

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | A machine that is not a Trust Domain presents a quote | the quote (version 4, ECDSA-P256 attestation key) is signed by the host's Quoting Enclave; the attestation key is certified by the platform's PCK certificate, whose chain the verifier checks to the Intel SGX Root CA; the QE report's binding of the attestation key is checked (`gcp_tdx_quote.go`, `TestTDXVerifierRefusesWhatItShould`) |
| **S** Spoofing | A stale or replayed quote | `REPORTDATA = SHA-256(nonce) ‖ 32 zero bytes`, the same binding as SEV-SNP's REPORT_DATA; the verifier checks the nonce of this handshake |
| **T** Tampering | The guest image or boot chain is rebuilt | the measurement is `SHA-384(MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 ‖ RTMR3)`: firmware, configuration, kernel, initrd and command line in one value; the peer pins it (`acceptable_measurements`), and the producer refuses to serve a quote whose registers differ from its first |
| **T** Tampering | Forged or stale TCB info or QE identity from the PCS path | both documents are signed by Intel; signatures are verified before use (`gcp_tdx_pcs.go`, `TestTDXPCSDocumentsAreVerifiedBeforeUse`); a PCCS mirror is reached through, not trusted |
| **R** Repudiation | A peer denies a handshake or a release | the quote's REPORTDATA, the measurement and the verdict are on the Return Path's append-only record before the decision takes effect (ADR 0014) |
| **I** Information disclosure | The host reads the Trust Domain's memory | TDX encrypts TD memory under a per-TD key; the hypervisor is outside the boundary by design |
| **I** Information disclosure | Keys at rest on the guest's disk | no sealing key from TDX itself: the escrow key and every daemon key file are sealed to the vTPM under a policy of the pinned boot (`vtpm_sealer.go`, ADR 0022/0023); another boot or machine does not open them |
| **I** Information disclosure | Side channels not yet public | accepted residual risk (cross-platform table); TCB status floors raise with Intel's advisories |
| **D** DoS | Intel PCS unavailable | TCB and QE documents cached (`pcs_cache_dir`); the operator may run a PCCS mirror; a missing document is a refusal, not a pass |
| **E** Elevation of privilege | A TCB rolled back to a vulnerable level | the TCB status of the quote is evaluated against the documents (`TestTDXTCBEvaluation`); a status below the policy's floor is refused |

---

## Azure confidential GPU VM — SEV-SNP, vTPM and an H100 (`azure-cgpu`)

Added 2026-10-14 ([ADR 0019](../adr/0019-a-confidential-gpu-worker-on-azure.md),
[0021](../adr/0021-the-verifiers-own-evaluation-of-the-gpu.md),
[0022](../adr/0022-the-escrow-key-sealed-to-the-vtpm.md); shipped
2026-09-16; proven on the NCC H100 v5, VERIFIABLE-CLAIMS C17, C18, C20, C26).

### Trust boundaries

```
┌───────────────────────────────────────────────────────────────┐
│ Azure subscription                                             │
│  ┌──────────────────────────────────────────────────────────┐ │
│  │ Confidential VM (AMD SEV-SNP under Azure's paravisor)     │ │  ← guest memory encrypted; host untrusted
│  │  ├── vTPM: HCL report (SNP report issued at boot, VCEK-   │ │
│  │  │        signed, REPORT_DATA = SHA-256(runtime data) that │ │
│  │  │        names the vTPM's attestation key)                │ │  ← paravisor trusted (residual)
│  │  ├── TPM quote by that key over PCRs 0–14, extraData =    │ │
│  │  │        SHA-256(nonce): the handshake's binding          │ │
│  │  ├── NVIDIA H100 in confidential mode: SPDM report signed  │ │  ← a second root of trust
│  │  │        by a per-device key under NVIDIA's device CA     │ │
│  │  ├── operator-installed tools run as processes: NVIDIA's   │ │
│  │  │        local verifier (gpu_attest_command), tpm2-tools  │ │  ← the host's integrity
│  │  └── sagvd / acp-compute / acp-bootstrap                   │ │
│  └──────────────────────────────────────────────────────────┘ │
│  NVIDIA NRAS (verdict tokens), RIM service (reference          │
│  manifests), OCSP (revocation) — reached through, verified      │  ← roots pinned in the binary
│  AMD KDS (VCEK), through Azure                                   │
└───────────────────────────────────────────────────────────────┘
```

Assets crossing the boundaries: the nonce, the three-part evidence
(`vault-genome/azure-cgpu-evidence/v1`: HCL report, TPM quote, NVIDIA
tokens, and the GPU's SPDM report and certificate chain when the policy
asks for them); the pins (launch measurement, the vTPM's PCRs the quote
selects — 0–14 by default, 0–9 and 11–14 where `acpctl provision` wrote
the configuration, IMA's PCR 10 left out since it moves within a boot
(ADR 0037, amendment of 2026-10-28) — the GPU model, driver and VBIOS);
the escrow key and key files sealed to the vTPM under the same PCRs.

### Threat table

| STRIDE | Threat | Mitigation |
|--------|--------|------------|
| **S** Spoofing | A forged SEV-SNP report | the HCL report's SNP report is signed by the chip's VCEK, whose chain is verified to AMD's root (`verifyAMDChain`, as on GCP); the report's REPORT_DATA is the SHA-256 of the runtime data that names the vTPM's attestation key (`azure_cgpu_hcl.go`) |
| **S** Spoofing | A report from boot replayed for a later handshake | the handshake is bound by a TPM quote under the key the report vouches for, over the selected PCRs, with `SHA-256(nonce)` in `extraData` (`azure_cgpu_tpm.go`); the report alone proves nothing about this handshake |
| **S** Spoofing | A forged GPU verdict | NVIDIA's tokens (Entity Attestation Tokens) are verified against NRAS's keys and carry the handshake's nonce (`nvidia_eat.go`); under `gpu_policy.evaluation: both` the verifier also evaluates the GPU's own SPDM report: its signature (ECDSA P-384) under the device certificate, that certificate's chain to the NVIDIA Device Identity CA pinned in the binary, the firmware id in the certificate's DICE extension (`nvidia_gpu_report.go`, `TestGPUReport_ChainToThePinnedNVIDIARootAndFirmwareID`) |
| **T** Tampering | The guest image or boot is changed | the SNP launch measurement (what Azure measures of the paravisor and firmware) is pinned; the vTPM's selected PCRs (the OS and the driver; 0–14 by default, without IMA's PCR 10 where `acpctl provision` configured the host) are pinned as the boot, required in every peer and registry entry (`pcr_digests`; a policy without it is refused, ADR 0037) and in the seal (`tee.vtpm_seal_pcrs`) |
| **T** Tampering | The GPU's driver or VBIOS is swapped | NVIDIA's verdict names driver and VBIOS and the operator may pin them (`gpu_policy`); the verifier's own evaluation checks every runtime measurement against NVIDIA's reference manifests for those versions, the manifests hashed to the service's SHA-256 and signed under the NVIDIA CoRIM root pinned in the binary (`nvidia_rim.go`, `TestRIM_ParsesNVIDIAsManifests`); `both` refuses a report NVIDIA's verdict disagrees with |
| **T** Tampering | A revoked GPU certificate | OCSP for the device chain with a nonce, answers checked for the nonce in the response extensions (`nvidia_ocsp.go`, `gpu_policy.revocation`, ADR 0021 amendment) |
| **R** Repudiation | A host denies what it attested or what the GPU ran | the evaluation of every check is on the audit record with the verdict (`GPUEvaluation`, ADR 0021 amendment; ADR 0014) |
| **I** Information disclosure | The host reads guest or GPU memory | SEV-SNP encrypts the guest; the H100 in confidential mode encrypts its memory and protects transfers (NVIDIA); both accepted as the vendors' word (residual) |
| **I** Information disclosure | Keys at rest on the guest's disk | the escrow key and every daemon key file are sealed to the vTPM under a policy of the pinned boot (ADR 0022/0023); a new boot or image does not open them, and the operator re-provisions through the recovery ceremony |
| **I** Information disclosure | Side channels in the GPU or the chip | accepted residual risk; NVIDIA's verdict and the TCB floors follow the vendors' advisories |
| **D** DoS | NRAS, the RIM service or OCSP unavailable | NRAS and RIM responses cached (`nras_cache_dir`, the RIM cache) with refresh; the policy decides what a missing answer means, and the default is a refusal |
| **E** Elevation of privilege | A compromised paravisor | Azure's paravisor issues the HCL report and holds the vTPM; it is trusted as the chip's intermediary, a residual risk named here because no measurement of ours covers it |
| **E** Elevation of privilege | The operator-installed tools (NVIDIA's local verifier, `tpm2-tools`) replaced on the host | they run as processes, outside the binary and its dependency policy; their integrity is the host's, whose OS is in the pinned PCRs; the GPU's report and NVIDIA's tokens are verified by the daemon, not taken from the tools' word |

---

## Simulated backend (`simulated`)

The simulated backend is **explicitly NOT a TEE**. It exists for
doctrinal demonstration, CI testing, and as a reference for the
contract suite.

| STRIDE | Threat | Status |
|--------|--------|--------|
| All categories | Every TEE protection is simulated only — Ed25519 sig over (measurement, nonce); AES-GCM with measurement-derived sealing key | **NOT MITIGATED** — production deployments MUST NOT use this backend |

The hardware backends are the production path: `gcp-sev-snp` (AMD
SEV-SNP through configfs-tsm; ADR 0009, 0014, 0016), `gcp-tdx` (Intel
TDX; ADR 0018) and `azure-cgpu` (an Azure confidential GPU VM: the chip,
the vTPM and the H100; ADR 0019), each proven on live machines
(VERIFIABLE-CLAIMS C7, C12–C17). The simulated backend is refused unless
the configuration says `tee.insecure_simulation: true`, and is gated by
the daemon's startup `Capability` check + a runtime warning:
`simulated TEE is not for production`.
A future invariant will require a build tag (`+build dangerous_sim`)
to compile a production binary that includes it.

---

## Cross-platform residual risks

These threats apply regardless of which TEE backend is selected. They
are documented here so an enterprise security team can confirm that
their procurement scope accepts them or asks for additional controls.

| # | Residual risk | Why we accept it | Compensating control |
|---|---------------|-------------------|---------------------|
| 1 | Vendor compromise of the TEE silicon (AWS Nitro / Intel SGX / AMD SEV-SNP / Azure SGX) | Root-of-trust transitively requires the silicon vendor to be honest; Vault Genome cannot verify silicon below the attestation root | Multi-cloud deployment lets a customer migrate when a vendor's TCB drops below acceptable; the frozen contract makes migration a config change |
| 2 | Side-channel attacks not yet publicly known | New side-channels are discovered annually (Spectre, Foreshadow, Downfall, …) | Monitor Intel/AMD/AWS TCB advisories; no release goes out on a reading of AMD's bulletins older than 14 days (`make bulletins-fresh`), and between releases an operator raises `sev_snp.tcb_floor_by_variant` or `MinISVSVN` on each event; HSM-wrap option for highest-risk deployments |
| 3 | TEE attestation root rotation during a long session | Root rotations may cause mid-session attestations to fail | acpctl recover (VG-007) re-runs sagvd on fresh attestation; sealed material survives root rotation if the measurement is unchanged |
| 4 | Insider threat at The Capital Index LLC | Founders + future engineers have CI commit access | Doctrinal invariants enforced by tests (VG-013); reproducible builds let buyers verify (VG-011); SLSA L3 provenance for every release; cosign keyless removes the "compromise the signing key" attack class |
| 5 | Supply-chain attack via a Go module update | go.mod allowlist + dep-depth limits; govulncheck + osv-scanner on every PR | Buyer can re-build from source on their own infrastructure and confirm byte equivalence (VG-011) |
| 6 | Quantum cryptanalysis of Ed25519 / ECDSA-P384 / X25519 / AES-256 | NIST PQC standards finalised 2024-2025 (FIPS 203/204/205); NIST IR 8547 deprecates the quantum-vulnerable algorithms after 2030 and disallows them after 2035 | Key encapsulation is already post-quantum-capable: the KEM suites of ADR 0029 include ML-KEM-768 and the MLKEM1024-P384 hybrid, selected by the `fips` or `cnsa` profile and on record on SEV-SNP (C40). Signatures (Ed25519) and the Return Path handshake's key agreement (X25519) are the remaining quantum-vulnerable primitives — the signature suite is ADR 0029's F2b. Migration plan in `business/29_post_quantum_migration.md` (private repo) |

## Maintenance

This threat model is reviewed quarterly by the maintainers, and the
review is a record under `docs/security/` ([October 2026](review-2026-10.md)
is the first). The next scheduled review is **2027-01-14**. A material
change to the threat surface (a new TEE backend, a new listener, a new key
release path, a new cryptographic primitive) triggers a review attached to
the ADR that makes the change, and the ADR is not accepted without it. The
review of 2026-08-06 was not held; the October record says so.
