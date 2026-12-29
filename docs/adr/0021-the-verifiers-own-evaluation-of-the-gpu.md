# ADR 0021 — The verifier's own evaluation of the GPU's report

**Status:** Accepted, 2026-09-16. Amends ADR 0019
([a confidential GPU worker on Azure](0019-a-confidential-gpu-worker-on-azure.md)).

## Context

An H100 signs a report of its firmware and driver. NVIDIA's Remote Attestation
Service (NRAS) evaluates that report against NVIDIA's reference manifests and
signs a verdict. A verifier that reads the verdict alone takes the whole
evaluation on NVIDIA's word. What NVIDIA evaluates is within reach of the
verifier: the report and the certificate chain come from the driver, the roots
are public, and the manifests are served to anyone.

## Decision

1. **The Evidence carries the report.** The guest's attestation command prints,
   beside NRAS's response, what it gave NRAS: the SPDM report and the
   certificate chain of each GPU, `gpu_evidence` in the envelope
   `vault-genome/azure-cgpu-evidence/v1`. Evidence without it is accepted only
   under `nras`.

2. **What the verifier checks**
   ([`nvidia_gpu_report.go`](../../internal/shared/tee/nvidia_gpu_report.go),
   [`nvidia_rim.go`](../../internal/shared/tee/nvidia_rim.go)):

   | Check | It holds when |
   | --- | --- |
   | structure | the report is an SPDM 1.1 GET_MEASUREMENTS request with the signed MEASUREMENTS response, and its 64 blocks and NVIDIA's own data parse; a driver packs that data in one of two forms, and both are read |
   | nonce | the request carries the verifier's challenge |
   | chain | the GPU's certificate chains to the NVIDIA Device Identity CA |
   | firmware ID | the certificate and the report name the same one |
   | signature | ECDSA P-384 over the request and the response, under that certificate |
   | revocation | NVIDIA's responder calls every certificate between the leaf and the root good |
   | manifests | those of the reported driver and VBIOS versions come from NVIDIA's RIM service, match the SHA-256 it states and carry those versions; their signing certificates chain to the NVIDIA CoRIM signing root, and their XML signatures verify |
   | measurements | every one that a manifest binds is among the values it allows; measurement 35 is left out where the GPU reports its NVDEC0 engine disabled, which is NVIDIA's own rule |
   | security versions | the report states each that a manifest names, and none is lower than the manifest takes |

   The signature of a manifest is an enveloped XML signature: Canonical XML 1.1,
   ECDSA-SHA384 and nothing else. The evaluation does not stop at the first
   failure: the result names every check.

3. **Three policies**, `gpu_policy.evaluation`:

   | Value | What the verdict rests on |
   | --- | --- |
   | `nras`, the default | NVIDIA's tokens |
   | `both` | NVIDIA's tokens and a complete evaluation of every GPU, which agree on the driver and the VBIOS |
   | `own` | the evaluation alone, held to the operator's lists of models and versions |

   Secure boot and debug mode are said by NVIDIA's tokens alone. Under `own`
   nothing checks them, so `both` is the stronger policy wherever NRAS can be
   reached.

4. **Roots pinned, and replaceable.** NVIDIA's two roots are in the binary
   ([`nvidia_roots.go`](../../internal/shared/tee/nvidia_roots.go)).
   `nvidia_device_root_path` and `nvidia_rim_root_path` replace them.

### Revocation

Under `both` and `own` the verifier asks NVIDIA's OCSP responder
(`http://ocsp.ndis.nvidia.com`, or `ocsp_url`) about every certificate between
the leaf and the root, with a SHA-256 certificate ID and a nonce (RFC 6960). The
answer has to be successful, signed by the issuer or by a responder it
delegated, for that certificate, with that nonce, and in date. A good answer is
kept until its `nextUpdate`, which NVIDIA sets a day ahead, so an outage inside
the day does not stop the verifier. The responder does not serve the GPU's own
certificate: the record says `not served`, and the status of its issuers stands
for it. A revoked, unknown, stale, unsigned or missing answer refuses the
handshake. With `gpu_policy.revocation` set to `off` nobody is asked, and the
record says `revocation_checked: false`.

### On the record

A verifier that can say more than a measurement implements
`tee.DetailedVerifier`. The `azure-cgpu` detail names the chip's product and ID,
its TCB, the PCR selection and digest, each GPU with who vouched for it
(NVIDIA's token or `own evaluation`), and the evaluation check by check. It
stands as `peer_detail` in `TRUST_EVALUATED` and as `destination_detail` in
`CROSS_CLOUD_ATTESTATION_VERIFIED`. A verifier with nothing more to say leaves
the field out.

### One policy on both sides

`sagvd`, `acp-compute` and the verifier registry read one type,
[`tee.GPUPolicyConfig`](../../internal/shared/tee/registry_file.go), so a worker
can hold an authority with a GPU to all that an authority can hold a worker to.
A field that nothing would read is refused at start: under `nras` that is
`rim_service_url`, `rim_cache_dir`, `nvidia_device_root_path`,
`nvidia_rim_root_path`, `revocation` and `ocsp_url`; beside `revocation: off` it
is `ocsp_url`; under `own` it is what NVIDIA's tokens alone are held to:
`nras_jwks_url`, `nras_cache_dir`, `allow_secure_boot_off`, `allow_debug` and
`allow_unsigned_rim`.

## Consequences

- Under `both` the operator takes from NVIDIA the manifests, the certificates
  and two claims, secure boot and debug mode. The rest is checked here, and the
  record says what was.
- `both` puts three of NVIDIA's services on the path: NRAS, the RIM service and
  the responder. Manifests and good answers are kept in `rim_cache_dir`.
- Evidence grows by about 9 KB for each GPU.
- Three libraries serve these checks, each on the list of dependencies with its
  reason: [goxmldsig](../dependencies/goxmldsig.md) and
  [etree](../dependencies/etree.md) for the manifests' signatures,
  [x/crypto/ocsp](../dependencies/x-crypto.md) for the responder's answers.
- Measured on a live H100, and offline on its captured report: every measurement
  matches, and a changed measurement, another nonce, a cut chain, a wrong root
  or a missing manifest fails the check that should catch it
  ([C20](../../VERIFIABLE-CLAIMS.md#c20)).
