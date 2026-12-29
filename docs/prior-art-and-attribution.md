# Prior art and attribution

Vault Genome seals a fine-tuned AI model as an attested asset, and brings it back
on other hardware behind a signed verdict. It is a composition: some of its parts
are the project's own, others are published results or a vendor's technology. This
page says which is which.

## The map

| Part | Whose it is | Where |
|---|---|---|
| The genome: a model kept as a sealed, content-addressed recipe with its own references, not as a snapshot | the project's | `internal/genome` ([ADR 0011](adr/0011-genome-v3-and-attested-self-restore.md)) |
| Attestation | the hardware, its reports and its certificates are the vendors': AMD, Intel, AWS, NVIDIA. The roles are those of RATS (RFC 9334). The verifiers are the project's own code | `internal/shared/tee` ([ADR 0025](adr/0025-any-hardware-rats-roles-not-cloud-adapters.md)) |
| A key released to an attested machine | the encryption is HPKE (RFC 9180) with standard algorithms, from Go's standard library. Joining it to the machine's attestation, alike for every TEE, is the project's | `internal/vault/kms` ([ADR 0009](adr/0009-x25519-kem-cross-cloud-key-delivery.md), [ADR 0029](adr/0029-kem-suites-and-the-cryptographic-profile.md)) |
| A key held in shares by several custodians | the sharing is Shamir's (1979), the commitments Pedersen's (1991); dealing a key anew to another set follows published work that ADR 0042 names. The protocol between the custodians is the project's | `internal/genome/keyshare` ([ADR 0042](adr/0042-the-authority-is-a-set-of-custodians.md)) |
| The equivalence gate: a signed EXACT, EQUIVALENT or FAIL over the genome's references | the project's | `internal/validation/equivalence` ([ADR 0008](adr/0008-equivalence-gate.md)) |
| The doors: ways to compute the model again, tried from the most exact to the most portable, each held to the gate | the project's | `internal/validation/reconstruction` |
| – `pinned-replay`: the same bytes on the runtime that sealed the genome | the project's | |
| – `native-float`: the model's own arithmetic on this machine | PyTorch and the kernels it brings | |
| – `fixed-point`: the integer door, the same bytes on any processor | the idea of an integer-only transformer is I-BERT's; the arithmetic is the project's | `workers/genome/vg_genome/integer.py` ([ADR 0020](adr/0020-the-integer-door-for-the-lora-worker.md)), `internal/canonical` for the demonstration model |
| All of it as one system, with every decision on a signed audit log | the project's | this repository |

## What others have shown

- **Reproducible floating point.** RepDL gives the same bits on different CPUs and
  GPUs, with correctly rounded operations in a fixed order. ReproBLAS sums
  independently of the order. The product has no such door. It measures where a
  CPU and a GPU part ([C6](../VERIFIABLE-CLAIMS.md#c6),
  [cross-hardware determinism](testing/cross-hardware-determinism.md)).
- **Integer inference.** The integer softmax and exponential follow I-BERT, and the
  int8 matrix product is the hardware's. The project's part is the arithmetic that
  gives the same bytes on every device (tables made with big integers, a division
  that is tested on the device, a refusal before an overflow) and a door that is
  held to references sealed in the genome.
- **Trusted execution and confidential AI.** They are the vendors' work and that of
  the confidential-computing community.
- **Deterministic and verifiable inference**, such as batch-invariant kernels. That
  work verifies one inference. This project brings back a model and proves that it
  is the one that was sealed.

## Sources

- RepDL: *Bit-level Reproducible Deep Learning Training and Inference*,
  [arXiv:2510.09180](https://arxiv.org/abs/2510.09180)
- ReproBLAS: reproducible floating-point summation and BLAS, J. Demmel and others,
  UC Berkeley, [bebop.cs.berkeley.edu/reproblas](https://bebop.cs.berkeley.edu/reproblas)
- I-BERT: S. Kim, A. Gholami, Z. Yao, M. Mahoney, K. Keutzer, *I-BERT: Integer-only
  BERT Quantization*, ICML 2021
- A. Shamir, *How to Share a Secret*, Communications of the ACM 22(11), 1979
- T. Pedersen, *Non-Interactive and Information-Theoretic Secure Verifiable Secret
  Sharing*, CRYPTO '91
- RFC 9180, *Hybrid Public Key Encryption*
- RFC 9334, *Remote ATtestation procedureS (RATS) Architecture*

The libraries the product is built with have a page each in
[`docs/dependencies/`](dependencies/bbolt.md).
