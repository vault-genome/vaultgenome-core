# ADR 0005 — Mock-based integration testing for hardware adapters

**Status:** Accepted, 2026-05-04.

## Context

An adapter for a hardware TEE calls devices and services that a build machine
does not have: `/dev/nsm`, `/dev/sev-guest`, configfs-tsm, a vTPM, AWS KMS,
AMD's key service. A mistake in how these calls are put together (a wrong
offset, an argument out of order, a refusal under the wrong error) should show
at every change and not on a rented machine.

## Decision

1. **Every call that needs hardware or a cloud service is a package-level
   variable that holds a function.** The product runs its own body. A test puts
   a function of its own in its place and puts the old one back at the end:
   `installAWSNitroFake` and `installSEVSNPFake` in
   `internal/shared/tee/fake_hardware_test.go`.

2. **The fakes drive the whole path**, from the producer's quote to the
   verifier, and from the sealer and back:

   | What is tried | How |
   | --- | --- |
   | The path | quote, verify, seal, unseal |
   | Refusals | a replayed nonce, altered evidence, another measurement |
   | Each field of a policy | HOST_DATA, the lowest reported TCB, a guest open to a debugger, another privilege level, another signing key than the chip's |
   | Sealing | other associated data does not open |
   | Closing | an adapter may be closed twice |

   The Nitro fake writes a genuine CBOR document in a COSE_Sign1 envelope under
   a synthetic P-384 chain, so all of the parser, chain and signature code runs.
   The SEV-SNP fake writes a JSON statement signed with Ed25519, and leaves the
   format to the next decision.

3. **Wire formats are tested on genuine evidence.** Reports, quotes and
   documents captured on real machines are test data:
   [`test/captures/`](../../test/captures/), `internal/shared/tee/testdata/`,
   and the SEV-SNP corpus, which other people's verifiers read as well
   (ADR 0034, [the differential corpus](0034-the-differential-corpus.md)).

4. **What only a machine shows is run on a machine**, by the kits of
   [`scripts/hardware-test/`](../../scripts/hardware-test/). Their records are
   in [`vault-genome/evidence`](https://github.com/vault-genome/evidence).

## Consequences

- The fakes are in `_test.go` files, so no program of a release has them. They
  are not the `simulated` provider, which is in the product for development and
  which a daemon takes only with `tee.insecure_simulation`.
- A test that installs a fake holds a mutex (`teeFakeMu`), because the variables
  belong to the whole package. Such tests do not run in parallel.
- Neither a fake nor a capture shows a change that a vendor makes to a format or
  a service, or a leak through a side channel.
- An adapter written elsewhere can be held to the same contract with
  [`pkg/teeconformance`](../../pkg/teeconformance/).

## Alternatives

- **Tests on hardware only.** They need machines and paid accounts, and cannot
  run at every change.
