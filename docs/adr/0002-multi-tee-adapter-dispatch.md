# ADR 0002 — Multi-TEE adapter dispatch by provider

**Status:** Accepted, 2026-02-08. Extended by ADR 0025
([any hardware: the daemons are RATS roles, not cloud adapters](0025-any-hardware-rats-roles-not-cloud-adapters.md)).

## Context

ADR 0001
([frozen Producer/Verifier/Sealer interface](0001-frozen-producer-verifier-sealer-interface.md))
says what an adapter does. A daemon has to pick one when it starts. The same
binary runs on every TEE, so the operator chooses in the configuration and not
at build time. Some adapters need a device of the host, or a service such as
AMD's key service: a machine without it has to be named at the start, not at the
first session. Another TEE has to be an addition.

## Decision

A `tee.Provider` names the family, and a plain `switch` dispatches on it: in each
daemon, to build the producer of its own TEE, and in
[`internal/shared/tee/factory.go`](../../internal/shared/tee/factory.go), to build
the verifier of a peer.

| Function | What it does |
| --- | --- |
| `ParseProvider` | turns a setting into a provider, and is the only place that does. Case and surrounding spaces do not count. An unknown name is refused with the list of the known ones |
| `buildTEEProducer`, in each daemon | builds the producer of the machine it runs on from the `tee` section of its configuration |
| `BuildVerifier` | builds the verifier from its spec; it needs no hardware, so any host can verify |
| `NewRegistry` | builds a verifier for each of several families, read-only from then on: what a release authority verifies destinations with (ADR 0006, [cross-cloud KMS-mediated restore](0006-cross-cloud-kms-mediated-restore.md)) |

The providers, and who runs them:

| Provider | Machine | Authority and worker | Destination of a key | Decided in |
| --- | --- | --- | --- | --- |
| `gcp-sev-snp` | AMD SEV-SNP on Google Compute Engine | yes | yes | [0014](0014-return-path-on-the-record-and-on-hardware.md) |
| `gcp-sev-snp-vtpm` | the same, with the vTPM's quote of the boot | yes | yes | [0037](0037-the-boot-chain-on-sev-snp-without-a-paravisor.md) |
| `aws-sev-snp` | AMD SEV-SNP on Amazon EC2 | yes | yes | [0038](0038-ec2-sev-snp-under-a-vlek.md) |
| `azure-sev-snp` | AMD SEV-SNP under Azure's paravisor | yes | yes | [0025](0025-any-hardware-rats-roles-not-cloud-adapters.md) |
| `gcp-tdx` | Intel TDX on Google Compute Engine | yes | yes | [0018](0018-intel-tdx-on-the-return-path.md) |
| `azure-cgpu` | AMD SEV-SNP with an NVIDIA H100 on Azure | yes | yes | [0019](0019-a-confidential-gpu-worker-on-azure.md) |
| `aws-nitro` | an AWS Nitro enclave | no | yes | [0036](0036-the-nitro-enclave-as-a-key-release-destination.md) |
| `simulated` | none: software, for tests | with `tee.insecure_simulation` | with `tee.insecure_simulation` | |

A daemon's own `tee.provider` can also be `auto`, and then the host names the
family (ADR 0025).

There is no fallback. A provider that a daemon does not run is refused with the
list of those it does. A hardware adapter reads its first report while the
daemon starts, so a machine without that TEE stops it there, with the reason.

To add a family:

1. Implement `Producer`, `Verifier` and `Sealer` in a file of its own.
2. Add a `Provider` constant in `factory.go`, and name it in `AllProviders`.
3. Add a case to `BuildVerifier` and to the `buildTEEProducer` of each daemon that
   runs there, and name the family where each program lists what it takes:
   `supportedProviders` of the daemons, `LoadRegistrySpecs`,
   `SealerKindForProvider` and `EvidenceMediaType`.
4. Hold it to the contract of ADR 0001 in a test of its own, over a fake of the
   hardware and genuine evidence (ADR 0005,
   [mock-based integration testing](0005-mock-based-integration-testing.md)).

## Consequences

- One release serves a fleet of mixed machines, and a `switch` shows where a
  provider is wired: no registration at import, no reflection, no loader.
- Every adapter is in every binary, whatever machine it runs on. No build tag
  leaves one out.

## Alternatives

- **Registration in `init()`.** The order is hard to reason about, and an import
  nobody looks at would decide which TEEs a binary has.
- **An adapter in a process of its own, over gRPC.** It would put a second
  process, and trust between the two, inside what the TEE measures.
- **Build tags.** One binary for each TEE instead of one for all.
- **Plugins loaded at run time.** An adapter has to be auditable and built
  reproducibly with the rest.
