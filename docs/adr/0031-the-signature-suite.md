# ADR 0031 — The signature suite

**Status:** Accepted, 2026-10-22. Extends ADR 0029
([KEM suites and the cryptographic profile](0029-kem-suites-and-the-cryptographic-profile.md))
and ADR 0030 ([the FIPS 140-3 build](0030-the-fips-140-3-build.md)).

## Context

The product signs its audit events, verdicts, release decisions, key-release
tokens, job manifests, sentinel records, failover policies, stop lists and the
outputs of its workers. One algorithm does not suit every deployment that has to
show those records to an auditor:

| Source | Ed25519 | ECDSA P-384 | ML-DSA-87 |
| --- | --- | --- | --- |
| FIPS 186-5 (February 2023) | approved (§7) | approved (§6) | — ; it is in FIPS 204 |
| CMVP certificate #5247, the Go module v1.0.0 | listed | listed | not listed |
| X9 SD-34-2025, the registry a bank's auditor reads | no entry | entry 00009 | entry 00015 |
| CNSA 2.0 (NSA, September 2022) | not named | for the transition | the destination: from 2030 for the signing of software, from 2033 for the rest |
| NIST IR 8547 (draft, November 2024) | disallowed after 2035 | disallowed after 2035 | — |

A bank held to X9 needs ECDSA. A deployment under CNSA 2.0 needs P-384 today and
ML-DSA-87 later. Every one of them needs the algorithm written on the record.

## Decision

1. **Signature suites have names.** A suite is an algorithm, a parameter set and
   a hash. An id never changes its meaning; another triple is another id.

   | Suite | Algorithm | Signature | Public key |
   | --- | --- | --- | --- |
   | `ed25519` | EdDSA on Ed25519 (FIPS 186-5 §7, RFC 8032) | 64 bytes | 32 bytes |
   | `ecdsa-p384-sha384` | ECDSA on P-384 with SHA-384 (FIPS 186-5 §6; SEC1 §4.1.3 and §4.1.4), the nonce random, the signature `r ‖ s` of fixed length | 96 bytes | 97 bytes, the uncompressed point |
   | `ml-dsa-87` | ML-DSA-87 (FIPS 204), pure mode, no context string | 4627 bytes | 2592 bytes |

   A verifier holds a signature to the suite of the key: the algorithm the
   record names, the length and the hash must be that suite's.

2. **The profile names the suite, and the setting narrows it.**

   | `crypto.profile` | Signs with | Accepts |
   | --- | --- | --- |
   | `general` | `ed25519` | `ed25519`, `ecdsa-p384-sha384`, `ml-dsa-87` |
   | `fips` | `ed25519` | `ed25519`, `ecdsa-p384-sha384` |
   | `cnsa` | `ecdsa-p384-sha384` | `ecdsa-p384-sha384`, `ml-dsa-87` |

   `crypto.signature_suite` picks what the authority signs with, from the list of
   its profile and never outside it. The bank held to X9 runs `fips` with
   `ecdsa-p384-sha384`. A signing key of another suite than the one the policy
   signs with stops the daemon at its start. A key the profile does not accept is
   refused where it is pinned: a worker's in the registry, the operator's, a
   sentinel's, the source authority's at the destination. Nothing is negotiated:
   a `cnsa` authority refuses an `ed25519` signature.

3. **Every signed record names its suite.** `alg` stands beside
   `signing_key_id` and `signature`. A record under `ed25519` leaves it out, and
   a record without it is read as `ed25519`; so the records of every release
   verify, and a record under `ed25519` keeps the bytes that earlier readers
   verify. `identity` prints the suite beside each signing key. The PKIX form of
   a public key names its algorithm itself.

4. **A key file has the form of its suite.** `acp-keygen` takes the suite as
   `-signature-suite`, and the `acpctl` commands that make or use a signing key
   as `--signature-suite`; the default is `ed25519`.

   | Suite | Key file |
   | --- | --- |
   | `ed25519`, `ml-dsa-87` | the seed, 32 bytes |
   | `ecdsa-p384-sha384` | PKCS#8 PEM |

   The configuration names the suite of each key (`keys.<name>.suite`,
   `ed25519` when absent), and the file is read as that suite; its length decides
   nothing. The file is sealed to its host as every key file is
   ([ADR 0023](0023-the-daemons-key-files-sealed-to-the-host.md)).

5. **One package signs and verifies.** `internal/shared/crypto` holds the suites
   over Go's `crypto/ed25519`, `crypto/ecdsa` and `crypto/mldsa`, and the `keys`
   package holds the daemons' keys. A public key is read from PKIX PEM of any
   suite, or from the 32 raw bytes of an Ed25519 key.

6. **What a build has is measured, not assumed.** `ml-dsa-87` runs in the default
   build. On the certified module v1.0.0 it is refused with the module's words,
   "mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0": a
   configuration, a command or a record that needs it fails with them.

7. **Outside the suites:** the TLS certificates that `acp-keygen` makes for the
   Return Path (ECDSA P-256, where CNSA 2.0 asks for P-384); the keys of people
   at [the console](0039-the-console-a-persons-hands-verified-on-their-computer.md),
   which are Ed25519; the evidence key of the simulated TEE. Two signatures on
   one record and SLH-DSA are not offered.

## Consequences

- A release older than the suites verifies `ed25519` alone, and none of its
  readers takes an audit event of a newer schema. Who upgrades from one moves the
  readers before the writers, and under `cnsa` both daemons together
  ([Upgrading](../operator/08_upgrading.md)).
- `acpctl audit verify --audit-pubkey` takes the public key of any suite and
  reports `signature_suite`.
- `cnsa` signs with `ecdsa-p384-sha384`. `ml-dsa-87` can be picked under it on
  the default build; no run on hardware has signed with it.
- A deployment under `cnsa` has no console, because the profile does not accept a
  person's key ([known limits](../../KNOWN_ISSUES.md#console)).
- Wiping reaches the Ed25519 key and the seeds. Go does not expose the scalar of
  an ECDSA key or the expanded ML-DSA key; they are left to the garbage
  collector, and the sealed file is the boundary of that material.
- The key release and reference design 01 passed on SEV-SNP under `cnsa`, and
  under `fips` with `ecdsa-p384-sha384` on the certified module
  ([C43](../../VERIFIABLE-CLAIMS.md#c43)).

## Alternatives

- **ECDSA P-384 for everyone.** Every key and record of every deployment would
  change for a gap that is the policy of some banks and not a weakness of
  Ed25519.
- **Two signatures on each record.** Neither CNSA 2.0 nor the X9 registry names
  such a hybrid for signatures, and every audit event would grow by 4.7 KB.
- **SLH-DSA.** Its signatures are of 7 to 49 KB, on every event and verdict.
- **A setting outside the profile.** The profile is the one choice a deployment
  makes; the setting stays within it.
- **Waiting for a certified module with ML-DSA.** The bank held to X9 needs ECDSA
  before that.
