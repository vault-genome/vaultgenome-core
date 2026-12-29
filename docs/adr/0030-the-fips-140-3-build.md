# ADR 0030 — The FIPS 140-3 build

**Status:** Accepted, 2026-10-21. Amends ADR 0029
([KEM suites and the cryptographic profile](0029-kem-suites-and-the-cryptographic-profile.md)):
the AEAD step of every suite.

## Context

A bank's policy on cryptography asks for two things that a profile of ADR 0029
does not give by itself: that the algorithms come from a module validated under
FIPS 140-3, and that the module is used in its approved mode. The first is a
matter of the build. The second is a matter of how the product calls the module,
in every build.

Go ships such a module. The Go Cryptographic Module v1.0.0 holds CMVP
certificate #5247 (overall level 1, sunset 2031-04-26; CAVP A6650 and A8668) and
is tested on linux/amd64, linux/arm, darwin/arm64 and freebsd/amd64.
`GOFIPS140=v1.0.0` selects it at build time, and the program then runs with
`fips140=on`. Under `GODEBUG=fips140=only` a call to a non-approved algorithm
returns an error or panics. Go offers that mode for tests and assessments, not
for production (`go.dev/doc/security/fips140`).

The approved mode is a property of what the caller invokes: the module's
Security Policy (§2.4) has it entered by an approved service and left by a
non-approved one. These of its lines touch the product (§2.7, Table 8):

| Subject | Approved | Not approved |
| --- | --- | --- |
| AES-GCM encryption | 96-bit random nonces made inside the module, at most 2³² encryptions under one key; the nonces of SSH and TLS | a nonce the caller gives |
| HKDF and HMAC | secrets and keys of 112 bits or more; HKDF's salt may be shorter | shorter ones |
| Key establishment | ECDH over the NIST curves, ML-KEM | X25519, which is in no approved table |
| Signatures | ECDSA, RSA, Ed25519 | Ed25519ctx |

Measured under `fips140=only`, four uses fell outside those lines: AES-GCM under
nonces of the product's own, X25519, an HKDF that keyed HMAC with a short salt,
and SHA-1 as the issuer hash of an OCSP answer in a test.

## Decision

1. **The FIPS build is a release variant, named by its module's version.** The
   five programs (`sagvd`, `acp-compute`, `acpctl`, `acp-bootstrap`,
   `acp-keygen`) and the two images (`sagvd-fips`, `acp-compute-fips`) each have
   a `-fips` variant, built from the same commit with `GOFIPS140=v1.0.0`
   (`make build-fips`). It is as reproducible as the default one
   (`make verify-reproducible` covers both), and the release refuses a `-fips`
   program whose build settings do not name the module. The version is pinned;
   the aliases `certified` and `latest`, which move, are not used. `version` of
   such a program prints `fips140=on` and `module=v1.0.0`, and `identity` has
   the same under `fips140`. The default build stays the default, because the
   first suite of the `general` profile is X25519.

2. **`only` is the assessment, never the product.** No program carries
   `fips140=only`. CI runs the unit tests on the certified module with
   enforcement on (the target `test-fips140-only`), and four hardware kits run
   so with `VG_FIPS=1`: `keyrelease-e2e`, `returnpath-e2e`,
   `reference-design-01` and `azure-cgpu`. They build with `GOFIPS140=v1.0.0`,
   run every Go process on the guests under `fips140=only` with the profile
   `fips` or `cnsa`, and pass only when the record of every party says so. What
   such a run shows is narrow: the product invoked approved services only,
   because any other call would have failed. It is not a validation of the
   product.

3. **Every build calls AES-GCM and HKDF in the approved way, and there is one
   format for all.**

   a. AES-GCM takes its nonce from the module
   (`cipher.NewGCMWithRandomNonce`). The nonce is stored beside the ciphertext,
   where each format has it: key files, session material and escrow documents
   keep their form.

   b. The genome bundle is `vault-genome-v4`:

   | Part | Content |
   | --- | --- |
   | The file | magic (16 bytes) ‖ u32 BE header length ‖ header, JSON ‖ segment 0 ‖ … |
   | Segment i | nonce (12 bytes) ‖ ciphertext ‖ tag (16 bytes) |
   | Its additional data | SHA-256(SHA-256(label ‖ header) ‖ u64 BE i ‖ last flag) |

   A segment is thus bound to its header, to its place and to whether it is the
   last. A bundle has at most 2³² segments, the module's limit under one key. A
   v3 bundle, which releases before 0.8 wrote, opens everywhere, and nothing
   writes one.

   c. HKDF is the module's `crypto/hkdf`.

   d. Under `fips140=only` what cannot run is refused with its reason, not by a
   panic. A configuration that names `crypto.profile: general` stops the daemon
   at its start. One that names no profile gets `fips`. The X25519 and X-Wing
   suites are unavailable, and what was wrapped under `x25519-kem-v1`, under a
   v1 suite or in a v1 escrow document is not opened.

   e. The product computes no SHA-1. That holds for the confidential GPU too,
   where others' data could bring it in: the vTPM quotes its `sha256` bank, an
   OCSP request carries SHA-256 certificate ids, and the signature of an answer
   is checked by `crypto/x509`, which refuses SHA-1.

   f. The AEAD step of the KEM suites is the module's. HPKE derives its nonces
   outside the module, so `crypto/hpke` cannot seal under enforcement. A suite of
   ADR 0029 therefore opens HPKE export-only (RFC 9180 §5.3, AEAD id `0xFFFF`)
   and exports a 32-byte key for the suite, the purpose and the context
   `vault-genome hpke v2 wrap key`. The module's AES-256-GCM seals under that
   key. On the wire this is `enc ‖ nonce ‖ ciphertext ‖ tag`. A recipient key
   belongs to its KEM and not to a version: keys, escrow documents and sealed
   key files of 0.7.0 open as they are, by the suite they record.

4. **Not decided here:** signatures, which are ADR 0031
   ([the signature suite](0031-the-signature-suite.md)), and the module's
   version v1.26.0, which is under validation.

## Consequences

- A release before 0.8 cannot open a v4 bundle. Who upgrades from one upgrades
  the readers (`acpctl`, `sagvd`, the sentinel, `acp-bootstrap`) before the
  writers: [Upgrading](../operator/08_upgrading.md).
- A `-fips` program still runs the `general` profile and opens old X25519
  documents. Those uses are not approved ones; the record names the build and
  the profile that ran.
- CI refuses a change by which the `fips` profile reaches a non-approved
  algorithm in the unit tests.
- Under enforcement the key release, the Return Path and reference design 01
  passed on SEV-SNP with `fips` and with `cnsa`
  ([C42](../../VERIFIABLE-CLAIMS.md#c42)), and the confidential GPU on Azure with
  `fips` ([C44](../../VERIFIABLE-CLAIMS.md#c44)). `cnsa` has not been run there.

## Alternatives

- **`fips140=only` built into the `-fips` programs.** The mode is not meant for
  production, and it ends a process where the product would refuse.
- **The bundle's own counter nonces, through the module's counter
  construction.** That construction fixes the first 32 bits to the module's name
  and is not in Go's public interface. A stored nonce costs 12 bytes for each
  segment of a mebibyte.
- **Formats of their own for FIPS.** A FIPS deployment and a general one exchange
  bundles and escrow documents.
- **`GOFIPS140=certified` or `latest`.** The module's version is part of what a
  bank records, so it is named and not resolved at build time.
- **The approved services in the `-fips` build only.** A nonce from the caller is
  a non-approved service whatever the build, and the same bytes should seal a
  thing in both.
