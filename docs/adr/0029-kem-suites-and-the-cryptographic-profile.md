# ADR 0029 — KEM suites and the cryptographic profile

**Status:** Accepted, 2026-10-21. Extends ADR 0009
([X25519 for a key sent across clouds](0009-x25519-kem-cross-cloud-key-delivery.md)).
Amended by ADR 0030 ([the FIPS 140-3 build](0030-the-fips-140-3-build.md)),
which gives every suite its AEAD step.

## Context

The product encapsulates a key to a public key in two places. A genome's key
goes to a destination in another cloud (ADR 0009). It also goes into escrow with
the release authority, whose own escrow key can go to the operator's recovery
key ([the escrow key is sealed to the release host](0016-escrow-key-sealed-to-the-release-host.md)).
One construction, the X25519 ECIES of ADR 0009, cannot serve every deployment:

- X25519 is not an approved key-establishment scheme. SP 800-56A Rev. 3 admits
  the NIST curves only, and X9 SD-34 (2025), the registry that banks' auditors
  read, has no entry for it.
- The security policy of the Go Cryptographic Module (CMVP #5247) lists as
  approved KAS-ECC-SSC over P-224, P-256, P-384 and P-521, the HKDF of
  SP 800-56C Rev. 2, and ML-KEM-768 and ML-KEM-1024 (FIPS 203). It does not list
  X25519.
- CNSA 2.0 names P-384 and SHA-384 for the transition and ML-KEM-1024 as the
  destination: exclusively by 2030 for software and firmware, by 2033 for the
  rest. NIST IR 8547 (draft, November 2024) deprecates every
  quantum-vulnerable algorithm after 2030 and disallows it after 2035, the NIST
  curves included. P-384 alone would do for a few years.

## Decision

1. **HPKE is the one construction.** Every encapsulation the product writes is
   RFC 9180 HPKE in base mode, through `crypto/hpke` of Go's standard library.
   A suite names the KEM and the KDF. HPKE exports a key, and the cryptographic
   module's AES-256-GCM seals under it with a nonce the module makes (ADR 0030).
   HPKE's `info` holds the product's label, the suite's id and the purpose, so
   what was wrapped for one purpose does not open for another. The additional
   data binds a wrapped key to its token, or to the id of the escrowed key.

2. **Suites are named, and an id never changes its meaning.** Another
   combination is another id.

   | Suite | KEM | KDF | Encapsulated key | Profiles |
   | --- | --- | --- | --- | --- |
   | `hpke-x25519-v2` | DHKEM(X25519, HKDF-SHA256) `0x0020` | HKDF-SHA256 `0x0001` | 32 bytes | `general` |
   | `hpke-p384-v2` | DHKEM(P-384, HKDF-SHA384) `0x0011` | HKDF-SHA384 `0x0002` | 97 bytes | `general`, `fips` |
   | `hpke-mlkem768-v2` | ML-KEM-768 `0x0041` | HKDF-SHA256 | 1,088 bytes | `general`, `fips` |
   | `hpke-mlkem1024-p384-v2` | MLKEM1024-P384 `0x0051`, a hybrid (SP 800-227 §4.6) | HKDF-SHA384 | 1,665 bytes | `general`, `fips`, `cnsa` |
   | `hpke-xwing-v2` | MLKEM768-X25519 `0x647a`, the hybrid X-Wing | HKDF-SHA256 | 1,120 bytes | `general` |

   The ML-KEM and hybrid KEMs have the identifiers of draft-ietf-hpke-pq-05.

   Two older forms are read in escrow documents. Nothing writes them, and no
   profile offers them in a handshake. The v1 suites (`hpke-x25519-v1`,
   `hpke-p384-v1`, `hpke-mlkem768-v1`, `hpke-mlkem1024-p384-v1`,
   `hpke-xwing-v1`), read-only since 0.8, are the same KEMs and KDFs with the
   AEAD inside HPKE. `x25519-kem-v1` is the ECIES of ADR 0009, which releases
   0.1.0 to 0.6.1 wrote.

3. **A profile decides.** `crypto.profile` in the configuration of `sagvd` and
   of `acp-bootstrap` names the suite a daemon writes and the list it accepts:

   | Profile | Writes | Accepts |
   | --- | --- | --- |
   | `general` (the default) | `hpke-x25519-v2` | all five suites |
   | `fips` | `hpke-p384-v2` | `hpke-p384-v2`, `hpke-mlkem768-v2`, `hpke-mlkem1024-p384-v2` |
   | `cnsa` | `hpke-mlkem1024-p384-v2` | `hpke-mlkem1024-p384-v2` |

   `crypto.kem_suites` narrows the profile's list and puts it in order; its
   first entry is what the daemon writes. A suite the profile does not accept
   stops the daemon at its start: the list is never widened.

   There is no negotiation below either side's list. The source's handshake
   request carries the suites it accepts, in its order of preference
   (`kem_suites`). The destination takes the first that its own list has, makes
   its handshake key under it and names it in the answer; when its list has
   none of them, it refuses the request. The source refuses an answer under a
   suite it did not offer, and records the refusal in its audit log. A request
   or an answer that names no suite is refused as well.

4. **The suite is written wherever the key is.**

   | Where | Fields |
   | --- | --- |
   | The handshake's answer | `recipient_key_suite`, beside `recipient_public_key` |
   | The release token, `KeyReleaseToken`, from schema 2 | `suite` of each wrapped key |
   | The escrow envelope, `vault-genome/key-escrow/v2` | `suite` |
   | The escrow key sealed to its host, `vault-genome/sealed-escrow-key/v2` | `suite` |
   | The recovery envelope, `vault-genome/escrow-recovery/v2` | `suite` of the escrow key, `recovery_suite` of the recovery key |
   | The audit event `KEY_RELEASE_AUTHORIZED` | `delivery_mode`, the suite's id, and `crypto_profile` |
   | `identity` of both daemons | `crypto_profile`, `kem_suites` |

   The destination's chip quotes over a challenge that commits to the suite as
   well as to the key and the nonce N:

   ```
   C₂ = SHA-512("vault-genome xcc-kem-bind v2" ‖ len32(suite) ‖ suite ‖ len32(pk) ‖ pk ‖ len32(N) ‖ N)
   ```

   A suite's name changed on the way changes C₂, and then genuine Evidence does
   not verify either. A destination that takes a key in custodians' shares
   commits to more:
   [the authority is a set of custodians](0042-the-authority-is-a-set-of-custodians.md).

   In a file, an X25519 or P-384 public key is a PKIX `PUBLIC KEY`. A public key
   that PKIX has no form for is a PEM block `VAULT GENOME HPKE PUBLIC KEY` with
   a `Suite` header, and every private key is a `VAULT GENOME HPKE PRIVATE KEY`
   with the same header. The raw 32-byte X25519 key of releases up to 0.6.1 is
   read as well. `--suite` of `acpctl escrow keygen` and of `acpctl escrow
   recovery-keygen`, and `-suite` of `sagvd escrow-provision`, choose the suite
   of a new key.

5. **Signatures are a decision of their own:**
   [the signature suite](0031-the-signature-suite.md).

6. **What ADR 0009 says of the mode stays.** A key goes only to a key the
   destination made for that handshake and bound in its Evidence, and that key
   is used once. No private key of a destination is configured, stored or sent.
   There is no symmetric wrap and no fallback. A profile chooses the suite,
   never the mode.

## Consequences

- Both ends run a release that writes the same suites. Releases before 0.8 offer
  the v1 suites or none, so they and a later release give each other no key.
  [Upgrading](../operator/08_upgrading.md) has the order.
- The profile is chosen before the escrow key is made. `sagvd escrow-provision`
  makes and takes only a key under a suite the profile accepts. A key it sealed
  before the profile was changed still opens its envelopes, so a deployment that
  moves to `fips` or `cnsa` makes a new escrow key and seals its genomes to it.
- Tokens and envelopes grow by the size of the encapsulated key and by nothing
  else.
- `fips` and `cnsa` choose approved algorithms. That a validated module runs
  them is the matter of the FIPS build (ADR 0030).
- On SEV-SNP a key was released across clouds under all three profiles, and an
  escrow key went through the recovery ceremony under X25519 and P-384:
  [C40](../../VERIFIABLE-CLAIMS.md#c40).

## Alternatives

- **P-384 only.** It closes the gap today and opens it again under IR 8547 and
  CNSA 2.0. The ML-KEM rows cost a table entry each, over the same library.
- **More curves in the ECIES of ADR 0009.** A second hand-made construction
  beside a standard with published vectors and an IANA registry.
- **Free negotiation.** It ends at the weakest suite both sides know.
- **`fips` as the default.** Most deployments are not regulated, and X25519 is
  what TLS and SSH run on. The profile is one line of configuration and stands
  in every record.
