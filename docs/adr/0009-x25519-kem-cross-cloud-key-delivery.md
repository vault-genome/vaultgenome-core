# ADR 0009 — X25519 for a key sent across clouds

**Status:** Accepted, 2026-09-14. Amends ADR 0006
([cross-cloud KMS-mediated restore](0006-cross-cloud-kms-mediated-restore.md)).
Amended by ADR 0029
([KEM suites and the cryptographic profile](0029-kem-suites-and-the-cryptographic-profile.md)),
which makes the algorithm a choice of the profile.

## Context

A release authority sends a genome's key to a machine in another cloud after it
has verified that machine's measurement. The measurement cannot protect the key.
It is a public value: it is published so that verifiers can pin it, and the
release token carries it. What protects the key has to be a secret that this one
destination has, and that its chip can vouch for.

## Decision

A genome's key crosses clouds only encapsulated to a public key that the
destination's TEE made for that handshake and bound into its Evidence. Under the
default profile the pair is X25519, in the suite `hpke-x25519-v2`.

### Protocol

1. The authority signs a `CrossCloudHandshakeRequest` with a new nonce N, of at
   least 16 bytes, and the KEM suites it accepts, and sends it.
2. The destination verifies the signature and takes the first of those suites
   that its own list has. It makes a key pair (sk, pk) under it, in memory, and
   quotes over the key-binding challenge:

   ```
   C = SHA-512("vault-genome xcc-kem-bind v2" ‖ len32(suite) ‖ suite ‖ len32(pk) ‖ pk ‖ len32(N) ‖ N)
   ```

   It answers with the Evidence, pk, the suite's name and its measurement as a
   hint.
3. The authority refuses a pk that is no key of the suite; an X25519 key has 32
   bytes and is no low-order point. It computes C from the pk and the suite it
   received and its own N, and verifies the Evidence under C. That one check
   proves a genuine TEE, its measurement, a fresh answer, and that the key and
   the suite are the TEE's own. A pk changed on the way gives another C, and
   then genuine Evidence does not verify either.
4. Only then is the policy asked about the verified measurement. When it
   permits, each key is encapsulated to pk with the additional data
   `SHA-256(TokenID ‖ measurement ‖ KeyID)`.
5. The destination takes sk out of its table by the token's `RequestID`, for one
   use whatever comes next. It checks that the token's `DecisionID` is the
   handshake's, opens each key, registers it and erases sk.

### The challenge binds the key for every TEE

Every `tee.Verifier` checks that Evidence answers the challenge it is given.
Quoting over C makes that check the binding of the key, for every TEE family and
with no code for a vendor. The label and the length keep C apart from everything
else a TEE is asked to quote: the challenges of the Return Path are SHA-256
transcripts of 32 bytes under labels of their own.

### No fallback

There is no symmetric wrap and no setting for one. A destination that presents
no attested key gets nothing. No private key of a destination is configured,
stored or sent.

## Consequences

- A token is worth nothing to whoever takes it, the measurement in hand or not.
  The key that opens it exists only inside the destination's TEE, until the
  token uses it or five minutes have passed.
- Every restore has a key of its own. A later break of the host, or of another
  handshake's key, opens none of the earlier ones.
- The records of the two sides can be matched. `recipient_key_sha256` stands in
  the authority's `CROSS_CLOUD_ATTESTATION_VERIFIED` and
  `KEY_RELEASE_AUTHORIZED`, and the destination logs the same digest when it
  answers the handshake. `delivery_mode` names the suite.
- Measured on AMD SEV-SNP: the listed machine gets the key, and the same machine
  off the allow-list gets none ([C7](../../VERIFIABLE-CLAIMS.md#c7)).
- The protocol is modelled in ProVerif ([C45](../../VERIFIABLE-CLAIMS.md#c45)).

## Alternatives

- **A wrap key derived from the measurement.** Anyone who reads a token could
  derive it, because the measurement is public.
- **A public key that the operator configures.** Nothing would show that it is
  the TEE's own, and one key would serve every handshake.
- **A layout of `REPORT_DATA` for each vendor.** Every family would need binding
  code of its own. A
  [stand-alone probe](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/keybind)
  shows the raw layout on a SEV-SNP chip.
