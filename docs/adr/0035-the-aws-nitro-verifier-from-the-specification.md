# ADR 0035 — The AWS Nitro verifier, from the specification

**Status:** Accepted, 2026-09-22. Extended by ADR 0036 ([the Nitro enclave as a
key-release destination](0036-the-nitro-enclave-as-a-key-release-destination.md)).

## Context

An AWS Nitro enclave proves what it is with an attestation document that the
hypervisor signs: CBOR (RFC 8949) in a COSE_Sign1 envelope (RFC 9052), as AWS
specifies in
[Verifying the root of trust](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html).
The verifier's parser is the first code that the bytes of a peer reach, before
any signature is checked.

## Decision

1. **The codec is written from the specification, not taken from a library.** A
   library would be the only third-party parser on that path. The codec decodes
   the subset the document uses: unsigned and negative integers, byte and text
   strings, arrays, maps with integer or text keys, null, and tag 18, with
   definite or indefinite lengths. It refuses everything else, and more than 64
   KiB of input, nesting past 8 and more than 4096 items. Indefinite lengths are
   in the subset because the hypervisor writes the document's map with one.

2. **The envelope and the document are closed forms.**

   | Part | What it must be |
   | --- | --- |
   | Protected header | names ES384 (`alg` = −35) exactly once; `crit` is refused |
   | Payload | attached |
   | Signature | 96 bytes, r ‖ s over P-384 |
   | Tag 18 | accepted, not required |
   | `module_id`, `timestamp` | a text, milliseconds since the epoch |
   | `digest` | `SHA384` |
   | `pcrs` | index 0..31, values of 32, 48 or 64 bytes |
   | `certificate`, `cabundle` | DER, 1 to 1024 bytes each |
   | `public_key`, `user_data`, `nonce` | absent, null or up to 1024 bytes |

   A field outside the specification, a repeated field, a wrong type or a wrong
   size is refused. If AWS adds a field, its documents are refused until this code
   takes it.

3. **The chain ends at the root pinned in the binary.** That is the AWS Nitro
   Enclaves Root CA G1, held by a test to the SHA-256 fingerprint AWS prints
   (`64:1A:03:21…8F:79:BB:5B`). The document's `cabundle[0]` must be that very
   root, and the path from the signing certificate to it is verified at the
   verifier's clock, without revocation, as AWS specifies. The signing key must be
   P-384. No setting of a daemon names another root; for an audit `--root` of
   `acpctl attest nitro` does. An enclave in another partition of AWS, such as
   GovCloud, has not been tried.

4. **Time is the verifier's clock, and in an audit the document's own.** The
   hypervisor issues the signing certificate for three hours, so a captured
   document cannot verify today. The question to ask of a capture is whether it
   was valid when it was signed. `acpctl attest nitro` asks it at the document's
   timestamp (`--at` names another time), compares PCR0 with `--expected-pcr0`,
   and exits 0 when the document verifies and 5 when it does not.

5. **A challenge is mandatory.** The verifier refuses a document with no nonce or
   with another nonce than the challenger's, a timestamp more than the allowed
   skew from its clock (five minutes unless the policy sets it), an enclave in
   debug mode (PCR0 all zeroes), and a PCR0 it was not told to accept. The audit
   asks for no challenge.

## Consequences

- The verifier has verified AWS's own output: four documents that the hypervisor
  issued to production enclaves in Ohio and Ireland, each at its own time, with
  five certificates to `CN=aws.nitro-enclaves` and the PCRs that
  `nitro-cli describe-eif` printed for the image
  ([C49](../../VERIFIABLE-CLAIMS.md#c49)). One is in the tree
  (`internal/shared/tee/testdata/aws-nitro/`), and CI runs
  `TestAWSNitro_GenuineProductionCaptures` on it; the other three are not public.
- `user_data` in those documents binds the bytes of the build manifest and not the
  image. The image is the PCRs.
- A synthetic chain of five P-384 certificates signs the documents of the unit and
  integration tests, so every branch of the codec runs in CI, and two fuzz targets
  feed it: `FuzzCBORDecode_NoPanic` and `FuzzAWSNitroVerifier_Verify_NoPanic`.
- An enclave attests to this verifier for a release of keys. The producer in the
  enclave and its sealer are
  [ADR 0036](0036-the-nitro-enclave-as-a-key-release-destination.md).

## Alternatives

- **A CBOR or COSE library.** It would be the first third-party parser that an
  unauthenticated peer's bytes reach, and it would decode much that the document
  never uses.
- **Skipping fields the specification does not name.** An unknown field would then
  pass in silence. A refusal is seen, and is mended on purpose.
