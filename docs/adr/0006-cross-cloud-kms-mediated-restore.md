# ADR 0006 — Cross-cloud KMS-mediated restore

**Status:** Accepted, 2026-05-09. Amended by ADR 0009
([X25519 for a key sent across clouds](0009-x25519-kem-cross-cloud-key-delivery.md)),
ADR 0010
([the operator's stop, and refusals on the record](0010-operator-stop-and-recorded-refusals.md)),
ADR 0011
([genome v3 and attested self-restore](0011-genome-v3-and-attested-self-restore.md)),
ADR 0029
([KEM suites and the cryptographic profile](0029-kem-suites-and-the-cryptographic-profile.md))
and ADR 0042
([the authority is a set of custodians](0042-the-authority-is-a-set-of-custodians.md)).

## Context

A model sealed in one cloud has to come up inside another vendor's TEE in
another. Its bundle can be copied ahead of time, because it is opaque without
its key: what crosses is the key. It may go only to a machine that has proved
what it is, with every decision on the record before it takes effect. Each TEE
family has its own certificates, so whoever releases keys needs a verifier for
each at once, and the frozen `Verifier` interface serves one.

## Decision

1. **Verifier registry.** One process holds a verifier for every TEE family it
   releases keys to.
2. **KMS coordinator.**
   [`internal/vault/kms`](../../internal/vault/kms/coordinator.go) is the
   release authority's side of the flow below.
3. **Two signed wire contracts**: the handshake request and the key release
   token.
4. **Audit kinds of their own.** Each step is recorded before it is taken.
5. **A command beside the flow.** The release is no stage of a gate job: it runs
   as a command of its own beside the daemon.
6. **A receiver** in `acp-bootstrap`, on the destination.
7. **Two commands.** `sagvd crosscloud-restore` releases the key, and
   `sagvd crosscloud-confirm` records the restore. A failover makes the same
   release under the decision it recorded (ADR 0012,
   [the sentinel and policy-driven failover](0012-sentinel-and-policy-driven-failover.md)).

### Protocol flow

1. The authority makes a nonce of 16 random bytes and sends the signed handshake
   request.
2. The destination verifies the signature, makes a key pair for this handshake,
   and quotes over the KEM suite, the public key and the nonce.
3. The authority verifies the Evidence with the verifier of that TEE kind.
4. It asks the policy: the measurement has to be on the allow-list, and the
   operator's stop list must not refuse the release.
5. It encapsulates each key to that public key and sends the signed token.
6. The destination verifies the token, opens the keys with the private key, and
   erases it.
7. It restores the genome and signs a receipt with its TEE.
8. The authority holds the receipt to its log and records the restore.

Under a policy that names custodians, each runs steps 1 to 5 by itself and
releases a share. The destination assembles the key from as many as the
threshold.

### Audit kinds

All are in the authority's log; the destination has none of its own.

| Kind | Recorded | Holds |
| --- | --- | --- |
| `CROSS_CLOUD_HANDSHAKE_INITIATED` | before the request is sent | endpoint, TEE kind, the nonce's hash |
| `CROSS_CLOUD_ATTESTATION_VERIFIED` | before the policy is asked | measurement, what else the verifier read, hashes of the Evidence and the destination's key |
| `KEY_RELEASE_AUTHORIZED` | before the token is sent | key IDs, measurement, suite, policy version, the stop list's digest |
| `KEY_RELEASE_DENIED` | before the refusal is returned | stage (`attestation`, `policy` or `custody`) and reason |
| `CROSS_CLOUD_RESTORE_COMPLETED` | after the receipt verified | the genome's digests, the restore's seconds, the gate's verdict |

### Wire contracts

- [`cross_cloud_handshake_request`](../../internal/contracts/cross_cloud_handshake_request/cross_cloud_handshake_request.go),
  written as schema 2, or 3 with the lineage of a set of custodians: the
  destination's TEE kind and endpoint, a nonce of at least 16 bytes, the KEM
  suites the authority accepts.
- [`key_release_token`](../../internal/contracts/key_release_token/key_release_token.go),
  written as schema 2, 3 for shares, or 4 for shares of a turn of a fleet's
  ring: the destination's measurement, the policy version, the wrapped keys.

Both name the request, the decision and the audit event recorded before they
were sent. The additional data of a wrapped key is SHA-256 over the token's ID,
the measurement and the key's ID. That of a share is SHA-256 over a label and, each
behind its length, those three, the scheme, the share's index and the sharing's ID.

### Verifier registry

`crosscloud.verifier_registry_path` names a JSON file with one entry for each
TEE kind; [`tee.NewRegistry`](../../internal/shared/tee/registry.go) refuses a
second. The registry is read-only once built, and refuses a kind it has no entry
for.

### Receive side

`acp-bootstrap` serves `POST /v1/crosscloud/handshake` and
`POST /v1/crosscloud/token`. It answers a request once, within five minutes of
when it was made, and keeps the private key in memory for at most five minutes.
One signer has at most 64 handshakes open: a new one takes the place of its
oldest.

### Threat model

1. **A handshake replayed.** Every request has a new nonce, which the Evidence
   quotes.
2. **A token replayed.** It opens with one handshake's private key, erased at
   its first use.
3. **The Evidence replaced on the way.** It has to verify over this handshake's
   suite, key and nonce.
4. **The measurement in a token replaced.** The token is signed, and the
   destination compares the value with its own.
5. **A token handed to another host.** The private key never leaves the
   destination's memory.
6. **A release to an attacker's machine.** The allow-list and the operator's
   signed stop list refuse it, and every release is on the record first. One
   custodian's share gives no key.
7. **A vendor's attestation forged.** Its chain has to end in the vendor's root
   (ADR 0024,
   [vendor trust anchors pinned in the binary](0024-vendor-trust-anchors-pinned-in-the-binary.md)).
8. **Another vendor's measurement.** Verifiers and allow-list go by the TEE kind
   the request names, and a destination answers only for its own.

Side channels of a TEE are its vendor's to close.

## Consequences

- The registry is a trust store of several vendors, which the operator keeps
  current.
- Measured from SEV-SNP to SEV-SNP ([C8](../../VERIFIABLE-CLAIMS.md#c8)), to a
  confidential GPU ([C18](../../VERIFIABLE-CLAIMS.md#c18)), to Intel TDX
  ([C21](../../VERIFIABLE-CLAIMS.md#c21)) and into a Nitro enclave
  ([C52](../../VERIFIABLE-CLAIMS.md#c52)).

### Migration path

A deployment on one TEE leaves `crosscloud.enabled` false. Otherwise:

1. Give the destination the authority's public signing key, which
   `sagvd identity` prints: `source_authority.public_key_path`.
2. Put the destination's measurement into the allow-list and the registry.
3. Set `crosscloud.enabled`, `policy_version`, `policy_allow_list_path`,
   `verifier_registry_path`, `audit_log_path` and `operator_stop`, and the audit key,
   `keys.audit_signing`. The allow-list's `version` is the `policy_version`.
4. Run `sagvd crosscloud-restore`
   ([the operator's page](../operator/06_cross_cloud_restore.md)).
