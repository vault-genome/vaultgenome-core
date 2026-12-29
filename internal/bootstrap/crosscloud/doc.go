// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package crosscloud is the destination's side of the release of a
// genome's key (ADR 0006, ADR 0009). It answers a release authority's
// handshake with a public key of its own under its TEE's report, takes
// the key-release token that follows, and hands the genome keys in it to
// the keystore. The Receiver does this; the HTTPHandler puts it behind
// the endpoints that cmd/acp-bootstrap serves.
//
// # A handshake and its token
//
//  1. The Receiver verifies the release authority's signature on every
//     CrossCloudHandshakeRequest and KeyReleaseToken, under the public key
//     the operator gave it for that authority.
//
//  2. On a handshake it makes a key pair for that handshake alone, under the
//     first KEM suite of the authority's list that its own policy accepts
//     (ADR 0029). Its TEE quotes over the suite, the public key and the
//     handshake's nonce (kms.RecipientChallengeV2). The answer carries the
//     Evidence and the public key. The private key stays in memory, under
//     the request's ID, until its token comes or it expires.
//
//  3. On a token it checks the token's form (krt.KeyReleaseToken.Validate)
//     and its signature, and holds the token's DestinationMeasurement to
//     the measurement of its own TEE, byte for byte: the authority released
//     to this workload and to no other. Then it takes the handshake's
//     private key out of the table — it is used once — and opens each
//     WrappedKey with it, under that key's AAD. What opens goes to the
//     KeyRegistrar.
//
// Whoever holds the token and the measurement, and not that private key,
// opens nothing.
//
// # A destination under custody (ADR 0042)
//
// With Config.Custody the Receiver takes a genome key only in shares.
// Each custodian the operator's policy names releases its own share by
// the release above, under its own signing key and its own handshake;
// the key comes to be here, inside the TEE the shares were released to,
// when shares from as many custodians as the threshold have checked
// (custody.go). Such a destination refuses a token of a whole key, and a
// destination of one authority refuses a token of shares.
//
// It names, in its answer to every handshake and under its TEE's quote,
// the key it is assembling: that of the newest generation it holds whole.
// A custodian that found that generation wanting gives, in place of a
// token, a refusal under its signing key (POST /v1/crosscloud/refusal,
// HandleKeyReleaseRefusal). When so many custodians' refusals of the
// generation stand at once that as many as the threshold can no longer
// release it, the destination steps back and names the generation before
// (ADR 0042, decision 6).
//
// # Where a restore is on the record
//
// The destination keeps no audit log of its own. The release authority's
// log holds the whole flow under its cross-cloud kinds: the handshake,
// the verified attestation, the release or the refusal, and the restore
// once the destination's receipt for it verifies (ADR 0006, ADR 0011).
//
// # See also
//
//   - ADR 0006 — the restore across clouds
//   - ADR 0009 — a key of the destination's own for each handshake
//   - ADR 0029 — the KEM suites
//   - ADR 0042 — the custodians
//   - internal/vault/kms — the release authority's side
package crosscloud
