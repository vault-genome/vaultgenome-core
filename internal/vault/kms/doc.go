// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package kms releases genome keys to a machine in another cloud (ADR
// 0006). Its Coordinator attests the destination, asks the operator's
// policy, encapsulates each key to a key that only the destination's TEE
// holds, and sends it. Under a policy with custodians each of them runs a
// Coordinator and releases its share of a key, never the key (ADR 0042).
//
// # A release on the record
//
// The Coordinator appends the event of a step before it takes the step
// (invariant #8):
//
//  1. KindCrossCloudHandshakeInitiated: before the handshake request is
//     sent.
//  2. KindCrossCloudAttestationVerified: once the destination's Evidence
//     has verified, and before the policy is asked.
//  3. KindKeyReleaseAuthorized: once the policy has approved, and before
//     the KeyReleaseToken is sent.
//  4. KindCrossCloudRestoreCompleted: later, by ConfirmRestore, once the
//     destination's receipt for the restore verifies: Evidence from the
//     TEE the key was released to, over a receipt that names the same
//     release (ADR 0011).
//
// A refusal (KindKeyReleaseDenied, ADR 0010) stands in the place of event
// 2 or of event 3, and the flow ends with it.
//
// # How a key travels
//
// A key is encapsulated to the public key that the destination's TEE made
// for this handshake and attested (ADR 0009), under a KEM suite that both
// sides accept (ADR 0029). There is no other way to deliver one, and no
// setting that would choose another: a configuration names a profile, and
// may narrow the profile's list of suites (profile.go).
//
// # What the Coordinator is given
//
//   - Transport carries the handshake, the token and the refusal;
//     HTTPTransport does it over HTTPS.
//   - KeyReleasePolicy says whether a destination may have the keys.
//     AllowListPolicy is the operator's list of measurements;
//     internal/vault/revocation puts the operator's stop list over it.
//   - AuditEmitter appends an event to the release side's audit log and
//     returns its ID.
//   - tee.Registry resolves the verifier for the destination's kind of
//     TEE. A request may name the verifier of one machine instead
//     (CoordinationRequest.Verifier).
//   - A Clock, a NonceSource and an IDGenerator, which tests replace.
package kms
