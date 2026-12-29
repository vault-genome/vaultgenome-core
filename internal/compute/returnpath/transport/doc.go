// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package transport is the wire of the Return Path: what the authority
// (cmd/sagvd) and the compute worker (cmd/acp-compute) say to each other, a
// job's sealed components and its output among it.
//
// The package knows neither side. It imports internal/shared alone; the two
// halves, packages server and client, import it and never each other. So the
// wire is tested without a daemon.
//
// # Frames
//
// Every frame has three fields:
//
//	 0       4       8                ...                end
//	+-------+-------+--------------------------------+
//	| MAGIC | LEN   | PAYLOAD (LEN bytes, JCS-JSON) |
//	+-------+-------+--------------------------------+
//
// MAGIC is "RP" and the two bytes of the wire's version, 1.1 (WireMagic): a
// peer of another version is refused at its first frame. LEN is a big-endian
// uint32 of at most MaxFrameSize (128 MiB); a longer frame is refused before
// its payload is read. PAYLOAD is one object in canonical JSON (the subset of
// RFC 8785 that internal/shared/crypto.CanonicalJSON writes), whose `type`
// names one of the eleven bodies of bodies.go. The same encoder makes the
// bytes that contracts are signed over and audit events are hashed over.
// Binary values travel as base64.
//
// # Session
//
// A connection begins with a handshake of four frames:
//
//  1. HELLO_CLIENT (client → server): the client's nonce, of NonceMinBytes at
//     least, and a challenge of the client's choice.
//  2. HELLO_SERVER (server → client): the client's nonce again, the server's
//     nonce, the context the session's keys are derived with, and the server's
//     Evidence over the client's nonce and challenge.
//  3. ATTEST_CLIENT (client → server): the client's Evidence over both nonces
//     and that context.
//  4. SESSION_READY (server → client): the Evidence of both sides has
//     verified.
//
// Every frame after these ends with an HMAC-SHA-256 tag over its body, under a
// key of its direction. Both sides derive the two keys by HKDF-SHA-256 from
// the nonces and the context. These travel in the clear inside the connection,
// so the tag binds a frame to its handshake, and the keys are as secret as the
// connection is. Off the loopback the daemons put mutual TLS 1.3 beneath it
// (ADR 0032).
//
// # Evidence
//
// Evidence travels as a RATS Conceptual Message Wrapper record (RFC 9999 §3.1,
// JSON form): its media type, its bytes, and the indicator that says Evidence.
// The configfs-tsm families (SEV-SNP, TDX) send the TSM report that ratsd
// defines, under application/vnd.veraison.tsm-report+json: the kernel's
// outblob, the auxblob beside it (on SEV-SNP the certificate table the host
// wrote) and the provider's name. The other families send their bytes under a
// provisional type of this project. A record whose type is not the configured
// family's is refused before a verifier runs; the family of each side is
// configuration (HandshakeConfig.LocalProvider and PeerProvider, ADR 0025).
//
// # Failures
//
// Every error is classified (internal/shared/errors) under a code of
// errors.go. In the handshake a side that refuses what a frame says tells its
// peer why in an ErrorFrame, and returns the error. After it, a frame whose
// tag does not verify is an integrity failure: Read calls the IntegrityHook,
// so that the caller can put it on record, and returns CodeIntegrityFailure.
// The caller closes the connection.
//
// # Compatibility
//
// The layout of a frame, the eleven types, the order of the handshake and the
// derivation of the keys are those of wire 1.1. A change that a peer of 1.1
// cannot read (a mandatory field, a new frame type, another construction of
// the tag) takes a new version in MAGIC, an entry in CHANGELOG.md and the ADR
// that decides it. A new optional field does not: a field the decoder does not
// know is ignored.
package transport
