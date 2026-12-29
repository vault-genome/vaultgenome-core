// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package client is the worker's half of the Return Path, which
// cmd/acp-compute runs. A Session serves one job: it runs the handshake
// of package transport on a dialed connection, waits for a JobRequest,
// opens its sealed components, hands them to the configured
// worker.Reconstructor, signs the output with the worker's key and sends
// it back.
//
// # Boundary
//
// The worker is no authority: what a session sends is a signed output, or
// why there is none. The package imports the wire (package transport),
// the Reconstructor's interface (package worker), the manifest's shape
// and internal/vault/keys, which holds the worker's own signing key and
// none of the authority's. It imports neither package server nor the
// packages that decide for the authority.
//
// # Sealed components
//
// A JobRequest carries its components as SealedMaterialRef entries: the
// nonce, the ciphertext and the AAD of AES-256-GCM, and the id of the key
// that opens them. An Opener, which the caller supplies, does so. The
// package knows that key by its id alone and not where it is kept. The
// daemon's Opener is its keystore, which holds the session sealing key
// that both hosts were provisioned with.
//
// # Component IDs
//
// The wire carries no ComponentID. The session derives one from the
// manifest ID and the component's place in the job (materialComponentID);
// the place is the SequenceIndex.
package client
