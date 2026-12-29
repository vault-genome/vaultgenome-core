// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package server is the authority's half of the Return Path, which cmd/sagvd
// runs. A Session serves one job over one accepted connection: it runs the
// handshake of package transport, sends the JobRequest, waits for the worker's
// accept and for its CandidateOutputFrame, holds the frame to the job,
// verifies the worker's signature, and returns the output as a
// returnpath.CandidateOutput.
//
// # Boundary
//
// The package imports the wire (package transport) and internal/vault/keys,
// whose Resolver gives the key that the worker's signature verifies under. It
// does not import package client: the two halves meet in package transport
// alone, and either can change behind the wire without the other.
//
// # What goes on record
//
// The package writes no audit record. SessionConfig has hooks for what happens
// in a session: OnSessionOpened, OnIntegrityFailure, OnWorkerSignatureFailure
// and OnSessionClosed. A nil hook is allowed; an error is returned to the
// caller either way. cmd/sagvd logs each, and ends the job of a session whose
// frame or signature did not verify with an INCIDENT_DETECTED record.
package server
