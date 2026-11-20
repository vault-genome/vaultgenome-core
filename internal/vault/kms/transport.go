// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// HandshakeResponse is the destination's reply to a
// CrossCloudHandshakeRequest. The destination signs nothing here at
// the wire level (the response is authenticated by the embedded
// Evidence — only a TEE matching the declared kind can produce
// verifiable Evidence under the source-supplied nonce).
//
// Carrying the destination's claimed Measurement here is purely
// informational — the source authority's Verifier re-derives the
// Measurement from Evidence and uses that derived value as ground
// truth.
type HandshakeResponse struct {
	// Evidence is the destination's TEE-signed attestation blob,
	// produced under the source-supplied handshake nonce. Opaque
	// at this layer; the source's Verifier (resolved from
	// tee.Registry by DestinationTEEKind) parses it.
	Evidence []byte

	// MeasurementHint is the destination's claimed measurement
	// (32 bytes when present). Never trusted; used only for
	// diagnostic mismatch detection.
	MeasurementHint []byte

	// RecipientPublicKey is the key the destination TEE generated for
	// this handshake, under RecipientKeySuite. It is trusted only because
	// the Evidence was quoted over RecipientChallengeV2(suite, key,
	// nonce); the Coordinator verifies exactly that before wrapping
	// anything to it.
	RecipientPublicKey []byte

	// RecipientKeySuite is the KEM suite (ADR 0029) the destination chose
	// from the request's KEMSuites and generated RecipientPublicKey
	// under. The Coordinator refuses an answer under a suite its policy
	// does not accept, and one that names no suite at all.
	RecipientKeySuite string

	// Assembling is the ID of the key a destination that takes a genome
	// key in custodians' shares is assembling (ADR 0042, decision 6);
	// empty from any other destination. When it is set the Evidence was
	// quoted over RecipientChallengeV3, which commits to it, so that the
	// name is the attested destination's own.
	Assembling ids.KeyID

	// Words are the words of the sentinel's that such a destination's copy
	// of the outbox holds — its latest heartbeat, its report of a
	// compromise — each by its file's name and the SHA-256 of the file's
	// bytes. RecipientChallengeV3 commits to them as it does to
	// Assembling: a custodian whose own copy is behind takes the word the
	// attested destination named, and no other (decision 6). Empty from a
	// destination that holds none, and from one that names no key.
	Words []OutboxWord
}

// OutboxWord names a word of the sentinel's as a destination under
// custody holds it in its copy of the primary's outbox: the file, and the
// SHA-256 of its bytes — the word and its signatures together — in
// lower-case hex.
type OutboxWord struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// MaxOutboxWords bounds the words one handshake names: the sentinel has
// two kinds of word, and a destination names the latest of each.
const MaxOutboxWords = 4

// checkOutboxWords holds the words a destination named to their form:
// few, each a file's name and a SHA-256 in lower-case hex, no file twice.
func checkOutboxWords(words []OutboxWord) error {
	if len(words) > MaxOutboxWords {
		return fmt.Errorf("%d words of the sentinel's named; at most %d", len(words), MaxOutboxWords)
	}
	seen := map[string]bool{}
	for _, w := range words {
		switch {
		case w.Name == "" || len(w.Name) > 128:
			return fmt.Errorf("a word named %q: a file's name of 1 to 128 bytes", w.Name)
		case seen[w.Name]:
			return fmt.Errorf("the word %q is named twice", w.Name)
		case len(w.SHA256) != 2*sha256.Size || strings.ToLower(w.SHA256) != w.SHA256:
			return fmt.Errorf("the word %q: its digest is not a SHA-256 in lower-case hex", w.Name)
		}
		if _, err := hex.DecodeString(w.SHA256); err != nil {
			return fmt.Errorf("the word %q: its digest is not a SHA-256 in lower-case hex", w.Name)
		}
		seen[w.Name] = true
	}
	return nil
}

// Transport is the wire-delivery abstraction the Coordinator uses to
// reach a destination's CrossCloudReceiver. Production deployments
// implement this with TLS-mutual-authenticated HTTP/2; tests use
// in-memory mock implementations.
//
// Transport is intentionally minimal — the Coordinator handles all
// signing, audit-chain interaction, and policy enforcement; the
// transport only moves bytes.
type Transport interface {
	// SendHandshakeRequest dispatches a signed handshake request to
	// the destination at the given endpoint, blocking until the
	// destination's HandshakeResponse arrives or the context is
	// cancelled. Network and protocol errors surface as returned
	// errors.
	SendHandshakeRequest(
		ctx context.Context,
		endpoint string,
		req cchr.CrossCloudHandshakeRequest,
	) (HandshakeResponse, error)

	// SendKeyReleaseToken dispatches a signed token to the
	// destination at the given endpoint. The destination's response
	// is fire-and-forget at this layer — completion signalling is a
	// separate out-of-band channel. Production transports MAY return
	// an HTTP-style ack to the caller but the Coordinator does not
	// require it.
	SendKeyReleaseToken(
		ctx context.Context,
		endpoint string,
		token krt.KeyReleaseToken,
	) error

	// SendKeyReleaseRefusal dispatches a custodian's signed refusal of
	// the key the destination is assembling (ADR 0042, decision 6), in
	// place of a token, to the destination at the given endpoint. An
	// error says the destination did not take it: it counts nothing.
	SendKeyReleaseRefusal(
		ctx context.Context,
		endpoint string,
		refusal rr.ReleaseRefusal,
	) error
}
