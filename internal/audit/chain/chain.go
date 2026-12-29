// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package chain

import (
	"bytes"
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// Chain is the append-only, hash-linked audit log abstraction.
//
// Every decision the vault takes is an AuditEvent, signed under
// keys.PurposeSigningAudit and chained by SHA-256(canonical form of the
// event before it). The chain is verified offline: whoever has the audit
// verifying key and the events can walk it and find tampering, without
// the authority's keys and without anything of a session.
//
// Genesis convention: the first event's PrevHash is 32 zero bytes. Empty
// chain ⇒ Tip() returns 32 zero bytes.
type Chain interface {
	// Append seals evt into the chain:
	//
	//  1. Sets evt.PrevHash = Tip().
	//  2. Zeroes evt.Hash and evt.Signature.
	//  3. Calls evt.SignWith(signer), which computes Hash and Signature.
	//  4. Runs a full static Validate() as a post-condition.
	//  5. Advances the tip.
	//
	// Returns the sealed event (with PrevHash / Hash / Signature populated).
	// Concurrent appends serialize on the chain's internal mutex.
	Append(evt audit_event.AuditEvent, signer keys.Signer) (audit_event.AuditEvent, error)

	// Verify walks every event in order and checks:
	//
	//  - PrevHash of event i equals Hash of event i-1 (genesis equals zero).
	//  - Hash equals SHA-256 of canonical pre-image.
	//  - Signature verifies under SigningKeyID bound to PurposeSigningAudit.
	//
	// The first failure short-circuits with an Integrity-classified error.
	Verify(resolver keys.Resolver) error

	// Tip returns a fresh copy of the current chain tip (32 bytes). For an
	// empty chain it returns 32 zero bytes.
	Tip() []byte

	// Len returns the number of events currently in the chain.
	Len() int

	// EventAt returns a copy of the event at index idx. The bool is false
	// if idx is out of range; the error is that of a log that cannot be
	// read, which does not say that idx is out of range.
	EventAt(idx int) (audit_event.AuditEvent, bool, error)

	// Events returns a copy of every event in insertion order, or the
	// error of a log that cannot be read: a log it cannot read is no
	// empty log. Intended for export and bulk verification; for large
	// chains prefer streaming.
	Events() ([]audit_event.AuditEvent, error)
}

// seal links evt to tip and signs it: PrevHash = tip, Hash and Signature
// recomputed by SignWith, then a full static Validate as a
// post-condition — a malformed skeleton is refused, never inserted.
func seal(evt audit_event.AuditEvent, tip []byte, signer keys.Signer) (audit_event.AuditEvent, error) {
	// A fresh copy, so callers can't mutate stored events through a
	// shared backing array.
	evt.PrevHash = append([]byte(nil), tip...)
	// Clear any stale values — SignWith is the authority on Hash/Signature.
	evt.Hash = nil
	evt.Signature = nil
	if err := evt.SignWith(signer); err != nil {
		return audit_event.AuditEvent{}, err
	}
	if err := evt.Validate(); err != nil {
		return audit_event.AuditEvent{}, err
	}
	return evt, nil
}

// verifyLink checks one event of a walk, the i-th: it links to
// expectedPrev and carries a valid audit signature.
func verifyLink(i int, evt audit_event.AuditEvent, expectedPrev []byte, resolver keys.Resolver) error {
	if !bytes.Equal(evt.PrevHash, expectedPrev) {
		return shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("audit/chain: event #%d: prev_hash does not link to the previous event", i),
			nil,
		)
	}
	if err := evt.VerifySignature(resolver); err != nil {
		return shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("audit/chain: event #%d does not verify", i),
			err,
		)
	}
	return nil
}

// cloneEvent returns a deep copy of evt. The PrevHash, Hash, Signature,
// and Payload slices are copied so external mutation of the returned value
// cannot corrupt chain state.
func cloneEvent(evt audit_event.AuditEvent) audit_event.AuditEvent {
	cp := evt
	cp.PrevHash = append([]byte(nil), evt.PrevHash...)
	cp.Hash = append([]byte(nil), evt.Hash...)
	cp.Signature = append([]byte(nil), evt.Signature...)
	cp.Payload = append([]byte(nil), evt.Payload...)
	return cp
}
