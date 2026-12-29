// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"fmt"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/session_object"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// Default values used when Options leaves them unset.
const (
	DefaultTTL      = 5 * time.Minute
	DefaultIDPrefix = "sess-"
)

// Options configures an Issuer. Zero values fall back to package defaults.
type Options struct {
	// DefaultTTL is applied when IssueParams.TTL is 0. Defaults to
	// DefaultTTL (5m). Must be > 0 if set.
	DefaultTTL time.Duration

	// IDPrefix is prepended to the monotonic counter when generating
	// SessionIDs. Defaults to "sess-". Useful in tests for deterministic
	// prefixes per issuer.
	IDPrefix string
}

// Issuer issues, tracks, and invalidates TrustedSessions.
//
// It alone changes a SessionObject. internal/vault/orchestration asks it
// for a session once trust has admitted the peer, and to invalidate one
// that an incident or an abort ends.
//
// The Issuer keeps sessions in memory, keyed by SessionID, and writes none
// to disk.
//
// Concurrency: all public methods hold a single mutex.
type Issuer struct {
	mu sync.Mutex

	clock        shared_time.Clock
	signer       keys.Signer
	signingKID   ids.KeyID
	activePolicy ids.PolicyVersion

	defaultTTL time.Duration
	idPrefix   string
	counter    uint64

	sessions map[ids.SessionID]session_object.SessionObject
}

// NewIssuer constructs an Issuer that signs with signingKID (which must be
// registered in signer under PurposeSigningAuthority) and pins activePolicy
// into every issued session. clock is the monotonic time source.
//
// Both signer and clock must be non-nil; signingKID must be non-zero;
// activePolicy must be non-zero. These are invariants of the vault;
// violating them is a programming bug, not a runtime condition, and is
// surfaced as a structural error.
func NewIssuer(
	clock shared_time.Clock,
	signer keys.Signer,
	signingKID ids.KeyID,
	activePolicy ids.PolicyVersion,
	opts Options,
) (*Issuer, error) {
	if clock == nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"vault/session: clock is required",
			nil,
		)
	}
	if signer == nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"vault/session: signer is required",
			nil,
		)
	}
	if signingKID.IsZero() {
		return nil, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"vault/session: signing_key_id is required",
			nil,
		)
	}
	if activePolicy.IsZero() {
		return nil, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"vault/session: active policy_version is required",
			nil,
		)
	}

	ttl := opts.DefaultTTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl <= 0 {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"vault/session: DefaultTTL must be positive",
			nil,
		)
	}

	prefix := opts.IDPrefix
	if prefix == "" {
		prefix = DefaultIDPrefix
	}

	return &Issuer{
		clock:        clock,
		signer:       signer,
		signingKID:   signingKID,
		activePolicy: activePolicy,
		defaultTTL:   ttl,
		idPrefix:     prefix,
		sessions:     make(map[ids.SessionID]session_object.SessionObject),
	}, nil
}

// IssueParams bundles the caller-supplied inputs for a fresh session.
// PolicyVersion and SigningKeyID are not accepted here — they are
// authority concerns owned by the Issuer.
type IssueParams struct {
	// RequestID correlates the session back to the originating
	// RecoveryRequest. Required.
	RequestID ids.RequestID
	// GenomeID names the AI Genome the session will address. Required.
	GenomeID ids.GenomeID
	// TTL controls ExpiresAt = IssuedAt + TTL. Zero uses the Issuer's
	// DefaultTTL. Negative TTL is rejected.
	TTL time.Duration
}

// Issue produces a signed SessionObject bound to p.RequestID / p.GenomeID
// / the Issuer's active policy, with a freshly generated SessionID.
// The session is stored in the Issuer's in-memory map so subsequent
// Lookup/Invalidate can find it.
//
// The returned SessionObject is a defensive copy — mutating it does not
// affect the Issuer's stored record.
func (iss *Issuer) Issue(p IssueParams) (session_object.SessionObject, error) {
	if p.RequestID.IsZero() {
		return session_object.SessionObject{}, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"vault/session: request_id required",
			nil,
		)
	}
	if p.GenomeID.IsZero() {
		return session_object.SessionObject{}, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"vault/session: genome_id required",
			nil,
		)
	}
	if p.TTL < 0 {
		return session_object.SessionObject{}, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"vault/session: TTL must not be negative",
			nil,
		)
	}

	iss.mu.Lock()
	defer iss.mu.Unlock()

	ttl := p.TTL
	if ttl == 0 {
		ttl = iss.defaultTTL
	}

	now := iss.clock.Now().UTC()
	iss.counter++
	sid := ids.SessionID(fmt.Sprintf("%s%016d", iss.idPrefix, iss.counter))

	s := session_object.SessionObject{
		SchemaVersion: session_object.SchemaVersionCurrent,
		SessionID:     sid,
		RequestID:     p.RequestID,
		GenomeID:      p.GenomeID,
		PolicyVersion: iss.activePolicy,
		IssuedAt:      now,
		ExpiresAt:     now.Add(ttl),
		State:         session_object.StateActive,
		SigningKeyID:  iss.signingKID,
	}
	if err := s.SignWith(iss.signer); err != nil {
		return session_object.SessionObject{}, err
	}
	// Post-condition: session is now a well-formed, validatable record.
	if err := s.Validate(); err != nil {
		return session_object.SessionObject{}, err
	}

	iss.sessions[sid] = s
	iss.sweep(now)
	return s, nil
}

// sweep forgets every session that has been expired for longer than it
// lived. Nothing looks one up by then: its flow ended at the latest when
// its job timed out, and the job's view is on the store. So the issuer
// holds the sessions in flight and the recently expired, not one for
// every job it ever served. Called under iss.mu.
func (iss *Issuer) sweep(now time.Time) {
	for sid, s := range iss.sessions {
		if now.After(s.ExpiresAt.Add(s.ExpiresAt.Sub(s.IssuedAt))) {
			delete(iss.sessions, sid)
		}
	}
}

// Len is how many sessions the issuer holds: those in flight and the
// recently expired.
func (iss *Issuer) Len() int {
	iss.mu.Lock()
	defer iss.mu.Unlock()
	return len(iss.sessions)
}

// Lookup returns a copy of the stored session by ID. The bool is false
// if the session is unknown — never issued, or expired for longer than
// it lived and forgotten.
func (iss *Issuer) Lookup(sid ids.SessionID) (session_object.SessionObject, bool) {
	iss.mu.Lock()
	defer iss.mu.Unlock()
	s, ok := iss.sessions[sid]
	return s, ok
}

// Invalidate transitions the named session to StateInvalidated and
// re-signs it. The re-signed SessionObject replaces the stored record
// and is returned.
//
// Invalidation is idempotent: invalidating an already-invalidated session
// is a no-op that returns the stored (already invalidated) record without
// re-signing. This keeps incident handlers free to fire more than once
// without producing chains of indistinguishable signed objects.
//
// An unknown session returns an authority-classified error: invalidating
// something the vault never issued is a contract violation by the caller.
func (iss *Issuer) Invalidate(sid ids.SessionID) (session_object.SessionObject, error) {
	iss.mu.Lock()
	defer iss.mu.Unlock()

	s, ok := iss.sessions[sid]
	if !ok {
		return session_object.SessionObject{}, shared_errors.Authority(
			shared_errors.CodeRequiredFieldMissing,
			"vault/session: unknown session_id",
			nil,
		)
	}
	if s.State == session_object.StateInvalidated {
		return s, nil
	}

	s.State = session_object.StateInvalidated
	s.Signature = nil
	if err := s.SignWith(iss.signer); err != nil {
		return session_object.SessionObject{}, err
	}
	if err := s.Validate(); err != nil {
		return session_object.SessionObject{}, err
	}

	iss.sessions[sid] = s
	return s, nil
}
