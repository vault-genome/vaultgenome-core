// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// PublicKeyResolver is a keys.Resolver over a map of KeyID →
// VerifyingKey. The authority keeps the public keys of its workers in
// it, from the registry of workers its configuration names.
//
// It stands beside vault/keys.InMemoryStore because that store holds
// key pairs: of a worker's key the authority has the public half only,
// which is all that verifying takes.
//
// Nothing changes it once it is made, so it is safe for concurrent use.
type PublicKeyResolver struct {
	entries map[ids.KeyID]keys.VerifyingKey
}

// NewPublicKeyResolver constructs a resolver over a copy of entries. It
// does not hold them to a purpose — that is the caller's responsibility —
// but Resolve does, as vault/keys.InMemoryStore does.
func NewPublicKeyResolver(entries map[ids.KeyID]keys.VerifyingKey) *PublicKeyResolver {
	r := &PublicKeyResolver{entries: make(map[ids.KeyID]keys.VerifyingKey, len(entries))}
	for k, v := range entries {
		r.entries[k] = v
	}
	return r
}

// Resolve implements keys.Resolver.
func (r *PublicKeyResolver) Resolve(kid ids.KeyID, want keys.Purpose) (keys.VerifyingKey, error) {
	vk, ok := r.entries[kid]
	if !ok {
		return keys.VerifyingKey{}, shared_errors.Authority(
			shared_errors.CodeRequiredFieldMissing,
			"returnpath/server: unknown worker kid on Resolve", nil)
	}
	if vk.Purpose != want {
		return keys.VerifyingKey{}, shared_errors.Integrity(
			shared_errors.CodeFieldValueInvalid,
			"returnpath/server: purpose mismatch on PublicKeyResolver.Resolve", nil)
	}
	return vk, nil
}

// Compile-time interface assertion.
var _ keys.Resolver = (*PublicKeyResolver)(nil)
