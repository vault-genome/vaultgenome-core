// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/server"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// WorkerRegistryFile is the on-disk JSON schema that lists every worker
// signing public key this vault accepts a CandidateOutputFrame
// signature from.
//
// The operator provisions it before sagvd starts: `acpctl provision`
// writes it, or each worker's `worker signing identity` log line (kid
// and pubkey_hex) is copied into it.
type WorkerRegistryFile struct {
	// Workers is the set of accepted worker signing keys.
	Workers []WorkerEntry `json:"workers"`
}

// WorkerEntry is one accepted worker's signing identity.
type WorkerEntry struct {
	// KeyID is the kid the worker sends on every
	// CandidateOutputFrame.WorkerSigningKeyID. Must be unique across
	// the registry.
	KeyID string `json:"kid"`

	// SigningPublicKeyHex is the raw public key in hex, of the length its
	// suite has: 32 bytes for ed25519. The worker's start-up log prints it
	// in the same form, so an operator can compare the two by eye.
	SigningPublicKeyHex string `json:"signing_pubkey_hex"`
	// Suite is the signature suite of the worker's key (ADR 0031): the
	// raw key in SigningPublicKeyHex is read under it. Absent, it is
	// ed25519.
	Suite string `json:"suite,omitempty"`

	// Note is a free-form operator comment. Ignored by sagvd.
	Note string `json:"note,omitempty"`
}

// LoadWorkerRegistry reads path, decodes it as a WorkerRegistryFile,
// and returns a ready-to-wire server.PublicKeyResolver.
//
// Every entry must have a kid of its own and a signing_pubkey_hex of
// the length its suite has, in a suite the profile accepts. Any failure
// aborts the whole load.
func LoadWorkerRegistry(path string, pol kms.SignaturePolicy) (*server.PublicKeyResolver, []WorkerEntry, error) {
	if path == "" {
		return nil, nil, errors.New("sagvd: workers.registry_path required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("sagvd: read worker registry %q: %w", path, err)
	}
	var file WorkerRegistryFile
	if err := safejson.Strict(b, &file); err != nil {
		return nil, nil, fmt.Errorf("sagvd: decode worker registry %q: %w", path, err)
	}
	if len(file.Workers) == 0 {
		return nil, nil, fmt.Errorf("sagvd: worker registry %q contains no entries", path)
	}

	entries := make(map[ids.KeyID]keys.VerifyingKey, len(file.Workers))
	outEntries := make([]WorkerEntry, 0, len(file.Workers))
	for i, w := range file.Workers {
		if strings.TrimSpace(w.KeyID) == "" {
			return nil, nil, fmt.Errorf("sagvd: worker registry entry %d: kid required", i)
		}
		pub, err := hex.DecodeString(w.SigningPublicKeyHex)
		if err != nil {
			return nil, nil, fmt.Errorf(
				"sagvd: worker registry entry %d (kid=%q): signing_pubkey_hex invalid hex: %w",
				i, w.KeyID, err)
		}
		suite, err := crypto.SuiteOrDefault(w.Suite)
		if err != nil {
			return nil, nil, fmt.Errorf("sagvd: worker registry entry %d (kid=%q): suite: %w", i, w.KeyID, err)
		}
		// A worker whose key the profile does not accept would have every
		// frame refused; it is refused here, at the registry, with the
		// reason (ADR 0031).
		if err := pol.CheckAcceptedKey(fmt.Sprintf("worker registry entry %d (kid=%q)", i, w.KeyID), suite); err != nil {
			return nil, nil, fmt.Errorf("sagvd: %w", err)
		}
		if len(pub) != suite.PublicKeySize() {
			return nil, nil, fmt.Errorf(
				"sagvd: worker registry entry %d (kid=%q): signing_pubkey_hex must decode to %d bytes for %s (got %d)",
				i, w.KeyID, suite.PublicKeySize(), suite, len(pub))
		}
		kid := ids.KeyID(w.KeyID)
		if _, dup := entries[kid]; dup {
			return nil, nil, fmt.Errorf(
				"sagvd: worker registry contains duplicate kid %q", w.KeyID)
		}
		entries[kid] = keys.VerifyingKey{
			KeyID:     kid,
			Purpose:   keys.PurposeSigningAuthority,
			Suite:     suite,
			PublicKey: pub,
		}
		outEntries = append(outEntries, w)
	}

	return server.NewPublicKeyResolver(entries), outEntries, nil
}
