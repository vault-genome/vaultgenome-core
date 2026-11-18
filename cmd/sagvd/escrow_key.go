// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// maxEscrowFileBytes bounds what is read as an escrow key file.
const maxEscrowFileBytes = 64 << 10

// Escrow key storage, as identity and the startup log name it.
const (
	escrowSourcePlaintext = "plaintext"
	escrowSourceSealed    = "sealed:" // followed by the TEE provider
	// escrowSourceDestroyed: a custodian destroyed the key when the
	// policy no longer had it keep the shares dealt to it (ADR 0042,
	// decision 9); the file holds the record of its public half.
	escrowSourceDestroyed = "destroyed"
)

// loadEscrowKey opens the escrow private key path names. The file is the
// one `sagvd escrow-provision` wrote — the key sealed to this host's TEE,
// opened here in memory and nowhere else — or, under the simulated TEE
// only, a plaintext key as `acpctl escrow keygen` writes it. A plaintext
// key on a hardware TEE is refused: the whole point of the chip is that
// the key is not on the disk (ADR 0016, KNOWN_ISSUES #11).
//
// A custodian destroys its escrow key when the policy no longer has it
// keep the shares dealt to it (ADR 0042, decision 9), and the record of
// the key's public half takes the file's place: the private key returned
// is then nil, and the public key is what the policy still names this
// host by.
func loadEscrowKey(path string, mat *materials) (*escrow.PrivateKey, escrow.PublicKey, string, error) {
	raw, err := readEscrowFile(path)
	if err != nil {
		return nil, escrow.PublicKey{}, "", fmt.Errorf("sagvd: key_escrow_path: %w", err)
	}
	if sharekeys.IsDestroyed(raw) {
		_, pub, err := sharekeys.ParseDestroyed(raw)
		if err != nil {
			return nil, escrow.PublicKey{}, "", fmt.Errorf("sagvd: key_escrow_path %q: %w", path, err)
		}
		return nil, pub, escrowSourceDestroyed, nil
	}
	if !escrow.IsSealed(raw) {
		if mat.Provider != tee.ProviderSimulated {
			return nil, escrow.PublicKey{}, "", fmt.Errorf("sagvd: key_escrow_path %q holds a plaintext escrow key; on tee.provider=%s the escrow key must be sealed to this host: run `sagvd escrow-provision` (ADR 0016)", path, mat.Provider)
		}
		priv, err := escrow.ReadPrivate(path)
		if err != nil {
			return nil, escrow.PublicKey{}, "", fmt.Errorf("sagvd: key_escrow_path: %w", err)
		}
		return priv, priv.PublicKey(), escrowSourcePlaintext, nil
	}
	sealed, err := escrow.ParseSealed(raw)
	if err != nil {
		return nil, escrow.PublicKey{}, "", fmt.Errorf("sagvd: key_escrow_path %q: %w", path, err)
	}
	sealer, err := mat.TEESealer()
	if err != nil {
		return nil, escrow.PublicKey{}, "", err
	}
	priv, err := sealed.Open(sealer, mat.Provider, mat.Producer.Measurement())
	if err != nil {
		return nil, escrow.PublicKey{}, "", fmt.Errorf("sagvd: key_escrow_path %q: %w", path, err)
	}
	return priv, priv.PublicKey(), escrowSourceSealed + sealed.TEE, nil
}

// logEscrowKey says at startup which escrow key this authority opens
// envelopes with and how it is kept — or that it had one and destroyed it.
func logEscrowKey(logger *slog.Logger, mat *materials) {
	switch {
	case mat.Escrow != nil:
		logger.Info("sagvd escrow key identity",
			"escrow_key", escrow.KeyTag(mat.Escrow.PublicKey()),
			"storage", mat.EscrowSource,
		)
		if mat.EscrowSource == escrowSourcePlaintext {
			logger.Warn("PLAINTEXT ESCROW KEY: key_escrow_path holds the escrow private key in the clear; accepted under the simulated TEE only — on hardware, seal it with `sagvd escrow-provision` (ADR 0016)")
		}
	case mat.EscrowSource == escrowSourceDestroyed:
		logger.Warn("ESCROW KEY DESTROYED: key_escrow_path holds the record of a key this host destroyed as a custodian (ADR 0042, decision 9); no envelope sealed to it opens here",
			"escrow_key", escrow.KeyTag(mat.EscrowPublic),
			"storage", mat.EscrowSource,
		)
	}
}

// escrowPublicFromFile reads the escrow public key from the file path
// names without unsealing anything: a sealed file carries it in the
// clear; a plaintext key file yields it by arithmetic.
func escrowPublicFromFile(path string) (escrow.PublicKey, string, error) {
	raw, err := readEscrowFile(path)
	if err != nil {
		return escrow.PublicKey{}, "", err
	}
	if sharekeys.IsDestroyed(raw) {
		_, pub, err := sharekeys.ParseDestroyed(raw)
		return pub, escrowSourceDestroyed, err
	}
	if !escrow.IsSealed(raw) {
		priv, err := escrow.ReadPrivate(path)
		if err != nil {
			return escrow.PublicKey{}, "", err
		}
		return priv.PublicKey(), escrowSourcePlaintext, nil
	}
	sealed, err := escrow.ParseSealed(raw)
	if err != nil {
		return escrow.PublicKey{}, "", err
	}
	pub, err := sealed.PublicKey()
	if err != nil {
		return escrow.PublicKey{}, "", err
	}
	return pub, escrowSourceSealed + sealed.TEE, nil
}

func readEscrowFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxEscrowFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxEscrowFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes: not an escrow key file", path, maxEscrowFileBytes)
	}
	return raw, nil
}
