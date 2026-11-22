// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The host gives a custodian's hearing what the operator's stop list
// removes, and the list by its serial and digest, reading it anew each
// time; a list it cannot read is an error, on which the hearing keeps what
// it holds.
func TestOperatorRemovals_GiveWhatTheStopListRemoves(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	cfg := OperatorStopConfig{KeyID: "operator-test", PublicKeyPath: writeFile(t, dir, "op.pub", key.Public().Bytes), ListPath: filepath.Join(dir, "stop.json")}
	read := operatorRemovals(cfg, kms.DefaultSignaturePolicy())
	_, err = read()
	require.ErrorContains(t, err, "list_path")

	digest := strings.Repeat("ab", 32)
	writeStopList(t, cfg.ListPath, key, revocation.List{Serial: 4, RemovedCustodians: []revocation.Removal{
		{PolicySerial: 7, PolicySHA256: digest, Place: 3, SigningKeyID: "authority-3"},
		{PolicySerial: 7, PolicySHA256: digest, Place: 1, SigningKeyID: "authority-1"},
	}})
	got, err := read()
	require.NoError(t, err)
	list, err := loadOperatorStop(cfg, kms.DefaultSignaturePolicy())
	require.NoError(t, err)
	require.Equal(t, hearing.Removals{Serial: 4, SHA256: hex.EncodeToString(list.Digest()), Of: []hearing.Removal{
		{PolicySerial: 7, PolicySHA256: digest, Place: 1, ID: "authority-1"},
		{PolicySerial: 7, PolicySHA256: digest, Place: 3, ID: "authority-3"},
	}}, got)

	writeStopList(t, cfg.ListPath, key, revocation.List{Serial: 5})
	got, err = read()
	require.NoError(t, err)
	require.Equal(t, uint64(5), got.Serial, "the list is read anew each time")
	require.Empty(t, got.Of)
}
