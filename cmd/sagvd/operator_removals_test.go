// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The host gives a custodian's hearing what the operator's stop list
// removes, and the list as a record names it, reading it anew each
// time by the host's one reader of the list; a list it cannot read is an
// error, on which the hearing keeps what it holds — and so is a list older
// than one the host has gone by, whoever of the host went by it: the
// keepers' stop and the hearing's removals have one memory.
func TestOperatorRemovals_GiveWhatTheStopListRemoves(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	cfg := OperatorStopConfig{KeyID: "operator-test", PublicKeyPath: writeFile(t, dir, "op.pub", key.Public().Bytes), ListPath: filepath.Join(dir, "stop.json")}
	// A host does not start on a list it cannot read.
	_, err = openOperatorStop(cfg, kms.DefaultSignaturePolicy(), revocation.Newest{}, nil)
	require.ErrorContains(t, err, "list_path")

	digest := strings.Repeat("ab", 32)
	writeStopList(t, cfg.ListPath, key, revocation.List{Serial: 4, RemovedCustodians: []revocation.Removal{
		{PolicySerial: 7, PolicySHA256: digest, Place: 3, SigningKeyID: "authority-3"},
		{PolicySerial: 7, PolicySHA256: digest, Place: 1, SigningKeyID: "authority-1"},
	}})
	stop, err := openOperatorStop(cfg, kms.DefaultSignaturePolicy(), revocation.Newest{}, nil)
	require.NoError(t, err)
	read, stops := operatorRemovals(stop.list), failover.StopList(stop.list)
	got, err := read()
	require.NoError(t, err)
	list, err := stop.list()
	require.NoError(t, err)
	operator := sha256.Sum256(key.Public().Bytes)
	require.Equal(t, hearing.Removals{Serial: 4, SHA256: hex.EncodeToString(list.Digest()), KeyID: "operator-test", KeySHA256: hex.EncodeToString(operator[:]), Of: []hearing.Removal{
		{PolicySerial: 7, PolicySHA256: digest, Place: 1, ID: "authority-1"},
		{PolicySerial: 7, PolicySHA256: digest, Place: 3, ID: "authority-3"},
	}}, got)

	require.NoError(t, os.WriteFile(cfg.ListPath, []byte("{"), 0o644))
	_, err = read()
	require.Error(t, err, "a list that does not read")

	writeStopList(t, cfg.ListPath, key, revocation.List{Serial: 5})
	got, err = read()
	require.NoError(t, err)
	require.Equal(t, uint64(5), got.Serial, "the list is read anew each time")
	require.Empty(t, got.Of)

	// The keeper's stop goes by a newer list: an older one is then no list
	// to the hearing either.
	writeStopList(t, cfg.ListPath, key, revocation.List{Serial: 6, StopAll: true, Reason: "an intrusion is being looked into"})
	stopped, why, _, err := stops.Denies(tee.ProviderSimulated, nil)
	require.NoError(t, err)
	require.True(t, stopped)
	require.Contains(t, why, "an intrusion is being looked into")
	writeStopList(t, cfg.ListPath, key, revocation.List{Serial: 5})
	_, err = read()
	require.ErrorContains(t, err, "list serial 5 is older than serial 6 this host went by (rollback refused)")
	_, _, _, err = stops.Denies(tee.ProviderSimulated, nil)
	require.ErrorContains(t, err, "rollback refused", "a stop is not lifted by putting an earlier list back")
}
