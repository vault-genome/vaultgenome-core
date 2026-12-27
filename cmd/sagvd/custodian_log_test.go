// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// What reads a custodian's log often — its board, its copier, the ring's
// progress, at every count — reads it by its file and the audit key's
// public half alone: with the audit key's own file gone once the host
// stood, the log still reads, whole; under another public key it does not.
func TestCustodianHost_ReadsItsLogWithNothingSecret(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	_, pol := f.ringPolicy(t, "failover-fleet-mine.json", f.mine(t, 2))
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	custodianKeys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	h, err := newCustodianHost(f.cfg, clock, mat, pol, custodianKeys, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	require.NoError(t, err)

	// An act on the log signs a record into it: what a read verifies.
	xcc, err := LoadCrossCloudMaterials(f.cfg, clock)
	require.NoError(t, err)
	_, err = xcc.AuditEmitter.Emit(audit_event.KindCrossCloudHandshakeInitiated, []byte(`{}`), "", "", "")
	require.NoError(t, err)
	written := audittest.Events(t, xcc.AuditChain)
	require.NoError(t, xcc.Close())
	require.NotEmpty(t, written)

	require.NoError(t, os.Remove(f.cfg.Keys.AuditSigning.SeedPath))
	events, err := h.readLog()
	require.NoError(t, err, "a read of the log needs nothing secret")
	require.Equal(t, written, events)

	suite, err := f.cfg.Keys.AuditSigning.signatureSuite()
	require.NoError(t, err)
	other, err := crypto.GenerateSigningKey(suite, nil)
	require.NoError(t, err)
	h.auditKeys = auditKeyResolver{key: keys.VerifyingKey{KeyID: ids.KeyID(f.cfg.Keys.AuditSigning.KeyID), Purpose: keys.PurposeSigningAudit,
		Suite: suite, PublicKey: other.Public().Bytes}}
	_, err = h.readLog()
	require.Error(t, err, "under another public key the log does not read")

	// A custodian that cannot read which stop lists its log names does not
	// start.
	require.NoError(t, os.WriteFile(f.cfg.CrossCloud.AuditLogPath, []byte("no log"), 0o600))
	_, err = newCustodianHost(f.cfg, clock, mat, pol, custodianKeys, slog.New(slog.DiscardHandler))
	require.ErrorContains(t, err, "the stop lists on this host's audit log")
}
