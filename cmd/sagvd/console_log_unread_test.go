// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/store"
	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// A log the console cannot read is no log without a stop on it: the serial
// on the record is the floor under which the console refuses a stop list,
// and a server started on a log it cannot read does not start believing it
// 0; the journal of a server that runs says it could not be read, and does
// not show what it read before as all there is.
func TestConsole_ALogItCannotReadIsNoLogWithoutAStop(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	status, raw := owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 1, false))
	require.Equal(t, http.StatusOK, status, string(raw))

	require.NoError(t, f.fx.audit.Close())
	status, raw = owner.do(t, http.MethodGet, "/v1/console/journal?from=0", nil)
	require.Equal(t, http.StatusInternalServerError, status, string(raw))
	require.Equal(t, "journal_unread", errCode(t, raw))

	cfg := DefaultConfig()
	cfg.Console, cfg.OperatorStop, cfg.Genome.BundleDir = ConsoleConfig{ListenAddress: "127.0.0.1:0", Dir: f.dir}, f.stop, f.fx.dir
	again, err := newConsoleServer(cfg, &materials{Producer: f.chip, Provider: tee.ProviderSimulated, tee: cfg.TEE}, f.fx.server, f.fx.queue, f.fx.audit,
		shared_time.NewSystemClock(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.Nil(t, again)
	require.ErrorContains(t, err, "the stop lists on the audit log")
	require.ErrorIs(t, err, store.ErrStoreClosed)
}
