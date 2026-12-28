// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"log/slog"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/store"
	"github.com/vault-genome/vaultgenome-core/internal/console"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// A log the console cannot read is no log with nothing on it: a server does
// not start on one, since it could not say which of its operator's orders
// were carried out; the journal of a server that runs says it could not be
// read, and does not show what it read before as all there is.
func TestConsole_ALogItCannotReadIsNoEmptyLog(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	logs := &syncBuffer{}
	f.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	status, raw := owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 1, false))
	require.Equal(t, http.StatusOK, status, string(raw))

	require.NoError(t, f.fx.audit.Close())
	status, raw = owner.do(t, http.MethodGet, "/v1/console/journal?from=0", nil)
	require.Equal(t, http.StatusInternalServerError, status, string(raw))
	require.Equal(t, "journal_unread", errCode(t, raw))
	require.Contains(t, logs.String(), "code=journal_unread err=")
	require.Contains(t, logs.String(), store.ErrStoreClosed.Error())

	again, err := newConsoleServer(f.cfg, f.srv.mat, f.fx.server, f.fx.queue, f.fx.audit, f.srv.stop, f.srv.cert, shared_time.NewSystemClock(), slog.New(slog.DiscardHandler))
	require.Nil(t, again)
	require.ErrorContains(t, err, "the move orders on the audit log")
	require.ErrorIs(t, err, store.ErrStoreClosed)
}
