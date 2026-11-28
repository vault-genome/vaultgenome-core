// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A file of the outbox is read within the bound its caller gives (finding
// A1-7): a shares file longer than any other answer the transport reads
// comes whole within its own, and one past the bound given is no answer.
func TestHTTPTransport_AnOutboxFileIsReadWithinItsOwnBound(t *testing.T) {
	file := bytes.Repeat([]byte{'s'}, maxResponseBytes+1<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(file) }))
	defer srv.Close()
	tr := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
	raw, err := tr.FetchOutboxFile(context.Background(), srv.URL, "gen-000001.genome.shares", int64(len(file)))
	require.NoError(t, err)
	require.Equal(t, file, raw)
	_, err = tr.FetchOutboxFile(context.Background(), srv.URL, "gen-000001.genome.shares", int64(len(file))-1)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "an answer past the bound given: %v", err)
	require.ErrorContains(t, err, "answered more than")
}
