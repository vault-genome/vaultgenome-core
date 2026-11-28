// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// What a destination answers in place of a receipt, with nothing its TEE
// signed, is no word on the restore (finding A8-5): an answer that its
// restore failed, a refusal, a request it calls wrong — each Operational,
// whatever status or category it names, so that a custodian asks again
// and its run does not end on it. As first built such an answer was
// taken at its word: one 422, 403 or 400, from whoever sent it, ended the
// custodian's run and its process.
func TestHTTPTransport_AnAnswerNobodySignedIsNoWordOnTheRestore(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"a restore that failed":  {http.StatusUnprocessableEntity, `{"error":{"category":"integrity","code":"restore_failed","message":"restore failed: the bundle did not open"}}`},
		"a refusal":              {http.StatusForbidden, `{"error":{"category":"authority","code":"attestation_denied","message":"refused"}}`},
		"a request called wrong": {http.StatusBadRequest, `{"error":{"category":"structural","code":"field_value_invalid","message":"key_id required"}}`},
		"a status alone":         {http.StatusForbidden, `forbidden`},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		tx := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
		_, err := tx.FetchRestoreReceipt(context.Background(), srv.URL, "genome-x")
		srv.Close()
		require.Error(t, err, name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%s: %v", name, err)
	}
}
