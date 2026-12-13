// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A question to a fleet server goes as it is, to the server's statement
// route and under the transport's bearer token, and the answer comes back
// as it is: the transport reads neither. What the server refuses comes
// back as a refusal, and a server that is not there as no answer.
func TestHTTPTransport_FetchStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	refuse := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "Bearer tok":
			http.Error(w, "no", http.StatusUnauthorized)
		case r.Method != http.MethodPost || r.URL.Path != "/v1/crosscloud/statement":
			http.Error(w, "no such route", http.StatusNotFound)
		case refuse:
			http.Error(w, "one asker is answered once in 1s", http.StatusServiceUnavailable)
		default:
			question, _ := io.ReadAll(r.Body)
			_, _ = w.Write(append([]byte("the statement to "), question...))
		}
	}))
	defer srv.Close()
	tr := NewHTTPTransport(HTTPTransportConfig{BearerToken: "tok", HTTPClient: srv.Client()})

	raw, err := tr.FetchStatement(ctx, srv.URL, []byte("a signed question"))
	require.NoError(t, err)
	require.Equal(t, "the statement to a signed question", string(raw))
	// A base that ends in a slash is the same server.
	raw, err = tr.FetchStatement(ctx, srv.URL+"/", []byte("another"))
	require.NoError(t, err)
	require.Equal(t, "the statement to another", string(raw))

	refuse = true
	_, err = tr.FetchStatement(ctx, srv.URL, []byte("a signed question"))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a server that answers 503: %v", err)
	refuse = false

	stranger := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
	_, err = stranger.FetchStatement(ctx, srv.URL, []byte("a signed question"))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority), "no bearer token: %v", err)

	gone := srv.URL
	srv.Close()
	_, err = tr.FetchStatement(ctx, gone, []byte("a signed question"))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a server that is not there: %v", err)
}
