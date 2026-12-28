// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// Without a client of its own the transport uses a standard one; with one
// it keeps what it was given — its transport and its timeout, the token
// and the timeout of a request too —, in a copy that follows no redirect:
// the client it was given is not changed.
func TestNewHTTPTransport_KeepsWhatItIsGiven(t *testing.T) {
	t.Parallel()
	tx := NewHTTPTransport(HTTPTransportConfig{})
	require.Nil(t, tx.httpClient.Transport)
	require.Zero(t, tx.httpClient.Timeout)
	require.NotNil(t, tx.httpClient.CheckRedirect)
	require.Empty(t, tx.bearerToken)
	require.Zero(t, tx.timeout)

	own := &http.Client{Transport: &http.Transport{}, Timeout: stdtime.Second}
	tx = NewHTTPTransport(HTTPTransportConfig{HTTPClient: own, BearerToken: "tok", RequestTimeout: 3 * stdtime.Second})
	require.Same(t, own.Transport, tx.httpClient.Transport)
	require.Equal(t, stdtime.Second, tx.httpClient.Timeout)
	require.NotNil(t, tx.httpClient.CheckRedirect)
	require.Nil(t, own.CheckRedirect, "the client it was given is changed")
	require.Equal(t, "tok", tx.bearerToken)
	require.Equal(t, 3*stdtime.Second, tx.timeout)
}

// An answer past the most the transport reads is no answer (finding
// A8-5): it is not read on, and the custodian asks again. As first built
// the transport read whatever came, without bound.
func TestHTTPTransport_AnAnswerPastItsBoundIsNone(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxResponseBytes+1))
	}))
	t.Cleanup(srv.Close)
	tx := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
	_, err := tx.SendHandshakeRequest(context.Background(), srv.URL, cchr.CrossCloudHandshakeRequest{})
	require.ErrorContains(t, err, fmt.Sprintf("answered more than %d bytes", maxResponseBytes))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
}

// The transport follows no redirect (finding A8-5, with A4-7): the
// destination is the endpoint the policy names, and an answer that sends
// the custodian elsewhere is an answer — not a 2xx, so no answer it can
// use — and not a place it goes.
func TestHTTPTransport_FollowsNoRedirect(t *testing.T) {
	t.Parallel()
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	tx := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
	_, err := tx.SendHandshakeRequest(context.Background(), srv.URL, cchr.CrossCloudHandshakeRequest{})
	require.ErrorContains(t, err, "returned HTTP 307")
	_, err = tx.FetchRestoreReceipt(context.Background(), srv.URL, "genome-x")
	require.ErrorContains(t, err, "returned HTTP 307")
	require.Zero(t, elsewhere.Load(), "a redirect was followed")
}

// An endpoint that is not a URL is refused before any connection is
// attempted, on every path the transport serves.
func TestHTTPTransport_RefusesAnEndpointThatIsNotAURL(t *testing.T) {
	t.Parallel()
	tx := NewHTTPTransport(HTTPTransportConfig{HTTPClient: &http.Client{Timeout: 200 * stdtime.Millisecond}})
	const bad = "http://[::1]:not-a-port"
	calls := map[string]func() error{
		"handshake": func() error {
			_, err := tx.SendHandshakeRequest(context.Background(), bad, cchr.CrossCloudHandshakeRequest{})
			return err
		},
		"token":   func() error { return tx.SendKeyReleaseToken(context.Background(), bad, krt.KeyReleaseToken{}) },
		"receipt": func() error { _, err := tx.FetchRestoreReceipt(context.Background(), bad, "dek-1"); return err },
	}
	for name, call := range calls {
		err := call()
		require.Error(t, err, name)
		require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err), name)
		require.Equal(t, shared_errors.CodeFieldValueInvalid, shared_errors.CodeOf(err), name)
		require.ErrorContains(t, err, "build request failed", name)
	}
}

// A 200 whose body is not the handshake answer is a structural refusal:
// the transport does not guess at Evidence.
func TestHTTPTransport_RefusesAHandshakeAnswerThatIsNotJSON(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>not the handshake</html>"))
	}))
	t.Cleanup(srv.Close)
	tx := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
	resp, err := tx.SendHandshakeRequest(context.Background(), srv.URL, cchr.CrossCloudHandshakeRequest{})
	require.Empty(t, resp.Evidence)
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
	require.Equal(t, shared_errors.CodeFieldValueInvalid, shared_errors.CodeOf(err))
	require.ErrorContains(t, err, "decode response failed")
}

// A destination that announces more body than it sends is an operational
// failure to retry, not an answer.
func TestHTTPTransport_ReportsATruncatedAnswer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		require.True(t, ok)
		conn, _, err := hj.Hijack()
		require.NoError(t, err)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"evidence\":"))
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	tx := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
	err := tx.SendKeyReleaseToken(context.Background(), srv.URL, krt.KeyReleaseToken{})
	require.Equal(t, shared_errors.CategoryOperational, shared_errors.CategoryOf(err))
	require.Equal(t, shared_errors.CodeResourceExhausted, shared_errors.CodeOf(err))
	require.ErrorContains(t, err, "read response body failed")
}

// A long error body is quoted within 256 bytes, in one line, by how it begins
// and how it ends; an envelope whose
// category is not one of ours is classified by its status instead.
func TestClassifyHTTPError_SnippetAndUnknownCategory(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 200) + "\n" + strings.Repeat("y", 200)
	err := classifyHTTPError(http.StatusBadGateway, []byte("  "+long+"  "), "https://x")
	require.Equal(t, shared_errors.CategoryOperational, shared_errors.CategoryOf(err))
	require.ErrorContains(t, err, "returned HTTP 502: "+strings.Repeat("x", 166)+" … "+strings.Repeat("y", 85))
	require.NotContains(t, err.Error(), strings.Repeat("x", 167))
	err = classifyHTTPError(http.StatusBadGateway, []byte("<html>\r\n  <b>no\xffway</b>\n"), "https://x")
	require.ErrorContains(t, err, "returned HTTP 502: <html> <b>no\uFFFDway</b>")

	exact := strings.Repeat("y", 256)
	err = classifyHTTPError(http.StatusBadGateway, []byte(exact), "https://x")
	require.ErrorContains(t, err, exact)
	require.NotContains(t, err.Error(), "…")

	err = classifyHTTPError(http.StatusForbidden, []byte(`{"error":{"category":"cosmic","code":"c1","message":"m"}}`), "https://x")
	require.Equal(t, shared_errors.CategoryAuthority, shared_errors.CategoryOf(err))
	require.Equal(t, shared_errors.CodeAttestationDenied, shared_errors.CodeOf(err))
	require.ErrorContains(t, err, "HTTP 403")

	err = classifyHTTPError(http.StatusUnprocessableEntity, []byte(`{"error":{"category":"integrity","message":"no code"}}`), "https://x")
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
	require.Equal(t, shared_errors.CodeSignatureInvalid, shared_errors.CodeOf(err), "an envelope without a code is classified by status")
}
