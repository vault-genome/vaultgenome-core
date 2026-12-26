// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A signed question for a file of a chain goes to a fleet server as it
// is, and what the server answers is given to be read as it comes: the
// asker reads as much of it as the file may be, and an answer that stops
// short ends in an error where it stops.
func TestHTTPTransport_OpenCopy(t *testing.T) {
	t.Parallel()
	file := bytes.Repeat([]byte("a file of an outbox, as it stands. "), 300)
	var (
		sawPath, sawMethod, sawAuth, sawAccept string
		sawQuestion                            []byte
		answer                                 func(w http.ResponseWriter)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath, sawMethod, sawAuth, sawAccept = r.URL.Path, r.Method, r.Header.Get("Authorization"), r.Header.Get("Accept")
		sawQuestion, _ = io.ReadAll(r.Body)
		answer(w)
	}))
	t.Cleanup(srv.Close)
	tx := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client(), BearerToken: "secret-2026"})
	ctx := context.Background()
	question := []byte(`{"schema":"a question as it was signed"}`)

	// The file, whole.
	answer = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(file)
	}
	body, err := tx.OpenCopy(ctx, srv.URL, question)
	require.NoError(t, err)
	got, err := io.ReadAll(body)
	require.NoError(t, err)
	require.NoError(t, body.Close())
	require.Equal(t, file, got)
	require.Equal(t, "/v1/fleet/copy", sawPath)
	require.Equal(t, CopyPath, sawPath)
	require.Equal(t, http.MethodPost, sawMethod)
	require.Equal(t, "Bearer secret-2026", sawAuth)
	require.Equal(t, "application/octet-stream", sawAccept)
	require.Equal(t, question, sawQuestion)

	// An answer that stops short of what the server said it would send:
	// what came is read, and then the error.
	answer = func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", strconv.Itoa(len(file)))
		_, _ = w.Write(file[:1000])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	body, err = tx.OpenCopy(ctx, srv.URL, question)
	require.NoError(t, err)
	got, err = io.ReadAll(body)
	require.Error(t, err)
	require.NoError(t, body.Close())
	require.Equal(t, file[:1000], got)

	// The server holds no such file.
	answer = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"category":"operational","code":"resource_exhausted","message":"this server holds no such file of that chain"}}`))
	}
	body, err = tx.OpenCopy(ctx, srv.URL, question)
	require.ErrorIs(t, err, ErrCopyAbsent)
	require.NotErrorIs(t, err, ErrCopyRefused)
	require.Contains(t, err.Error(), "this server holds no such file of that chain")
	require.Nil(t, body)

	// Any other refusal is the server's own, and no absent file; and the
	// server that refuses is there.
	answer = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"category":"authority","code":"attestation_denied","message":"not one this server's policy names"}}`))
	}
	body, err = tx.OpenCopy(ctx, srv.URL, question)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrCopyAbsent)
	require.ErrorIs(t, err, ErrCopyRefused)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	require.Contains(t, err.Error(), "not one this server's policy names")
	require.Nil(t, body)

	// A server that cannot be reached.
	srv.Close()
	_, err = tx.OpenCopy(ctx, srv.URL, question)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrCopyRefused)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
}

// The answer is read within the transport's time for one request, and
// closing it ends the request: a server that goes on sending is not read
// for ever, and one whose answer its asker closed is told so.
func TestHTTPTransport_OpenCopyEndsWithItsRequest(t *testing.T) {
	t.Parallel()
	gone := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("the first bytes"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
		gone <- struct{}{}
	}))
	t.Cleanup(srv.Close)

	// Within the transport's time for one request.
	timed := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client(), RequestTimeout: 300 * time.Millisecond})
	body, err := timed.OpenCopy(context.Background(), srv.URL, []byte("{}"))
	require.NoError(t, err)
	_, err = io.ReadAll(body)
	require.Error(t, err)
	require.NoError(t, body.Close())
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("the server was not told that the request ended at its time")
	}

	// Closed by its asker, with no time set for a request.
	untimed := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
	body, err = untimed.OpenCopy(context.Background(), srv.URL, []byte("{}"))
	require.NoError(t, err)
	first := make([]byte, len("the first bytes"))
	_, err = io.ReadFull(body, first)
	require.NoError(t, err)
	require.Equal(t, "the first bytes", string(first))
	select {
	case <-gone:
		t.Fatal("the request ended while its answer was being read")
	case <-time.After(200 * time.Millisecond):
	}
	require.NoError(t, body.Close())
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("the server was not told that its asker closed the answer")
	}
}
