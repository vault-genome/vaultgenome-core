// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// uploader posts bodies to POST /v1/genome/bundles through the Restorer's
// routes behind a real HTTP server, as acp-bootstrap serves them.
func uploader(t *testing.T, r *Restorer, token string) func(body io.Reader, contentLength int64, bearer, method string) (int, map[string]any) {
	t.Helper()
	mux := http.NewServeMux()
	for p, h := range r.Routes(token) {
		mux.HandleFunc(p, h)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return func(body io.Reader, contentLength int64, bearer, method string) (int, map[string]any) {
		req, err := http.NewRequest(method, srv.URL+"/v1/genome/bundles", body)
		require.NoError(t, err)
		if contentLength >= 0 {
			req.ContentLength = contentLength
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
}

// staged lists what the upload left in BundleDir besides stored bundles.
func staged(t *testing.T, dir string) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, ".upload-*"))
	require.NoError(t, err)
	return names
}

// noLimit is an answer over a connection that takes no limit to the time that a
// body may take to come.
type noLimit struct{ *httptest.ResponseRecorder }

func (noLimit) SetReadDeadline(time.Time) error { return errors.New("this connection takes none") }

// A bundle whose time cannot be bound is not read, and the log has why.
func TestUpload_OneWhoseTimeCannotBeBoundIsNotRead(t *testing.T) {
	f := newFixture(t)
	body := strings.NewReader("a bundle")
	w := noLimit{httptest.NewRecorder()}
	f.r.Routes("")["/v1/genome/bundles"](w, httptest.NewRequest(http.MethodPost, "/v1/genome/bundles", body))
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.Equal(t, len("a bundle"), body.Len(), "nothing of it is read")
	require.Contains(t, f.logs.String(), "genome bundle: cannot bound the time it may take to come")
	require.Contains(t, f.logs.String(), "this connection takes none")
	require.Empty(t, staged(t, f.bundles))
}

// One whose sender hangs up in the middle is no fault of this host: nothing of
// it is kept, and nothing of it is in the log.
func TestUpload_OneThatItsSenderCuts(t *testing.T) {
	f := newFixture(t)
	blob, _, _ := f.seal(map[string]string{"small.txt": "a genome"})
	w := httptest.NewRecorder()
	f.r.Routes("")["/v1/genome/bundles"](w, httptest.NewRequest(http.MethodPost, "/v1/genome/bundles",
		io.MultiReader(bytes.NewReader(blob[:len(blob)/2]), iotest.ErrReader(io.ErrUnexpectedEOF))))
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "the bundle did not arrive whole")
	require.Empty(t, staged(t, f.bundles))
	require.NotContains(t, f.logs.String(), "genome bundle")
}

// What a door cannot do for a reason of this host's own is in its log, with the
// reason, the first few times and then once a minute: who asks, asks again.
func TestRoutes_WhatThisHostCannotDoIsInItsLog(t *testing.T) {
	f := newFixture(t)
	clock := shared_time.NewFakeClock(time.Now())
	f.r.cfg.Clock = clock
	f.r.cfg.Earlier = func(string) (receipt.Signed, bool, error) {
		return receipt.Signed{}, false, errors.New("the log is gone")
	}
	require.NoError(t, os.Mkdir(filepath.Join(f.bundles, sentinel.HeartbeatFile), 0o700))
	routes := f.r.Routes("")
	asks := func(method, path string, body io.Reader) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		at, _, _ := strings.Cut(path, "?")
		routes[at](w, httptest.NewRequest(method, path, body))
		return w
	}
	for _, c := range []struct {
		line, because string
		ask           func() *httptest.ResponseRecorder
	}{
		{"genome outbox: cannot read\" file=heartbeat.json", "is not a regular file", func() *httptest.ResponseRecorder {
			return asks(http.MethodGet, "/v1/genome/outbox?name=heartbeat.json", nil)
		}},
		{"whether a restore here stands cannot be told\" key_id=genome-k", "the log is gone", func() *httptest.ResponseRecorder {
			return asks(http.MethodGet, "/v1/genome/receipt?key_id=genome-k", nil)
		}},
		{"genome bundle: cannot store\"", "no such file or directory", func() *httptest.ResponseRecorder {
			require.NoError(t, os.RemoveAll(f.bundles))
			return asks(http.MethodPost, "/v1/genome/bundles", strings.NewReader("a bundle"))
		}},
	} {
		f.logs.Reset()
		said := func() int {
			w := c.ask()
			require.Equal(t, http.StatusInternalServerError, w.Code, c.line)
			require.NotContains(t, w.Body.String(), c.because, "why is for this host's log")
			return strings.Count(f.logs.String(), "level=ERROR msg=\""+c.line)
		}
		for _, times := range []int{1, 2, 3, 3, 3} {
			require.Equal(t, times, said(), c.line)
		}
		require.Contains(t, f.logs.String(), c.because)
		clock.Step(time.Minute)
		require.Equal(t, 4, said(), c.line)
		require.Equal(t, 4, said(), c.line)
	}
}

// A bundle posted to a destination with no disk of its own (ADR 0036)
// lands as <sha256>.genome; a key released for it restores it.
func TestUpload_StoresTheBundleAndTheReleaseRestoresIt(t *testing.T) {
	f := newFixture(t)
	blob, dek, kid := f.seal(adapter)
	token := strings.Repeat("u", 32)
	post := uploader(t, f.r, token)

	code, out := post(bytes.NewReader(blob), int64(len(blob)), token, http.MethodPost)
	require.Equal(t, http.StatusCreated, code, out)
	sum := sha256.Sum256(blob)
	require.Equal(t, hex.EncodeToString(sum[:]), out["bundle_sha256"])
	require.Equal(t, kid, out["key_id"])
	require.EqualValues(t, len(blob), out["bytes"])
	stored, err := os.ReadFile(filepath.Join(f.bundles, hex.EncodeToString(sum[:])+".genome"))
	require.NoError(t, err)
	require.Equal(t, blob, stored)
	require.Empty(t, staged(t, f.bundles))

	f.release(kid, dek, "upload")
	f.r.work(context.Background())
	require.Equal(t, StateRestored, f.record(kid).State)

	// The same bytes again: already here, nothing new stored.
	code, out = post(bytes.NewReader(blob), int64(len(blob)), token, http.MethodPost)
	require.Equal(t, http.StatusOK, code, out)
	require.Equal(t, true, out["already_here"])
	require.Empty(t, staged(t, f.bundles))
}

// Another bundle for a key that already has one is refused: one key, one
// bundle, so the receipt's digest names the only candidate.
func TestUpload_RefusesASecondBundleForTheSameKey(t *testing.T) {
	f := newFixture(t)
	blob, _, kid := f.seal(adapter)
	post := uploader(t, f.r, "")
	code, _ := post(bytes.NewReader(blob), int64(len(blob)), "", http.MethodPost)
	require.Equal(t, http.StatusCreated, code)
	// The same header, other bytes after it.
	other := append(append([]byte(nil), blob...), 0x00)
	code, out := post(bytes.NewReader(other), int64(len(other)), "", http.MethodPost)
	require.Equal(t, http.StatusConflict, code, out)
	require.Contains(t, out["error"], "another bundle for key "+kid)
	require.Empty(t, staged(t, f.bundles))
}

func TestUpload_Refusals(t *testing.T) {
	f := newFixture(t)
	f.r.cfg.MaxBundleBytes = 64 << 10
	blob, _, _ := f.seal(map[string]string{"small.txt": "a genome small enough to pass the bound"})
	token := strings.Repeat("u", 32)
	post := uploader(t, f.r, token)

	for _, tc := range []struct {
		name     string
		body     []byte
		length   int64
		bearer   string
		method   string
		code     int
		contains string
	}{
		{"no_token", blob, int64(len(blob)), "", http.MethodPost, http.StatusUnauthorized, "bearer token"},
		{"wrong_token", blob, int64(len(blob)), strings.Repeat("x", 32), http.MethodPost, http.StatusUnauthorized, "bearer token"},
		{"get", nil, -1, token, http.MethodGet, http.StatusMethodNotAllowed, "method not allowed"},
		{"not_a_bundle", []byte("these bytes are not a sealed genome bundle"), -1, token, http.MethodPost, http.StatusBadRequest, "not a v3 genome bundle"},
		{"empty", []byte{}, 0, token, http.MethodPost, http.StatusBadRequest, "empty body"},
		{"declared_too_large", blob, 1 << 20, token, http.MethodPost, http.StatusRequestEntityTooLarge, "exceeds"},
		{"streamed_too_large", bytes.Repeat([]byte{1}, 65<<10), -1, token, http.MethodPost, http.StatusRequestEntityTooLarge, "exceeds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader
			if tc.body != nil {
				body = bytes.NewReader(tc.body)
			}
			length := tc.length
			if tc.name == "streamed_too_large" {
				// No Content-Length: the bound is enforced on the bytes read.
				body = io.MultiReader(bytes.NewReader(tc.body))
				length = -1
			}
			if tc.name == "declared_too_large" {
				body = io.MultiReader(bytes.NewReader(tc.body), bytes.NewReader(make([]byte, (1<<20)-len(tc.body))))
			}
			code, out := post(body, length, tc.bearer, tc.method)
			require.Equal(t, tc.code, code, out)
			require.Contains(t, out["error"], tc.contains)
			require.Empty(t, staged(t, f.bundles), "nothing is left half-written")
			names, _ := filepath.Glob(filepath.Join(f.bundles, "*.genome"))
			require.Empty(t, names, "nothing refused is stored")
		})
	}
}

// An upload that comes slowly holds no other: its body is read before
// anything is ordered, and only the look for another bundle of the key and
// the rename are taken one at a time. And it is cut once the time the
// server gives its answer has passed (finding A8-6).
func TestUpload_ASlowUploadHoldsNoOther(t *testing.T) {
	f := newFixture(t)
	f.r.cfg.BodyReadTimeout = 2 * time.Second
	mux := http.NewServeMux()
	for p, h := range f.r.Routes("") {
		mux.HandleFunc(p, h)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	post := func(body io.Reader, length int64) (int, error) {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/genome/bundles", body)
		if err != nil {
			return 0, err
		}
		req.ContentLength = length
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}
	blob, _, _ := f.seal(adapter)
	// The first upload sends the head of a bundle, and then nothing more.
	coming, sending := io.Pipe()
	t.Cleanup(func() { _ = sending.Close() })
	first := make(chan int, 1)
	go func() {
		code, err := post(coming, -1)
		if err != nil {
			code = -1
		}
		first <- code
	}()
	_, err := sending.Write(blob[:64])
	require.NoError(t, err)
	// The second, whole, is stored while the first is still coming.
	other, _, kid := f.seal(map[string]string{"other.txt": "another genome"})
	second := make(chan int, 1)
	go func() {
		code, err := post(bytes.NewReader(other), int64(len(other)))
		if err != nil {
			code = -1
		}
		second <- code
	}()
	select {
	case code := <-second:
		require.Equal(t, http.StatusCreated, code)
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("an upload waited for another that was still coming")
	}
	sum := sha256.Sum256(other)
	require.FileExists(t, filepath.Join(f.bundles, hex.EncodeToString(sum[:])+".genome"), kid)
	// The first is cut once its time has passed: answered that it did not
	// come in time, or its connection dropped.
	select {
	case code := <-first:
		require.True(t, code == http.StatusRequestTimeout || code == -1, "the slow upload came to %d", code)
	case <-time.After(10 * time.Second):
		t.Fatal("an upload that stopped coming was not cut")
	}
	require.Empty(t, staged(t, f.bundles), "nothing is left half-written")
}

func TestNew_RefusesANegativeBundleBound(t *testing.T) {
	f := newFixture(t)
	cfg := f.r.cfg
	cfg.MaxBundleBytes = -1
	_, err := New(cfg)
	require.ErrorContains(t, err, "MaxBundleBytes")
}
