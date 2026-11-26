// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"
)

// Every body a destination reads — a token's, a refusal's, a holding's,
// as a handshake's — is read within BodyReadTimeout: one that does not
// come is not waited for, and holds the connection no longer (finding
// A8-6).
func TestHTTPHandler_NoBodyThatDoesNotComeIsWaitedFor(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: l.receiver, BodyReadTimeout: 300 * stdtime.Millisecond})
	require.NoError(t, err)
	mux := http.NewServeMux()
	for p, f := range h.Routes() {
		mux.HandleFunc(p, f)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	for _, path := range []string{"/v1/crosscloud/token", "/v1/crosscloud/refusal", "/v1/crosscloud/holding"} {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		require.NoError(t, err)
		// Closed before the server is, whatever comes: a handler still
		// reading would hold the server's Close.
		t.Cleanup(func() { _ = conn.Close() })
		// The first bytes of the body come; the rest never does.
		_, err = io.WriteString(conn, "POST "+path+" HTTP/1.1\r\nHost: standby.test\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"schema_version\":")
		require.NoError(t, err)
		began := stdtime.Now()
		require.NoError(t, conn.SetReadDeadline(began.Add(10*stdtime.Second)))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err, "%s: the destination waited for a body that did not come", path)
		took := stdtime.Since(began)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, path)
		require.GreaterOrEqual(t, took, 250*stdtime.Millisecond, "%s: the destination did not wait for the body", path)
		require.Less(t, took, 5*stdtime.Second, path)
	}
}
