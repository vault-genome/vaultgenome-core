// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"syscall"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A handshake whose body is past 4 MiB — one that carries a long lineage
// — is read with one of two places (ADR 0042, decision 9): with both
// taken it is refused, before more of it is read, as one to come again; a
// handshake of a smaller body takes none and is read all the same; and
// the place is given back once the handshake is answered. The destination
// holds no more than two such bodies at once.
func TestHTTPHandler_AHandshakeOfALongBodyIsReadWithOneOfTwoPlaces(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: l.receiver})
	require.NoError(t, err)
	require.Equal(t, DefaultBodyReadTimeout, h.bodyRead)
	_, err = NewHTTPHandler(HTTPHandlerConfig{Receiver: l.receiver, BodyReadTimeout: -stdtime.Second})
	require.ErrorContains(t, err, "BodyReadTimeout must not be negative")

	post := func(size int) (*httptest.ResponseRecorder, wireRefusal) {
		t.Helper()
		w := httptest.NewRecorder()
		h.HandleHandshake(w, httptest.NewRequest(http.MethodPost, "/v1/crosscloud/handshake", bytes.NewReader(bytes.Repeat([]byte{'x'}, size))))
		var env wireRefusal
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
		return w, env
	}
	for range largeHandshakesAtOnce {
		h.large <- struct{}{}
	}
	w, env := post(maxBody + 1)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Equal(t, "1", w.Header().Get("Retry-After"))
	require.Equal(t, "operational", env.Error.Category, "a custodian comes again")
	require.Contains(t, env.Error.Message, "come again")
	w, env = post(maxBody)
	require.Equal(t, http.StatusBadRequest, w.Code, "a body of 4 MiB takes no place")
	require.Contains(t, env.Error.Message, "invalid JSON body")

	<-h.large
	for i := range 3 {
		w, env = post(maxBody + 1)
		require.Equal(t, http.StatusBadRequest, w.Code, "handshake %d, with a place free", i)
		require.Contains(t, env.Error.Message, "invalid JSON body", "handshake %d is read", i)
		require.Len(t, h.large, largeHandshakesAtOnce-1, "the place of handshake %d is given back once it is answered", i)
	}
}

// wireRefusal is the classified envelope the handler writes on refusal.
type wireRefusal struct {
	Error struct {
		Category string `json:"category"`
		Code     string `json:"code"`
		Message  string `json:"message"`
	} `json:"error"`
}

// A handshake's body that does not come within BodyReadTimeout is not
// waited for (ADR 0042, decision 9): the destination answers that the body
// could not be read, and holds the connection no longer.
func TestHTTPHandler_AHandshakeBodyThatDoesNotComeIsNotWaitedFor(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: l.receiver, BodyReadTimeout: 300 * stdtime.Millisecond})
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(h.HandleHandshake))
	t.Cleanup(srv.Close)
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	// The first bytes of the body come; the rest never does.
	began := stdtime.Now()
	_, err = io.WriteString(conn, "POST /v1/crosscloud/handshake HTTP/1.1\r\nHost: standby.test\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"schema_version\":")
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(began.Add(10*stdtime.Second)))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err, "the destination waited for a body that did not come")
	took := stdtime.Since(began)
	defer func() { _ = resp.Body.Close() }()
	var env wireRefusal
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&env))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Contains(t, env.Error.Message, "read body failed")
	require.GreaterOrEqual(t, took, 250*stdtime.Millisecond, "the destination did not wait for the body")
	require.Less(t, took, 5*stdtime.Second)
}

// Whoever is refused at a destination is told why, and nothing of where the
// destination keeps its files.
func TestWriteClassifiedError_LeavesOutWhatIsForThisHostAlone(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	writeClassifiedError(w, http.StatusUnprocessableEntity, shared_errors.Integrity("c", "not proved",
		shared_errors.Aside(&fs.PathError{Op: "open", Path: "/var/lib/vault/chip.der", Err: syscall.EACCES}, "; and nothing in /var/lib/vault")))
	require.JSONEq(t, `{"error":{"category":"integrity","code":"c","message":"integrity[c]: not proved: open chip.der: permission denied"}}`, w.Body.String())
}

// A handshake's body read whole leaves the connection to the server as it
// was: the time the body had to arrive does not run on while the handshake
// is answered, however long that takes. A read of the connection that ran
// out of that time would have the server take the connection for dead and
// end the context of the request being answered, and of every request after
// it on that connection; neither ends, and the connection serves the next
// request.
func TestHTTPHandler_AHandshakeBodyReadWholeLeavesTheConnectionAsItWas(t *testing.T) {
	t.Parallel()
	l := makeLineageFixture(t)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: l.receiver, BodyReadTimeout: 200 * stdtime.Millisecond})
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, release, err := h.readHandshakeBody(w, r)
		if err != nil {
			writeClassifiedError(w, http.StatusBadRequest, err)
			return
		}
		defer release()
		stdtime.Sleep(600 * stdtime.Millisecond) // answered after the body's time is out
		if err := r.Context().Err(); err != nil {
			body = append(body, " — its context ended: "+err.Error()...)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(stdtime.Now().Add(10*stdtime.Second)))
	r := bufio.NewReader(conn)
	for _, body := range []string{"the first", "the second"} {
		_, err := io.WriteString(conn, "POST /v1/crosscloud/handshake HTTP/1.1\r\nHost: standby.test\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
		require.NoError(t, err, body)
		resp, err := http.ReadResponse(r, nil)
		require.NoError(t, err, "%s request on the connection", body)
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err, body)
		require.Equal(t, http.StatusOK, resp.StatusCode, body)
		require.Equal(t, body, string(got))
		require.False(t, resp.Close, "the destination closes the connection after the %s request", body)
	}
}
