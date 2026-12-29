// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A wait for a frame that the connection's deadline ends has taken nothing
// from the wire, and what a wait has taken is read with its frame, once. A
// peer that has closed its side is seen by the wait as by Read.
func TestConn_AwaitLeavesTheWireWhole(t *testing.T) {
	t.Parallel()
	clientRW, serverRW, clientState, serverState := runLoopbackHandshake(t, newPeerTEEs(t))
	client, err := WrapConn(clientRW, clientState)
	require.NoError(t, err)
	server, err := WrapConn(serverRW, serverState)
	require.NoError(t, err)

	require.NoError(t, serverRW.SetReadDeadline(time.Unix(1, 0)))
	require.ErrorIs(t, server.Await(), os.ErrDeadlineExceeded)
	require.NoError(t, serverRW.SetReadDeadline(time.Now().Add(testHandshakeTimeout)))

	for _, waits := range []int{1, 2, 0, 1} {
		reason := "after waits: " + itoa(waits)
		require.NoError(t, client.WriteShutdown(reason, ""))
		for range waits {
			require.NoError(t, server.Await())
		}
		typ, body, err := server.Read()
		require.NoError(t, err)
		require.Equal(t, FrameTypeShutdown, typ)
		var got Shutdown
		require.NoError(t, DecodeBody(body, &got))
		require.Equal(t, reason, got.Reason)
	}

	require.NoError(t, client.Close())
	require.ErrorIs(t, server.Await(), ErrWireClosed)
	_, _, err = server.Read()
	require.ErrorIs(t, err, ErrWireClosed)
}

// cutWire gives what it holds in parts, with a deadline that ends the read
// after each, and then the end of the wire.
type cutWire struct {
	io.Writer
	parts [][]byte
	cut   bool // the part before was given whole
}

func (w *cutWire) Read(b []byte) (int, error) {
	if w.cut {
		w.cut = false
		return 0, os.ErrDeadlineExceeded
	}
	if len(w.parts) == 0 {
		return 0, io.EOF
	}
	n := copy(b, w.parts[0])
	if w.parts[0] = w.parts[0][n:]; len(w.parts[0]) == 0 {
		w.parts, w.cut = w.parts[1:], true
	}
	return n, nil
}

// A deadline that ends Read breaks no frame, wherever in the frame it comes:
// the next Read goes on from there, once, and the frame after it is read as
// any other. A frame that is wrong, or that the peer broke off, stays so.
func TestConn_ADeadlineBreaksNoFrame(t *testing.T) {
	t.Parallel()
	_, _, clientState, serverState := runLoopbackHandshake(t, newPeerTEEs(t))
	frame := func(reason string) []byte {
		var wire bytes.Buffer
		client, err := WrapConn(&wire, clientState)
		require.NoError(t, err)
		require.NoError(t, client.WriteShutdown(reason, ""))
		return wire.Bytes()
	}
	first, second := frame("the first"), frame("the second")
	reasonOf := func(typ FrameType, body []byte, err error) string {
		require.NoError(t, err)
		require.Equal(t, FrameTypeShutdown, typ)
		var got Shutdown
		require.NoError(t, DecodeBody(body, &got))
		return got.Reason
	}
	for at := 1; at < len(first); at++ {
		for _, wait := range []bool{false, true} {
			server, err := WrapConn(&cutWire{Writer: io.Discard, parts: [][]byte{first[:at], append(bytes.Clone(first[at:]), second...)}}, serverState)
			require.NoError(t, err)
			_, _, err = server.Read()
			require.ErrorIs(t, err, os.ErrDeadlineExceeded, "cut after %d of %d", at, len(first))
			if wait {
				require.NoError(t, server.Await(), "the frame has begun")
			}
			require.Equal(t, "the first", reasonOf(server.Read()), "cut after %d of %d", at, len(first))
			require.Equal(t, "the second", reasonOf(server.Read()))
		}

		server, err := WrapConn(&cutWire{Writer: io.Discard, parts: [][]byte{first[:at]}}, serverState)
		require.NoError(t, err)
		_, _, err = server.Read()
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		for range 2 {
			_, _, err = server.Read()
			require.Equal(t, CodeTruncatedFrame, shared_errors.CodeOf(err), "broken off after %d of %d: %v", at, len(first), err)
		}
	}

	wrong := bytes.Clone(first)
	wrong[0]++
	server, err := WrapConn(&cutWire{Writer: io.Discard, parts: [][]byte{wrong[:3], wrong[3:]}}, serverState)
	require.NoError(t, err)
	_, _, err = server.Read()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	for range 2 {
		_, _, err = server.Read()
		require.ErrorContains(t, err, "frame MAGIC mismatch")
	}
}
