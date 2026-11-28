// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// A handshake's body that does not come within the time the server gives
// its answer (http.write_timeout_seconds) is not waited for (ADR 0042,
// decision 9): the destination reads it that long, and holds the
// connection no longer.
func TestDaemon_AHandshakeBodyThatDoesNotComeIsNotWaitedFor(t *testing.T) {
	dst := newDestination(t)
	cfg := dst.config()
	cfg.HTTP.WriteTimeoutSeconds = 1
	r := start(t, cfg)

	conn, err := net.Dial("tcp", r.d.apiLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	head := "POST /v1/crosscloud/handshake HTTP/1.1\r\nHost: standby.test\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n"
	if cfg.HTTP.BearerToken != "" {
		head += "Authorization: Bearer " + cfg.HTTP.BearerToken + "\r\n"
	}
	// The first bytes of the body come; the rest never does.
	if _, err := io.WriteString(conn, head+"\r\n{\"schema_version\":"); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if err := conn.SetReadDeadline(began.Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(conn)
	took := time.Since(began)
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		t.Fatalf("the destination held the connection %v, waiting for a body that did not come", took.Round(time.Millisecond))
	case took < 800*time.Millisecond:
		t.Fatalf("the destination let the connection go after %v, before the body's time was out: it did not wait for the body", took.Round(time.Millisecond))
	case took > 5*time.Second:
		t.Fatalf("the destination held the connection %v; the body's time is 1 s", took.Round(time.Millisecond))
	}
}
