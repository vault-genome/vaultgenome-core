// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package idle

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every machine of this system that asks a server holds an idle connection
// for less time than the server does: a transport this system makes for
// Asker, net/http's own for its 90 s.
func TestIdle_EveryAskerHoldsAnIdleConnectionLessThanTheServer(t *testing.T) {
	t.Parallel()
	if Asker <= 0 || Asker >= Server {
		t.Fatalf("a transport of this system holds an idle connection %s, a server %s", Asker, Server)
	}
	own := http.DefaultTransport.(*http.Transport).IdleConnTimeout
	if own <= 0 || own >= Server {
		t.Fatalf("net/http's own transport holds an idle connection %s, a server of this system %s", own, Server)
	}
}

// An asker under Asker lets go of a connection that carries nothing before
// a server under Server does: the server reads the end of the connection,
// and its own time for it never comes. The same relation is taken at a
// sixtieth of the time: 0.5 s and 2 s.
func TestIdle_TheAskerLetsGoOfAnIdleConnectionFirst(t *testing.T) {
	t.Parallel()
	const scale = 60
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	watched := &watchedListener{Listener: ln, ended: make(chan error, 1)}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "an answer")
	}), ReadHeaderTimeout: time.Second, IdleTimeout: Server / scale}
	go func() { _ = srv.Serve(watched) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &http.Client{Transport: &http.Transport{IdleConnTimeout: Asker / scale}}
	resp, err := client.Post("http://"+ln.Addr().String()+"/", "application/octet-stream", strings.NewReader("a question"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(raw) != "an answer" {
		t.Fatalf("the answer: %q, %v", raw, err)
	}
	began := time.Now()
	select {
	case last := <-watched.ended:
		if !errors.Is(last, io.EOF) {
			t.Fatalf("the server let go of the idle connection itself after %s (%v): its asker could have written a request on it as it did", time.Since(began), last)
		}
	case <-time.After(Server/scale + 5*time.Second):
		t.Fatal("the idle connection was never let go of")
	}
}

// watchedListener hands the server connections that say, once closed, what
// the last read of the server's on them met.
type watchedListener struct {
	net.Listener
	ended chan error
}

func (l *watchedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &watchedConn{Conn: c, ended: l.ended}, nil
}

type watchedConn struct {
	net.Conn
	ended chan error
	mu    sync.Mutex
	last  error
	once  sync.Once
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		c.last = err
		c.mu.Unlock()
	}
	return n, err
}

func (c *watchedConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		last := c.last
		c.mu.Unlock()
		select {
		case c.ended <- last:
		default:
		}
	})
	return c.Conn.Close()
}
