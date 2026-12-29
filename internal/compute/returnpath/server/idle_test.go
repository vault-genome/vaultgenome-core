// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/transport"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A worker that is there when its job comes is given it: one that has said
// nothing, and one that has sent Heartbeats. The watch leaves no deadline on
// the connection: the job has none here, and the worker takes its time.
func TestWhileIdle_AWorkerThatIsThereGetsItsJob(t *testing.T) {
	t.Parallel()
	for name, beats := range map[string]int{"it says nothing": 0, "it sends Heartbeats": 3} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPeers(t)
			req := jobRequest(p)
			clientConn, serverConn := loopbackPair(t)
			said := make(chan struct{})
			done := worker(p, clientConn, false, func(c *transport.Conn) error {
				for range beats {
					if err := c.Write(transport.NewHeartbeat(time.Now())); err != nil {
						return err
					}
				}
				close(said)
				if _, _, err := c.Read(); err != nil {
					return err
				}
				time.Sleep(20 * lastLook)
				if err := c.Write(acceptFor(p, req)); err != nil {
					return err
				}
				return c.Write(signedOutput(t, p, req, []byte("restored")))
			})
			sess, err := Accept(serverConfig(p, serverConn))
			require.NoError(t, err)
			defer func() { _ = sess.Close() }()

			var waited error
			require.NoError(t, sess.WhileIdle(context.Background(), func(ctx context.Context) {
				select {
				case <-said:
				case <-time.After(testTimeout):
				}
				waited = ctx.Err()
			}))
			require.NoError(t, waited, "nothing ended the wait")
			out, err := sess.ServeOneJob(context.Background(), req)
			require.NoError(t, err)
			require.Equal(t, []byte("restored"), out.Bytes)
			require.NoError(t, <-done)
		})
	}
}

// A worker that goes while its session waits for a job ends the wait, and
// the session with it: it hangs up, its machine resets the connection, it
// says that it leaves, or it sends what a worker without a job does not.
func TestWhileIdle_AWorkerThatGoesEndsTheWait(t *testing.T) {
	t.Parallel()
	p := newPeers(t)
	for name, tc := range map[string]struct {
		goes func(raw net.Conn, c *transport.Conn) error
		left func(t *testing.T, err error)
	}{
		"it hangs up": {
			func(_ net.Conn, c *transport.Conn) error { return c.Close() },
			func(t *testing.T, err error) { require.ErrorIs(t, err, transport.ErrWireClosed) },
		},
		"its machine resets the connection": {
			func(raw net.Conn, c *transport.Conn) error {
				if err := raw.(*net.TCPConn).SetLinger(0); err != nil {
					return err
				}
				return c.Close()
			},
			func(t *testing.T, err error) { require.ErrorIs(t, err, syscall.ECONNRESET) },
		},
		"it says that it leaves": {
			func(_ net.Conn, c *transport.Conn) error { return c.WriteShutdown(transport.CodeShutdownNormal, "") },
			func(t *testing.T, err error) {
				requireClassified(t, err, shared_errors.CategoryOperational, transport.CodeShutdownNormal)
			},
		},
		"it takes a job that nobody gave it": {
			func(_ net.Conn, c *transport.Conn) error { return c.Write(acceptFor(p, jobRequest(p))) },
			func(t *testing.T, err error) {
				requireClassified(t, err, shared_errors.CategoryStructural, transport.CodeProtocolViolation)
			},
		},
		"it breaks a frame off": {
			func(raw net.Conn, c *transport.Conn) error {
				if _, err := raw.Write([]byte("R")); err != nil {
					return err
				}
				return c.Close()
			},
			func(t *testing.T, err error) { require.ErrorContains(t, err, "truncated frame at header") },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clientConn, serverConn := loopbackPair(t)
			done := worker(p, clientConn, false, func(c *transport.Conn) error { return tc.goes(clientConn, c) })
			sess, err := Accept(serverConfig(p, serverConn))
			require.NoError(t, err)
			defer func() { _ = sess.Close() }()

			ended := false
			left := sess.WhileIdle(context.Background(), func(ctx context.Context) {
				select {
				case <-ctx.Done():
					ended = true
				case <-time.After(testTimeout):
				}
			})
			require.True(t, ended, "the wait goes on without a worker")
			tc.left(t, left)
			require.NoError(t, <-done)
		})
	}
}

// partConn is a connection that sends the header of a frame and holds the rest
// of it back, once it is told to.
type partConn struct {
	net.Conn
	holds bool
	begun chan struct{}
	goOn  chan struct{}
}

func (c *partConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if c.holds {
		c.holds = false
		close(c.begun)
		<-c.goOn
	}
	return n, err
}

// A frame that has begun when the wait ends is read to its end, however late
// that comes: a worker that sent a Heartbeat is there and does its job, one
// that said that it leaves is given none, and one that never ends its frame is
// not waited for without an end.
func TestWhileIdle_AFrameThatHasBegunAsTheWaitEnds(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		says any
		ends bool
		left func(t *testing.T, err error)
	}{
		"a Heartbeat": {transport.NewHeartbeat(time.Now()), true, nil},
		"a Shutdown": {transport.NewShutdown(time.Now(), transport.CodeShutdownNormal, ""), true, func(t *testing.T, err error) {
			requireClassified(t, err, shared_errors.CategoryOperational, transport.CodeShutdownNormal)
		}},
		"a frame without an end": {transport.NewHeartbeat(time.Now()), false, func(t *testing.T, err error) {
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.ErrorContains(t, err, "reading from a worker that has no job")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPeers(t)
			req := jobRequest(p)
			clientConn, serverConn := loopbackPair(t)
			part := &partConn{Conn: clientConn, begun: make(chan struct{}), goOn: make(chan struct{})}
			done := worker(p, part, false, func(c *transport.Conn) error {
				part.holds = true
				if err := c.Write(tc.says); err != nil || tc.left != nil {
					return err
				}
				if _, _, err := c.Read(); err != nil {
					return err
				}
				if err := c.Write(acceptFor(p, req)); err != nil {
					return err
				}
				return c.Write(signedOutput(t, p, req, []byte("restored")))
			})
			sess, err := Accept(serverConfig(p, serverConn))
			require.NoError(t, err)
			defer func() { _ = sess.Close() }()
			sess.look = time.Second // no machine is so busy that it does not come to look
			if !tc.ends {
				sess.cfg.HandshakeTimeout = 20 * lastLook
				defer close(part.goOn)
			}

			left := sess.WhileIdle(context.Background(), func(context.Context) {
				<-part.begun
				if tc.ends {
					time.AfterFunc(sess.look+20*lastLook, func() { close(part.goOn) }) // the look is over by then
				}
			})
			if tc.left != nil {
				tc.left(t, left)
				return
			}
			require.NoError(t, left)
			out, err := sess.ServeOneJob(context.Background(), req)
			require.NoError(t, err)
			require.Equal(t, []byte("restored"), out.Bytes)
			require.NoError(t, <-done)
		})
	}
}

// A worker that sends one Heartbeat after another holds no job back: the look
// at the wire after the wait has its end.
func TestWhileIdle_HeartbeatsWithoutAPauseHoldNoJobBack(t *testing.T) {
	t.Parallel()
	p := newPeers(t)
	clientConn, serverConn := loopbackPair(t)
	served := make(chan struct{})
	done := worker(p, clientConn, false, func(c *transport.Conn) error {
		for {
			select {
			case <-served:
				return nil
			default:
				if err := c.Write(transport.NewHeartbeat(time.Now())); err != nil {
					return err
				}
			}
		}
	})
	sess, err := Accept(serverConfig(p, serverConn))
	require.NoError(t, err)
	defer func() { _ = sess.Close() }()
	sess.look = 60 * lastLook // longer than any pause between two of them
	left := make(chan error, 1)
	go func() { left <- sess.WhileIdle(context.Background(), func(context.Context) {}) }()
	select {
	case err := <-left:
		require.NoError(t, err)
	case <-time.After(testTimeout):
		t.Error("the look goes on as long as Heartbeats come")
	}
	close(served)
	require.NoError(t, <-done)
}

// lateConn is a connection whose reader has not come to what is on the wire
// when a deadline ends its read, as on a busy machine: it gives that to the
// reads after.
type lateConn struct {
	net.Conn
	late  atomic.Bool
	ended chan struct{}
}

func (c *lateConn) SetReadDeadline(t time.Time) error {
	if c.late.CompareAndSwap(true, false) {
		close(c.ended)
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *lateConn) Read(b []byte) (int, error) {
	if c.late.Load() {
		<-c.ended
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Read(b)
}

// A job that is found as its worker goes is not given to it, though the watch
// had not come to what is on the wire: the end of the connection, or what a
// worker without a job does not send.
func TestWhileIdle_AJobFoundAsTheWorkerGoes(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		goes func(raw net.Conn, c *transport.Conn) error
		left string
	}{
		"it has hung up": {func(raw net.Conn, _ *transport.Conn) error { return raw.Close() }, transport.ErrWireClosed.Error()},
		"it has hung up after a Heartbeat": {func(raw net.Conn, c *transport.Conn) error {
			return errors.Join(c.Write(transport.NewHeartbeat(time.Now())), raw.Close())
		}, transport.ErrWireClosed.Error()},
		"it speaks otherwise": {func(raw net.Conn, _ *transport.Conn) error {
			_, err := raw.Write([]byte("GET / HTTP/1.1"))
			return err
		}, "frame MAGIC mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPeers(t)
			clientConn, serverConn := loopbackPair(t)
			done := worker(p, clientConn, false, func(c *transport.Conn) error { return tc.goes(clientConn, c) })
			late := &lateConn{Conn: serverConn, ended: make(chan struct{})}
			sess, err := Accept(serverConfig(p, late))
			require.NoError(t, err)
			defer func() { _ = sess.Close() }()
			sess.look = time.Second // no machine is so busy that it does not come to look
			require.NoError(t, <-done)

			late.late.Store(true)
			var waited error
			left := sess.WhileIdle(context.Background(), func(ctx context.Context) { waited = ctx.Err() })
			require.NoError(t, waited, "the watch has seen nothing yet")
			require.ErrorContains(t, left, tc.left)
		})
	}
}

// A wait that ends without a job, by its own context, leaves the session to
// be closed as it should be: the worker is there, and hears the Shutdown.
func TestWhileIdle_AWaitThatEndsWithoutAJob(t *testing.T) {
	t.Parallel()
	p := newPeers(t)
	clientConn, serverConn := loopbackPair(t)
	heard := make(chan transport.FrameType, 1)
	done := worker(p, clientConn, false, func(c *transport.Conn) error {
		typ, _, err := c.Read()
		heard <- typ
		return err
	})
	sess, err := Accept(serverConfig(p, serverConn))
	require.NoError(t, err)
	defer func() { _ = sess.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.NoError(t, sess.WhileIdle(ctx, func(ctx context.Context) { <-ctx.Done() }))
	require.NoError(t, sess.WriteShutdown(transport.CodeShutdownNormal, "no work pending"))
	require.NoError(t, <-done)
	require.Equal(t, transport.FrameTypeShutdown, <-heard)
}
