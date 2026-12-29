// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath"
	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/server"
	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/transport"
	"github.com/vault-genome/vaultgenome-core/internal/compute/worker"
	"github.com/vault-genome/vaultgenome-core/internal/compute/worker/workertest"
	rjm "github.com/vault-genome/vaultgenome-core/internal/contracts/reconstruction_job_manifest"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A job the worker cannot serve — here its sealed material names a key
// the worker does not hold — is rejected to the vault and counted as a
// failure, and does not make the worker ready; the loop goes on to the
// next dial and stops when told.
func TestDaemon_JobFailure_IsRejectedAndCounted(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	f.cfg.Vault.Address = lis.Addr().String()

	req := f.buildJobRequest([][]byte{[]byte("alpha-bytes")})
	req.SealedMaterial[0].RecipientKeyID = "session-seal-unknown"
	require.NoError(t, req.Validate())
	srvCh := f.stubServer(lis, req)
	daemon := tlsDaemon(t, f)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- daemon.Run(ctx) }()

	sr := <-srvCh
	require.Error(t, sr.err, "the vault hears the rejection")
	require.Empty(t, sr.cand.Bytes)
	failed := func() bool { return daemon.metrics.jobsTotal.Value(Label{Name: "outcome", Value: "fail"}) == 1 }
	require.Eventually(t, failed, daemonTestTimeout, 10*time.Millisecond, "the failed job is counted")
	require.EqualValues(t, 1, daemon.metrics.sessionsOpened.Value(), "the handshake itself completed")
	require.EqualValues(t, 0, daemon.metrics.jobsTotal.Value(Label{Name: "outcome", Value: "success"}))
	require.False(t, daemon.health.IsReady(), "a failed job does not make the worker ready")

	cancel()
	select {
	case err := <-runErrCh:
		require.NoError(t, err, "a shutdown is a clean stop")
	case <-time.After(daemonTestTimeout):
		t.Fatal("daemon did not return within timeout after cancel")
	}
}

// After a job the worker pauses before its next dial; a shutdown during
// the pause ends it at once, with no further dial attempted.
func TestDaemon_IdlePauseEndsOnShutdown(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	f.cfg.Runtime.IdleBetweenJobsMs = 60_000
	require.NoError(t, f.cfg.Validate())
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	f.cfg.Vault.Address = lis.Addr().String()
	srvCh := f.stubServer(lis, f.buildJobRequest([][]byte{[]byte("alpha-bytes")}))
	daemon := tlsDaemon(t, f)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- daemon.Run(ctx) }()

	sr := <-srvCh
	require.NoError(t, sr.err)
	require.Eventually(t, daemon.health.IsReady, daemonTestTimeout, 10*time.Millisecond, "the job completed")
	cancel()
	select {
	case err := <-runErrCh:
		require.NoError(t, err, "a shutdown during the pause is a clean stop")
	case <-time.After(daemonTestTimeout):
		t.Fatal("the idle pause outlived the shutdown")
	}
	require.EqualValues(t, 1, daemon.metrics.sessionsOpened.Value())
	require.EqualValues(t, 0, daemon.metrics.dialFail.Value(), "no dial was attempted during the pause")
}

// signallingDialer dials like net.Dialer and closes connected once the
// first connection is up, so a test knows the daemon is inside a session
// waiting on the vault.
type signallingDialer struct {
	net.Dialer
	connected chan struct{}
	once      sync.Once
}

func (d *signallingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, address)
	if err == nil {
		d.once.Do(func() { close(d.connected) })
	}
	return c, err
}

// A shutdown while the vault holds the connection open and says nothing
// closes the connection and ends the cycle at once: the worker does not
// outlive its stop signal inside a session, and the cut-short handshake
// is counted as one. A Run that starts after the stop dials nothing.
func TestDaemon_ShutdownClosesASilentSession(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	f.cfg.Vault.Address = lis.Addr().String()
	f.cfg.Runtime.HandshakeTimeoutSeconds = 60
	f.cfg.Runtime.JobTimeoutSeconds = 120
	require.NoError(t, f.cfg.Validate())
	dialer := &signallingDialer{connected: make(chan struct{})}
	daemon := tlsDaemon(t, f)
	daemon.dialer = dialer

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- daemon.Run(ctx) }()
	select {
	case <-dialer.connected:
	case <-time.After(daemonTestTimeout):
		t.Fatal("the daemon never dialed the vault")
	}
	cancel()
	select {
	case err := <-runErrCh:
		require.NoError(t, err, "a shutdown inside a session is a clean stop")
	case <-time.After(daemonTestTimeout):
		t.Fatal("the silent session outlived the shutdown")
	}
	require.EqualValues(t, 1, daemon.metrics.handshakeFail.Value(Label{Name: "phase", Value: "handshake"}))
	require.EqualValues(t, 0, daemon.metrics.sessionsOpened.Value())
	require.EqualValues(t, 0, daemon.metrics.dialFail.Value())

	require.NoError(t, daemon.Run(ctx), "a Run after the stop returns at once")
	require.EqualValues(t, 0, daemon.metrics.dialFail.Value(), "and dials nothing")
}

// silentVault takes connections and answers none of them, as a machine does
// that hangs. Returns its address; it ends with the test.
func silentVault(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	return lis.Addr().String()
}

// A vault that does not answer in time is called again, for as long as it
// takes: one whose machine is off, and what is sent to it goes nowhere; one
// whose name nobody resolves; one that takes the connection and says nothing.
// To Go such an error is context.DeadlineExceeded, as the end of a context
// is, and none of them is the end of the worker.
func TestDaemon_AVaultThatDoesNotAnswerIsCalledAgain(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(*testing.T, *testFixture) Dialer{
		"its machine is off": func(_ *testing.T, f *testFixture) Dialer {
			f.cfg.Vault.Address = "127.0.0.1:9443"
			return &net.Dialer{Deadline: time.Unix(1, 0)} // the time to answer is over
		},
		"nobody resolves its name": func(_ *testing.T, f *testFixture) Dialer {
			f.cfg.Vault.Address = "vault.test:9443"
			return &net.Dialer{Timeout: 20 * time.Millisecond, Resolver: &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				},
			}}
		},
		"it takes the connection and says nothing": func(t *testing.T, f *testFixture) Dialer {
			m := newTLSMaterial(t, f.dir)
			f.cfg.Vault.Address = silentVault(t)
			f.cfg.Vault.TLS = TLSConfig{Enabled: true, ClientCert: m.clientCert, ClientKey: m.clientKey, CABundle: m.caPEM, ServerName: "127.0.0.1"}
			f.cfg.Runtime.JobTimeoutSeconds = 1
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newTestFixture(t)
			dialer := prepare(t, f)
			daemon := tlsDaemon(t, f)
			if dialer != nil {
				daemon.dialer = dialer
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			call, over := context.WithTimeout(ctx, daemon.cfg.Runtime.JobTimeout())
			_, err := daemon.dial(call)
			over()
			var late net.Error
			require.ErrorAs(t, err, &late)
			require.True(t, late.Timeout(), "the case tries what it says: %v", err)

			runErrCh := make(chan error, 1)
			go func() { runErrCh <- daemon.Run(ctx) }()
			tooLong := time.After(12 * daemonTestTimeout)
			for daemon.metrics.dialFail.Value() < 2 {
				select {
				case err := <-runErrCh:
					t.Fatalf("the worker ended after its first call, with %v", err)
				case <-tooLong:
					t.Fatal("the worker did not call again")
				case <-time.After(5 * time.Millisecond):
				}
			}
			cancel()
			select {
			case err := <-runErrCh:
				require.NoError(t, err, "a shutdown is a clean stop")
			case <-time.After(daemonTestTimeout):
				t.Fatal("the worker did not stop when told")
			}
		})
	}
}

// sleepContext waits out its duration unless the context ends first; a
// context already done ends even a long sleep at once, and a zero sleep
// reports only whether the context is still live.
func TestSleepContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	require.True(t, sleepContext(ctx, 0))
	require.True(t, sleepContext(ctx, time.Millisecond))
	cancel()
	require.False(t, sleepContext(ctx, 0))
	require.False(t, sleepContext(ctx, time.Hour))
}

// Without a logger the daemon makes its own; TLS material it cannot load
// stops construction.
func TestNewDaemon_DefaultLoggerAndTLSMaterial(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	mat, err := LoadMaterials(f.cfg, f.clock)
	require.NoError(t, err)
	recon, err := workertest.New(f.clock)
	require.NoError(t, err)
	d, err := NewDaemon(f.cfg, mat, f.clock, nil, recon, NewRegistry())
	require.NoError(t, err)
	require.NotNil(t, d.log)
	require.Nil(t, d.tlsConfig, "TLS off: plain TCP")

	bad := f.cfg
	bad.Vault.TLS = TLSConfig{Enabled: true, ClientCert: filepath.Join(f.dir, "absent.crt"), ClientKey: filepath.Join(f.dir, "absent.key"),
		CABundle: filepath.Join(f.dir, "absent.pem"), ServerName: "127.0.0.1"}
	_, err = NewDaemon(bad, mat, f.clock, silentLogger(), recon, NewRegistry())
	require.ErrorContains(t, err, "load client keypair")
}

// A client key that is not there is reported under its config field; a
// key that is not the certificate's is refused as the pair.
func TestLoadClientTLS_KeyRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	m := newTLSMaterial(t, dir)
	_, err := loadClientTLS(TEEConfig{}, TLSConfig{ClientCert: m.clientCert, ClientKey: filepath.Join(dir, "absent.key"), CABundle: m.caPEM})
	require.ErrorContains(t, err, "vault.tls.client_key")

	other := newTLSMaterial(t, t.TempDir())
	_, err = loadClientTLS(TEEConfig{}, TLSConfig{ClientCert: m.clientCert, ClientKey: other.clientKey, CABundle: m.caPEM})
	require.ErrorContains(t, err, "load client keypair")
}

// runDaemon stops before the first dial when its key material or its TLS
// material does not load, or when its health address is already taken.
func TestRunDaemon_StopsOnStartupFaults(t *testing.T) {
	f := newTestFixture(t)
	f.cfg.Log = LogConfig{Level: "error", Format: "json"}
	n := 0
	writeConfig := func(c Config) string {
		raw, err := json.Marshal(c)
		require.NoError(t, err)
		n++
		p := filepath.Join(f.dir, fmt.Sprintf("acp-compute-%d.json", n))
		require.NoError(t, os.WriteFile(p, raw, 0o600))
		return p
	}
	noSeed := f.cfg
	noSeed.Keys.WorkerSigning.SeedPath = filepath.Join(f.dir, "absent.seed")
	badTLS := f.cfg
	badTLS.Vault.TLS = TLSConfig{Enabled: true, ClientCert: filepath.Join(f.dir, "absent.crt"), ClientKey: filepath.Join(f.dir, "absent.key"),
		CABundle: filepath.Join(f.dir, "absent.pem"), ServerName: "127.0.0.1"}
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = taken.Close() })
	busyHealth := f.cfg
	busyHealth.Health.ListenAddress = taken.Addr().String()

	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"material that does not load":     {noSeed, "read keys.worker_signing.seed_path"},
		"TLS material that does not load": {badTLS, "load client keypair"},
		"health address already taken":    {busyHealth, "acp-compute: health server"},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, tc.cfg.Validate())
			require.ErrorContains(t, runDaemon([]string{"-config", writeConfig(tc.cfg)}), tc.want)
		})
	}
}

// vaultSession takes the next worker that calls at lis and goes through the
// handshake with it, as sagvd does.
func (f *testFixture) vaultSession(lis net.Listener) (*server.Session, error) {
	c, err := lis.Accept()
	if err != nil {
		return nil, err
	}
	sess, err := server.Accept(server.SessionConfig{
		Conn: c, Producer: f.serverSim, LocalProvider: tee.ProviderSimulated, Verifier: f.serverVerifier, PeerProvider: tee.ProviderSimulated,
		Clock: f.clock, WorkerKeyResolver: f.resolver, HandshakeTimeout: daemonTestTimeout,
	})
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return sess, nil
}

// A session in which no job came is not a failure: the worker calls again
// after its short pause, without a warning, without a count of a job, and
// without the wait after a failure, which is a minute here. The vault ends
// the first session, as it does when it has no work. The second it leaves
// silent, and the worker ends that one after twice its job_timeout_seconds.
// The third has a job.
func TestDaemon_ASessionWithoutAJobIsNoFailure(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	f.cfg.Runtime.DialBackoffInitialMs = 60_000
	f.cfg.Runtime.DialBackoffMaxMs = 60_000
	f.cfg.Runtime.JobTimeoutSeconds = 1
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	require.NoError(t, lis.(*net.TCPListener).SetDeadline(time.Now().Add(30*time.Second)))
	f.cfg.Vault.Address = lis.Addr().String()
	req := f.buildJobRequest([][]byte{[]byte("alpha-bytes")})

	mat, err := LoadMaterials(f.cfg, f.clock)
	require.NoError(t, err)
	recon, err := workertest.New(f.clock)
	require.NoError(t, err)
	var said bytes.Buffer
	daemon, err := NewDaemon(f.cfg, mat, f.clock, slog.New(slog.NewTextHandler(&said, &slog.HandlerOptions{Level: slog.LevelDebug})), recon, NewRegistry())
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- daemon.Run(ctx) }()

	noWork, err := f.vaultSession(lis)
	require.NoError(t, err)
	require.NoError(t, noWork.WriteShutdown(transport.CodeShutdownNormal, "no work pending"))
	require.NoError(t, noWork.Close())

	silent, err := f.vaultSession(lis)
	require.NoError(t, err, "the worker calls again at once")
	from := time.Now()
	require.ErrorIs(t, silent.WhileIdle(ctx, func(ctx context.Context) { <-ctx.Done() }), transport.ErrWireClosed, "the worker ends it")
	require.GreaterOrEqual(t, time.Since(from), 1900*time.Millisecond, "and not before the vault would have")
	require.NoError(t, silent.Close())

	sr := <-f.stubServer(lis, req)
	require.NoError(t, sr.err)
	require.Eventually(t, daemon.health.IsReady, daemonTestTimeout, 10*time.Millisecond)
	cancel()
	require.NoError(t, <-runErrCh)
	require.EqualValues(t, 3, daemon.metrics.sessionsOpened.Value())
	for outcome, n := range map[string]int{"success": 1, "reject": 0, "fail": 0} {
		require.EqualValues(t, n, daemon.metrics.jobsTotal.Value(Label{Name: "outcome", Value: outcome}), outcome)
	}
	require.Equal(t, 2, strings.Count(said.String(), "return-path session ended without a job"))
	require.NotContains(t, said.String(), "level=WARN")
}

// slowReconstructor takes its time for a job, and ends with its context. It
// keeps how long it was given.
type slowReconstructor struct {
	worker.Reconstructor
	takes, given time.Duration
}

func (r *slowReconstructor) Reconstruct(ctx context.Context, m rjm.ReconstructionJobManifest, c []worker.ComponentMaterial) (returnpath.CandidateOutput, error) {
	if at, ok := ctx.Deadline(); ok {
		r.given = time.Until(at)
	}
	if !sleepContext(ctx, r.takes) {
		return returnpath.CandidateOutput{}, ctx.Err()
	}
	return r.Reconstructor.Reconstruct(ctx, m, c)
}

// A job has the worker's job_timeout_seconds for itself, whenever in the
// session it comes: with 2 s, one that comes after 1.2 s and takes 1.2 s is
// done.
func TestDaemon_AJobThatComesLateHasItsTimeWhole(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	f.cfg.Runtime.JobTimeoutSeconds = 2
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	f.cfg.Vault.Address = lis.Addr().String()
	req := f.buildJobRequest([][]byte{[]byte("alpha-bytes")})

	mat, err := LoadMaterials(f.cfg, f.clock)
	require.NoError(t, err)
	recon, err := workertest.New(f.clock)
	require.NoError(t, err)
	slow := &slowReconstructor{Reconstructor: recon, takes: 1200 * time.Millisecond}
	daemon, err := NewDaemon(f.cfg, mat, f.clock, silentLogger(), slow, NewRegistry())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErrCh := make(chan error, 1)
	go func() { runErrCh <- daemon.Run(ctx) }()

	sess, err := f.vaultSession(lis)
	require.NoError(t, err)
	defer func() { _ = sess.Close() }()
	require.NoError(t, sess.WhileIdle(ctx, func(context.Context) { time.Sleep(1200 * time.Millisecond) }))
	out, err := sess.ServeOneJob(ctx, req)
	require.NoError(t, err)
	require.NotEmpty(t, out.Bytes)
	require.Greater(t, slow.given, slow.takes)
	require.LessOrEqual(t, slow.given, 2*time.Second, "and no more than its time")
	cancel()
	require.NoError(t, <-runErrCh)
}
