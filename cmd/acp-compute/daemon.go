// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/client"
	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/transport"
	"github.com/vault-genome/vaultgenome-core/internal/compute/worker"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// Dialer abstracts net.Dial-style entry so tests can plug an in-memory
// net.Conn pair instead of a real TCP dial. Matches the shape of
// (&net.Dialer{}).DialContext.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Daemon is the acp-compute runtime: a long-lived process that dials sagvd
// over the Return Path, serves exactly one job per connection, and tells
// its liveness and readiness on a local HTTP surface.
//
// Lifecycle:
//
//	d, err := NewDaemon(cfg, materials, clock, logger)
//	...
//	go d.Run(ctx)   // blocks until ctx is cancelled
//	<-ctx.Done()
//	d.Shutdown(...) // flips health flags and stops the HTTP server
//
// The dial loop has one goroutine: one session and one job at a time. An
// authority that is to serve more jobs at once is given more workers.
type Daemon struct {
	cfg       Config
	mat       *materials
	clock     shared_time.Clock
	log       *slog.Logger
	recon     worker.Reconstructor
	dialer    Dialer
	tlsConfig *tls.Config

	health  *healthState
	metrics *daemonMetrics
}

// daemonMetrics is the internal bundle of counters/gauges the daemon
// drives. Exposed via the /metrics HTTP endpoint.
type daemonMetrics struct {
	jobsTotal       *Counter // labels: outcome={success|reject|fail}
	handshakeFail   *Counter // labels: phase
	dialFail        *Counter // unlabeled
	sessionsOpened  *Counter
	lastSuccessUnix *Gauge // Unix seconds of the last successful job
	connectedGauge  *Gauge // 1 while a session is active, else 0
	uptimeStartUnix *Gauge // fixed at construction — useful for "uptime = now - this"
}

// NewDaemon wires every piece the daemon needs. cfg is the validated
// Config, mat holds the loaded keys and the TEE, and recon restores a
// genome's model: the program passes a worker.GenomeReconstructor, which
// runs the vg_genome door, and tests pass one of their own. The dialer is a
// net.Dialer; a test sets the field to one of its own.
func NewDaemon(
	cfg Config,
	mat *materials,
	clock shared_time.Clock,
	logger *slog.Logger,
	recon worker.Reconstructor,
	registry *Registry,
) (*Daemon, error) {
	if cfg.Vault.Address == "" {
		return nil, errors.New("acp-compute: Daemon requires cfg.Vault.Address")
	}
	if mat == nil {
		return nil, errors.New("acp-compute: Daemon requires non-nil materials")
	}
	if clock == nil {
		return nil, errors.New("acp-compute: Daemon requires non-nil clock")
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	if recon == nil {
		return nil, errors.New("acp-compute: Daemon requires non-nil Reconstructor")
	}
	if registry == nil {
		return nil, errors.New("acp-compute: Daemon requires non-nil Registry")
	}

	var tlsConfig *tls.Config
	if cfg.Vault.TLS.Enabled {
		tc, err := loadClientTLS(cfg.TEE, cfg.Vault.TLS)
		if err != nil {
			return nil, err
		}
		tlsConfig = tc
	}

	return &Daemon{
		cfg:       cfg,
		mat:       mat,
		clock:     clock,
		log:       logger,
		recon:     recon,
		dialer:    &net.Dialer{Timeout: cfg.Runtime.HandshakeTimeout()},
		tlsConfig: tlsConfig,
		health:    newHealthState(),
		metrics:   registerDaemonMetrics(registry, clock),
	}, nil
}

// Health returns the underlying healthState so HealthServer can be
// constructed by main().
func (d *Daemon) Health() *healthState { return d.health }

// Run drives the dial, serve and close loop until ctx is cancelled. Every
// iteration is one Return Path session: one handshake, one job at most. After
// an error it logs, counts it, and waits for a time that doubles up to
// DialBackoffMax; after a job, and after a session the authority had no job
// for, it waits IdleBetweenJobs before it dials again, so that a worker does
// not reconnect without a pause.
//
// Run returns nil when ctx is cancelled. No failure of a session ends it:
// each is logged, and the loop goes on.
func (d *Daemon) Run(ctx context.Context) error {
	backoff := d.cfg.Runtime.DialBackoffInitial()
	max := d.cfg.Runtime.DialBackoffMax()

	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		err := d.runOnce(ctx)
		if err == nil {
			backoff = d.cfg.Runtime.DialBackoffInitial()
			if pause := d.cfg.Runtime.IdleBetweenJobs(); pause > 0 {
				if !sleepContext(ctx, pause) {
					return nil
				}
			}
			continue
		}

		// A cycle cut short by shutdown is the shutdown itself, not a
		// fault: its error is whatever the closed connection produced. Only
		// ctx tells it: a vault that did not answer in time is, to Go,
		// context.DeadlineExceeded too, and it is called again.
		if ctx.Err() != nil {
			return nil
		}
		d.log.Warn("return-path cycle failed",
			"err", err,
			"category", shared_errors.CategoryOf(err).String(),
			"code", shared_errors.CodeOf(err),
			"backoff_ms", backoff.Milliseconds(),
		)

		if !sleepContext(ctx, backoff) {
			return nil
		}
		// Exponential backoff with cap.
		backoff *= 2
		if backoff > max {
			backoff = max
		}
	}
}

// Shutdown marks the daemon down, so that health probes fail from then on.
// The caller has cancelled Run's context, and zeroizes the keystore once
// Run has returned.
func (d *Daemon) Shutdown() {
	d.health.MarkDown()
	d.metrics.connectedGauge.Set(0)
}

// Zeroize wipes the in-memory keystore. Call only after Run has
// returned; afterwards the daemon is unusable.
func (d *Daemon) Zeroize() {
	if d.mat != nil && d.mat.Store != nil {
		d.mat.Store.Zeroize()
	}
}

// ---- one-shot cycle ------------------------------------------------------

// runOnce performs one Return Path session and returns a classified error
// on any failure. Run waits before the next one. The call, the handshake, the
// wait for a job and the job have each a bound of their own, so that a slow
// peer cannot wedge the daemon forever.
func (d *Daemon) runOnce(ctx context.Context) error {
	calling, called := context.WithTimeout(ctx, d.cfg.Runtime.JobTimeout())
	conn, err := d.dial(calling)
	called()
	if err != nil {
		d.metrics.dialFail.Inc()
		return fmt.Errorf("acp-compute: dial %s: %w", d.cfg.Vault.Address, err)
	}
	// net.Conn I/O does not observe context cancellation. Close the
	// connection as soon as ctx is done, on SIGTERM, so a worker idling in
	// a session that is waiting for work never outlives its shutdown signal.
	stopOnDone := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopOnDone()

	handshakeStart := d.clock.Now()
	sess, err := client.Dial(client.SessionConfig{
		Conn:             conn,
		Producer:         d.mat.Producer,
		Verifier:         d.mat.Verifier,
		LocalProvider:    d.mat.Provider,
		PeerProvider:     d.mat.PeerProvider,
		Clock:            d.clock,
		Reconstructor:    d.recon,
		Signer:           d.mat.Store,
		SigningKeyID:     d.mat.SigningKeyID,
		Opener:           client.KeyStoreOpener{Sealer: d.mat.Store},
		HandshakeTimeout: d.cfg.Runtime.HandshakeTimeout(),
		// An authority under the same job_timeout_seconds waits half as long,
		// and is the one to end a session without a job: no job is on its way
		// then to a worker that has just hung up.
		IdleTimeout: 2 * d.cfg.Runtime.JobTimeout(),
		JobTimeout:  d.cfg.Runtime.JobTimeout(),
		OnSessionOpened: func(state *transport.SessionState) {
			d.metrics.sessionsOpened.Inc()
			d.metrics.connectedGauge.Set(1)
			d.log.Info("return-path session opened", append([]any{
				"peer_measurement", hex.EncodeToString(state.PeerMeasurement[:]),
				"peer_evidence_type", logSafe(state.PeerEvidenceType),
				"peer_evidence_bytes", state.PeerEvidenceBytes,
				"handshake_ms", state.ReadyAt.Sub(handshakeStart).Milliseconds(),
				"ready_at", state.ReadyAt.Format(time.RFC3339Nano),
			}, state.PeerDetail.PeerLogFields()...)...)
		},
		OnJobAccepted: func(acc transport.JobAccept) {
			d.log.Debug("job accepted",
				"manifest_id", acc.ManifestID,
				"accepted_at", acc.AcceptedAt.Format(time.RFC3339Nano),
			)
		},
		OnSessionClosed: func(reason string) {
			d.metrics.connectedGauge.Set(0)
			d.log.Debug("return-path session closed", "reason", reason)
		},
		OnIntegrityFailure: func(ihErr error) {
			d.log.Error("integrity failure on wire",
				"err", ihErr,
				"code", shared_errors.CodeOf(ihErr),
			)
		},
	})
	if err != nil {
		_ = conn.Close()
		d.metrics.handshakeFail.Inc(Label{Name: "phase", Value: "handshake"})
		return fmt.Errorf("acp-compute: client.Dial: %w", err)
	}
	// Ensure the session is always closed, regardless of success path.
	defer func() {
		_ = sess.Close()
	}()

	if err := sess.ServeOneJob(ctx); err != nil {
		if errors.Is(err, client.ErrNoJob) {
			d.log.Debug("return-path session ended without a job", "err", err)
			return nil
		}
		outcome := jobOutcomeFromError(err)
		d.metrics.jobsTotal.Inc(Label{Name: "outcome", Value: outcome})
		// Best-effort Shutdown frame with the classified reason.
		_ = sess.WriteShutdown(shared_errors.CodeOf(err), "acp-compute: job failed")
		return fmt.Errorf("acp-compute: ServeOneJob: %w", err)
	}

	// Clean close.
	_ = sess.WriteShutdown(transport.CodeShutdownNormal, "acp-compute: job complete")
	d.metrics.jobsTotal.Inc(Label{Name: "outcome", Value: "success"})
	d.metrics.lastSuccessUnix.Set(float64(d.clock.Now().Unix()))
	d.health.MarkReady()
	return nil
}

// dial opens a TCP (optionally TLS-wrapped) connection to the vault.
func (d *Daemon) dial(ctx context.Context) (net.Conn, error) {
	raw, err := d.dialer.DialContext(ctx, "tcp", d.cfg.Vault.Address)
	if err != nil {
		return nil, err
	}
	if d.tlsConfig == nil {
		return raw, nil
	}
	// Wrap in TLS and complete the handshake under the context's deadline, so
	// that a peer which accepts the TCP connection and stalls the TLS handshake
	// does not hold the daemon.
	tlsConn := tls.Client(raw, d.tlsConfig)
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

// ---- metrics registration ------------------------------------------------

func registerDaemonMetrics(r *Registry, clock shared_time.Clock) *daemonMetrics {
	m := &daemonMetrics{
		jobsTotal: r.NewCounter(
			"acp_compute_jobs_total",
			"Total Return Path jobs processed, labelled by outcome.",
		),
		handshakeFail: r.NewCounter(
			"acp_compute_handshake_failures_total",
			"Total handshake failures, labelled by phase.",
		),
		dialFail: r.NewCounter(
			"acp_compute_dial_failures_total",
			"Total TCP dial failures against the vault address.",
		),
		sessionsOpened: r.NewCounter(
			"acp_compute_sessions_opened_total",
			"Total Return Path sessions that completed handshake.",
		),
		lastSuccessUnix: r.NewGauge(
			"acp_compute_last_success_unix",
			"Unix-seconds of the worker's last successful job (0 if none).",
		),
		connectedGauge: r.NewGauge(
			"acp_compute_session_active",
			"1 while a Return Path session is active, 0 otherwise.",
		),
		uptimeStartUnix: r.NewGauge(
			"acp_compute_start_unix",
			"Unix-seconds of the worker process start time.",
		),
	}
	m.uptimeStartUnix.Set(float64(clock.Now().Unix()))
	return m
}

// ---- helpers -------------------------------------------------------------

// jobOutcomeFromError maps a classified error into a metric label.
// Integrity → "fail" (something broke); Operational → "reject"
// (manifest deadline / client-side rejection); Structural → "reject"
// (malformed wire frame); Authority / Incident → "fail".
func jobOutcomeFromError(err error) string {
	switch shared_errors.CategoryOf(err) {
	case shared_errors.CategoryOperational, shared_errors.CategoryStructural:
		return "reject"
	case shared_errors.CategoryAuthority, shared_errors.CategoryIntegrity, shared_errors.CategoryIncident:
		return "fail"
	default:
		return "fail"
	}
}

// sleepContext blocks for d unless ctx is cancelled first. Returns
// true if the sleep ran to completion, false if ctx was cancelled.
func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// newCertPool parses PEM bytes into a *x509.CertPool. Rejects empty or
// unparseable bundles Structurally so an operator can see the cause.
func newCertPool(pem []byte) (*x509.CertPool, error) {
	if len(pem) == 0 {
		return nil, errors.New("acp-compute: CA bundle empty")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("acp-compute: CA bundle contains no valid PEM certificates")
	}
	return pool, nil
}

// loadClientTLS assembles a *tls.Config for an mTLS client. File
// reading uses plain os.ReadFile + tls.X509KeyPair; no custom cert
// parsing. The returned config sets ServerName for hostname
// verification and pins to the CA bundle in cfg.CABundle.
func loadClientTLS(teeCfg TEEConfig, cfg TLSConfig) (*tls.Config, error) {
	certPEM, err := os.ReadFile(cfg.ClientCert)
	if err != nil {
		return nil, fmt.Errorf("acp-compute: load client keypair: %w", err)
	}
	// The key file may be sealed to this host (`acp-compute seal-keys`, ADR 0023).
	keyPEM, err := readSecret(teeCfg, cfg.ClientKey, 0, "vault.tls.client_key")
	if err != nil {
		return nil, fmt.Errorf("acp-compute: load client keypair: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("acp-compute: load client keypair: %w", err)
	}
	caBytes, err := os.ReadFile(cfg.CABundle)
	if err != nil {
		return nil, fmt.Errorf("acp-compute: read CA bundle: %w", err)
	}
	pool, err := newCertPool(caBytes)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{pair},
		RootCAs:      pool,
		ServerName:   cfg.ServerName,
		MinVersion:   tls.VersionTLS13,
	}, nil
}
