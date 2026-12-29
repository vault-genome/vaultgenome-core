// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/transport"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/disclosure_message"
	rjm "github.com/vault-genome/vaultgenome-core/internal/contracts/reconstruction_job_manifest"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/validation_result"
	"github.com/vault-genome/vaultgenome-core/internal/observability/metrics"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// NewDaemon refuses to wire a daemon that is missing any of its parts,
// and names the missing one; a TLS listener whose files are not there is
// refused before anything is bound.
func TestNewDaemon_RefusesMissingWiring(t *testing.T) {
	clock := shared_time.NewSystemClock()
	store := keys.NewInMemoryStore(clock)
	mat := &materials{Store: store}
	queue := NewJobQueue(clock, 0)
	registry := metrics.NewRegistry()
	cfg := DefaultConfig()
	cfg.Vault.ListenAddress = "127.0.0.1:0"

	for name, tc := range map[string]struct {
		cfg      func() Config
		mat      *materials
		queue    *JobQueue
		clock    shared_time.Clock
		registry *metrics.Registry
		want     string
	}{
		"no listen address": {func() Config { c := cfg; c.Vault.ListenAddress = ""; return c }, mat, queue, clock, registry, "vault.listen_address"},
		"no materials":      {func() Config { return cfg }, nil, queue, clock, registry, "non-nil materials"},
		"no queue":          {func() Config { return cfg }, mat, nil, clock, registry, "non-nil JobQueue"},
		"no clock":          {func() Config { return cfg }, mat, queue, nil, registry, "non-nil clock"},
		"no registry":       {func() Config { return cfg }, mat, queue, clock, nil, "non-nil metrics.Registry"},
		"tls files missing": {func() Config {
			c := cfg
			c.Vault.TLS = TLSConfig{Enabled: true, ServerCert: filepath.Join(t.TempDir(), "absent.crt"), ServerKey: "k", ClientCAs: "c"}
			return c
		}, mat, queue, clock, registry, "load server keypair"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewDaemon(tc.cfg(), tc.mat, tc.queue, nil, nil, tc.clock, nil, tc.registry)
			require.ErrorContains(t, err, tc.want)
		})
	}

	// Without a logger the daemon makes its own; Health starts live and
	// not ready; Metrics is the registered bundle with the start time set;
	// Zeroize empties the keystore so nothing signs after shutdown.
	kid := ids.KeyID("auth-z")
	_, err := store.GenerateSigning(kid, keys.PurposeSigningAuthority)
	require.NoError(t, err)
	d, err := NewDaemon(cfg, mat, queue, nil, nil, clock, nil, registry)
	require.NoError(t, err)
	require.True(t, d.Health().IsLive())
	require.False(t, d.Health().IsReady())
	require.Same(t, d.metrics, d.Metrics())
	var rendered bytes.Buffer
	require.NoError(t, registry.WriteMetricsTo(&rendered))
	require.Contains(t, rendered.String(), "sagvd_start_unix ")
	require.Equal(t, cfg.Vault.ListenAddress, d.Addr(), "the configured address until Run binds")
	_, err = store.Sign(kid, keys.PurposeSigningAuthority, []byte("before"))
	require.NoError(t, err)
	d.Zeroize()
	_, err = store.Sign(kid, keys.PurposeSigningAuthority, []byte("after"))
	require.Error(t, err, "the key is gone")
	d.Shutdown()
	require.False(t, d.Health().IsLive())
	(&Daemon{}).Zeroize() // no materials: nothing to wipe, nothing to fail
}

// A listener address that is taken is a bind failure Run reports as such,
// without marking the daemon ready.
func TestDaemon_RunRefusesAnOccupiedAddress(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = taken.Close() }()
	cfg := DefaultConfig()
	cfg.Vault.ListenAddress = taken.Addr().String()
	d, err := NewDaemon(cfg, &materials{}, NewJobQueue(shared_time.NewSystemClock(), 0), nil, nil, shared_time.NewSystemClock(), slog.New(slog.NewTextHandler(io.Discard, nil)), metrics.NewRegistry())
	require.NoError(t, err)
	err = d.Run(context.Background())
	require.ErrorContains(t, err, "sagvd: listen")
	require.False(t, d.Health().IsReady())
}

func TestSleepContext(t *testing.T) {
	live, cancel := context.WithCancel(context.Background())
	require.True(t, sleepContext(live, 0), "nothing to wait for on a live context")
	require.True(t, sleepContext(live, time.Millisecond), "the sleep ran out")
	cancel()
	require.False(t, sleepContext(live, 0), "a cancelled context, even with nothing to wait for")
	require.False(t, sleepContext(live, time.Hour), "the cancellation wins over the timer")
}

func TestFirstFindingText(t *testing.T) {
	finding := func(code, msg string) validation_result.DimensionVerdict {
		return validation_result.DimensionVerdict{Verdict: validation_result.VerdictFail, Details: []validation_result.Finding{{Code: code, Message: msg}}}
	}
	require.Equal(t, "no finding", firstFindingText(validation_result.ValidationResult{}))
	require.Equal(t, "no finding", firstFindingText(validation_result.ValidationResult{Dimensions: map[validation_result.Dimension]validation_result.DimensionVerdict{
		validation_result.DimensionSemantic: {Verdict: validation_result.VerdictFail},
	}}), "a failed dimension without details names nothing")
	vr := validation_result.ValidationResult{Dimensions: map[validation_result.Dimension]validation_result.DimensionVerdict{
		validation_result.DimensionBehavioral: finding("beh.x", "behavioral first?"),
		validation_result.DimensionSemantic:   finding("sem.top1_disagreement", "fixture fx-002"),
	}}
	require.Equal(t, "semantic: sem.top1_disagreement: fixture fx-002", firstFindingText(vr), "the semantic dimension comes before the behavioral one")
	vr.Dimensions[validation_result.DimensionOperational] = finding("op.tamper", "tamper signalled")
	require.Equal(t, "operational: op.tamper: tamper signalled", firstFindingText(vr), "the operational dimension comes first")
}

func TestOutcomeFromError(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"operational":  {shared_errors.Operational("x", "m", nil), "reject"},
		"structural":   {shared_errors.Structural("x", "m", nil), "reject"},
		"authority":    {shared_errors.Authority("x", "m", nil), "fail"},
		"integrity":    {shared_errors.Integrity("x", "m", nil), "fail"},
		"incident":     {shared_errors.Incident("x", "m", nil), "fail"},
		"unclassified": {errors.New("plain"), "fail"},
		"nil":          {nil, "fail"},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, outcomeFromError(tc.err))
		})
	}
}

// jobRequestFrom puts a signed manifest and its disclosures on the wire
// as one JobRequest — one SealedMaterialRef per disclosure, each under
// the AAD the disclosure was sealed with — and refuses what the wire
// contract refuses.
func TestJobRequestFrom(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	man := rjm.ReconstructionJobManifest{
		ManifestID: "rjm-1", SessionID: "ses-1", ExpectedOutputKind: rjm.OutputKindBytesFixedLength, ExpectedOutputMaxBytes: 64,
		Deadline: now.Add(time.Minute), IssuedAt: now,
	}
	msg := func(kid string, seq uint32) disclosure_message.DisclosureMessage {
		return disclosure_message.DisclosureMessage{
			SessionID: "ses-1", ComponentID: ids.ComponentID("c" + string(rune('0'+seq))), SequenceIndex: seq, PolicyVersion: "gate-policy/v1",
			RecipientKeyID: ids.KeyID(kid), Nonce: bytes.Repeat([]byte{1}, 12), SealedPayload: []byte("ciphertext"),
		}
	}

	req, err := jobRequestFrom(man, []disclosure_message.DisclosureMessage{msg("seal-1", 0), msg("seal-1", 1)})
	require.NoError(t, err)
	require.Equal(t, transport.FrameTypeJobRequest, req.Type)
	require.Equal(t, "rjm-1", req.ManifestID)
	require.Equal(t, "ses-1", req.SessionID)
	require.Equal(t, uint64(64), req.ExpectedOutputMaxBytes)
	require.Equal(t, man.Deadline, req.Deadline)
	require.Len(t, req.SealedMaterial, 2)
	wantAAD, err := disclosure_message.BuildRecipientAAD("ses-1", "c1", 1, "gate-policy/v1", "seal-1")
	require.NoError(t, err)
	require.Equal(t, wantAAD, req.SealedMaterial[1].AAD, "the AAD the disclosure was sealed under")
	require.Equal(t, "seal-1", req.SealedMaterial[1].RecipientKeyID)
	require.Equal(t, []byte("ciphertext"), req.SealedMaterial[1].Ciphertext)

	_, err = jobRequestFrom(rjm.ReconstructionJobManifest{}, []disclosure_message.DisclosureMessage{msg("seal-1", 0)})
	require.Error(t, err, "a manifest without an id is not a JobRequest")
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
	_, err = jobRequestFrom(man, nil)
	require.Error(t, err, "a job with nothing to disclose")
	_, err = jobRequestFrom(man, []disclosure_message.DisclosureMessage{msg("", 0)})
	require.Error(t, err, "a disclosure sealed to no key")
}

// The mTLS listener's material is read when the daemon is wired: every
// missing or mismatched piece is named.
func TestLoadServerTLS_Refusals(t *testing.T) {
	dir := t.TempDir()
	cert, key := selfSignedPair(t, dir, "vault")
	_, otherKey := selfSignedPair(t, dir, "other")
	noPEM := filepath.Join(dir, "not-pem")
	require.NoError(t, os.WriteFile(noPEM, []byte("nothing here"), 0o600))
	for name, tc := range map[string]struct {
		cfg  TLSConfig
		want string
	}{
		"missing cert":   {TLSConfig{ServerCert: filepath.Join(dir, "absent.crt"), ServerKey: key, ClientCAs: cert}, "load server keypair"},
		"missing key":    {TLSConfig{ServerCert: cert, ServerKey: filepath.Join(dir, "absent.key"), ClientCAs: cert}, "vault.tls.server_key"},
		"mismatched key": {TLSConfig{ServerCert: cert, ServerKey: otherKey, ClientCAs: cert}, "load server keypair"},
		"missing CAs":    {TLSConfig{ServerCert: cert, ServerKey: key, ClientCAs: filepath.Join(dir, "absent.pem")}, "client CA bundle"},
		"CAs not PEM":    {TLSConfig{ServerCert: cert, ServerKey: key, ClientCAs: noPEM}, "no valid PEM certificates"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadServerTLS(TEEConfig{}, tc.cfg)
			require.ErrorContains(t, err, tc.want)
		})
	}
	tc, err := loadServerTLS(TEEConfig{}, TLSConfig{ServerCert: cert, ServerKey: key, ClientCAs: cert})
	require.NoError(t, err)
	require.Equal(t, tls.RequireAndVerifyClientCert, tc.ClientAuth, "a worker without a certificate cannot begin")
	require.Equal(t, uint16(tls.VersionTLS13), tc.MinVersion)
}

// A refused peer goes on the record when there is a record to put it on;
// without an audit log nothing is recorded and nothing fails, and a log
// that cannot take it is logged, not fatal.
func TestDaemon_RecordRefusal(t *testing.T) {
	audit, _ := newTestAudit(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := &Daemon{mat: &materials{PeerProvider: tee.ProviderSimulated}, log: logger}
	d.recordRefusal("tls", "127.0.0.1:1", shared_errors.Authority("tls_handshake_failed", "x", nil))
	require.Equal(t, 0, d.audit.Len(), "no log configured: nothing recorded")

	d.audit = audit
	d.recordRefusal("handshake", "127.0.0.1:2", shared_errors.Authority("handshake_failure", "y", nil))
	require.Equal(t, 1, audit.Len())
	require.Contains(t, string(audittest.Events(t, audit.chain)[0].Payload), `"phase":"handshake"`)

	require.NoError(t, audit.Close())
	d.recordRefusal("handshake", "127.0.0.1:3", shared_errors.Authority("handshake_failure", "z", nil))
	require.Equal(t, 1, audit.Len(), "a closed log takes nothing")
}

// tlsFixture is a daemon fixture whose Return Path listener requires
// mTLS: the vault's pair, the worker's pair, each pinned by the other.
func tlsFixture(t *testing.T, more ...func(*Config)) (*daemonFixture, tls.Certificate) {
	t.Helper()
	dir := t.TempDir()
	serverCert, serverKey := selfSignedPair(t, dir, "vault")
	clientCert, clientKey := selfSignedPair(t, dir, "worker")
	f := newDaemonFixture(t, func(c *Config) {
		c.Vault.TLS = TLSConfig{Enabled: true, ServerCert: serverCert, ServerKey: serverKey, ClientCAs: clientCert}
		for _, m := range more {
			m(c)
		}
	})
	pair, err := tls.LoadX509KeyPair(clientCert, clientKey)
	require.NoError(t, err)
	return f, pair
}

// auditTrust is what the record holds of trust decisions and of peers
// that left before one, in order.
func (f *daemonFixture) auditTrust() []trustPayload {
	var out []trustPayload
	for _, e := range audittest.Events(f.t, f.audit.chain) {
		var p trustPayload
		if e.Kind == "TRUST_EVALUATED" && len(e.Payload) > 0 {
			_ = json.Unmarshal(e.Payload, &p)
			out = append(out, p)
		}
	}
	return out
}

func (f *daemonFixture) auditTrustPhases() []string {
	var phases []string
	for _, p := range f.auditTrust() {
		phases = append(phases, p.Phase)
	}
	return phases
}

// Over mTLS a worker without a certificate is refused at the TLS
// handshake — counted, on the record as a denial with no request behind
// it — and a worker with one is taken through the whole flow.
func TestDaemon_MTLSRefusesTheUncertifiedAndServesTheCertified(t *testing.T) {
	f, pair := tlsFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// No client certificate: the server ends the handshake.
	raw, err := net.Dial("tcp", f.daemon.Addr())
	require.NoError(t, err)
	bare := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	err = bare.HandshakeContext(ctx)
	if err == nil {
		// TLS 1.3 lets the client finish before the server has judged its
		// (absent) certificate: the refusal arrives with the first read.
		_, err = bare.Read(make([]byte, 1))
	}
	require.Error(t, err, "a worker without a certificate gets no session")
	_ = bare.Close()
	require.Eventually(t, func() bool { return len(f.auditTrustPhases()) == 1 }, 5*time.Second, 10*time.Millisecond, "the refusal goes on the record")
	require.Equal(t, []string{"tls"}, f.auditTrustPhases())
	refused := f.auditTrust()[0]
	require.Equal(t, [3]string{"deny", "authority", "tls_handshake_failed"}, [3]string{refused.Outcome, refused.Category, refused.Code}, "a refusal, and on the record as one: %s", refused.Reason)
	require.Equal(t, `sagvd_handshake_failures_total{phase="tls"} 1`, f.metric(`sagvd_handshake_failures_total{phase="tls"}`))

	// The certified worker is served.
	id := f.submit(PolicyProfileGate)
	raw, err = net.Dial("tcp", f.daemon.Addr())
	require.NoError(t, err)
	conn := tls.Client(raw, &tls.Config{Certificates: []tls.Certificate{pair}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	require.NoError(t, conn.HandshakeContext(ctx))
	require.NoError(t, f.workerConn(ctx, conn, func(string) ([]byte, error) { return f.sealed.rightOutput(t, nil), nil }))
	view := f.waitJob(id, "succeeded")
	require.Equal(t, "release_authorized", view.State)
	require.Equal(t, `sagvd_sessions_opened_total 1`, f.metric("sagvd_sessions_opened_total"))
}

// The key of a worker's connection is agreed by the hybrid of ML-KEM-768
// and X25519: what is recorded on the wire today is not opened later by
// breaking X25519. It is Go's own first choice, in the build on the
// certified module too, and no configuration of the product changes it
// (test/doctrine/tls_test.go).
func TestDaemon_TheReturnPathsKeyIsAgreedByAHybrid(t *testing.T) {
	f, pair := tlsFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	raw, err := net.Dial("tcp", f.daemon.Addr())
	require.NoError(t, err)
	conn := tls.Client(raw, &tls.Config{Certificates: []tls.Certificate{pair}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.HandshakeContext(ctx))
	state := conn.ConnectionState()
	require.Equal(t, uint16(tls.VersionTLS13), state.Version)
	require.Equal(t, tls.X25519MLKEM768, state.CurveID)
}

// A peer that hangs up before the TLS handshake is done, and one that
// says nothing until the handshake has run out of its time, were refused
// nothing. Each is on the record as what it was — by its code, and under
// the category of what happens to a connection, not of what the authority
// decides — as a hang-up in the Return Path handshake is. A peer that
// does not speak TLS is refused, as one without a certificate is.
func TestDaemon_AHangUpBeforeTLSIsDoneIsNoRefusal(t *testing.T) {
	f, _ := tlsFixture(t, func(c *Config) { c.Runtime.HandshakeTimeoutSeconds = 1 })
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", f.daemon.Addr())
		require.NoError(t, err)
		return conn
	}
	// record waits for the n-th record of the TLS stage, and says what it is.
	record := func(n int, what string) [4]string {
		t.Helper()
		require.Eventually(t, func() bool { return len(f.auditTrust()) == n }, 10*time.Second, 10*time.Millisecond, what)
		p := f.auditTrust()[n-1]
		return [4]string{p.Outcome, p.Phase, p.Category, p.Code}
	}

	// It connects, and hangs up.
	require.NoError(t, dial().Close())
	require.Equal(t, [4]string{"deny", "tls", "operational", transport.CodePeerDisconnected}, record(1, "a peer that hung up"))

	// It begins a TLS record, and hangs up in the middle of it.
	conn := dial()
	_, err := conn.Write([]byte{0x16, 0x03, 0x01})
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Equal(t, [4]string{"deny", "tls", "operational", transport.CodePeerDisconnected}, record(2, "a peer that hung up in the middle of a record"))

	// It connects, and says nothing: the handshake has a second.
	silent := dial()
	defer func() { _ = silent.Close() }()
	require.Equal(t, [4]string{"deny", "tls", "operational", transport.CodeDeadlineExceeded}, record(3, "a peer that said nothing"))

	// It speaks, and not TLS.
	conn = dial()
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: vault\r\n\r\n"))
	require.NoError(t, err)
	require.Equal(t, [4]string{"deny", "tls", "authority", "tls_handshake_failed"}, record(4, "a peer that does not speak TLS"))

	// All four are failures of the TLS handshake to whoever counts them,
	// and the log line of each names its code, as the record does.
	require.Equal(t, `sagvd_handshake_failures_total{phase="tls"} 4`, f.metric(`sagvd_handshake_failures_total{phase="tls"}`))
	var codes []string
	for _, line := range strings.Split(f.logs.String(), "\n") {
		if strings.Contains(line, `msg="sagvd TLS handshake failed"`) {
			codes = append(codes, strings.Fields(line[strings.Index(line, " code=")+1:])[0])
		}
	}
	require.Equal(t, []string{"code=peer_disconnected", "code=peer_disconnected", "code=deadline_exceeded", "code=tls_handshake_failed"}, codes)
}

// What ended a TLS handshake is told by the error, however it is wrapped:
// a reset and a broken pipe are the peer gone, a deadline of the
// connection or of the handshake's context is a deadline, and what the
// TLS layer itself says of the peer is a refusal.
func TestTLSRefusal_ByWhatEndedTheHandshake(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		category shared_errors.Category
		code     string
	}{
		"closed":                    {io.EOF, shared_errors.CategoryOperational, transport.CodePeerDisconnected},
		"closed in a record":        {io.ErrUnexpectedEOF, shared_errors.CategoryOperational, transport.CodePeerDisconnected},
		"reset":                     {&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, shared_errors.CategoryOperational, transport.CodePeerDisconnected},
		"broken pipe":               {&net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.EPIPE)}, shared_errors.CategoryOperational, transport.CodePeerDisconnected},
		"the handshake's time":      {context.DeadlineExceeded, shared_errors.CategoryOperational, transport.CodeDeadlineExceeded},
		"the connection's deadline": {&net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}, shared_errors.CategoryOperational, transport.CodeDeadlineExceeded},
		"no certificate":            {errors.New("tls: client didn't provide a certificate"), shared_errors.CategoryAuthority, "tls_handshake_failed"},
		"not TLS":                   {tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, shared_errors.CategoryAuthority, "tls_handshake_failed"},
		"the peer's alert":          {&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}, shared_errors.CategoryAuthority, "tls_handshake_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			got := tlsRefusal(tc.err)
			require.Equal(t, tc.category, shared_errors.CategoryOf(got))
			require.Equal(t, tc.code, shared_errors.CodeOf(got))
			require.ErrorIs(t, got, tc.err, "what ended the handshake stays in the reason")
		})
	}
}

// Bytes that are not a Return Path handshake are refused at the handshake,
// counted and on the record; the daemon goes on to serve the next worker.
func TestDaemon_GarbageHandshakeIsRefusedOnTheRecord(t *testing.T) {
	f := newDaemonFixture(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	conn, err := net.Dial("tcp", f.daemon.Addr())
	require.NoError(t, err)
	_, err = conn.Write(bytes.Repeat([]byte("not a frame "), 8))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool { return len(f.auditTrustPhases()) == 1 }, 5*time.Second, 10*time.Millisecond, "the refusal goes on the record")
	require.Equal(t, []string{"handshake"}, f.auditTrustPhases())
	require.Equal(t, `sagvd_handshake_failures_total{phase="handshake"} 1`, f.metric(`sagvd_handshake_failures_total{phase="handshake"}`))

	id := f.submit(PolicyProfileGate)
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }))
	require.Equal(t, "release_authorized", f.waitJob(id, "succeeded").State)
}

// A worker that attested and finds no job within runtime.job_timeout is
// sent away normally: nothing was decided, nothing is on the record.
func TestDaemon_NoWorkPendingEndsTheSessionNormally(t *testing.T) {
	f := newDaemonFixture(t, func(c *Config) { c.Runtime.JobTimeoutSeconds = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := f.worker(ctx, func(string) []byte { return nil })
	require.ErrorContains(t, err, "Shutdown before any JobRequest")
	require.Equal(t, `sagvd_sessions_opened_total 1`, f.metric("sagvd_sessions_opened_total"))
	require.Empty(t, f.kinds(), "no decision was taken")

	// Shutting the daemon down while a worker waits closes its session too.
	waiting := make(chan error, 1)
	go func() { waiting <- f.worker(ctx, func(string) []byte { return nil }) }()
	require.Eventually(t, func() bool { return f.metric("sagvd_sessions_opened_total") == "sagvd_sessions_opened_total 2" }, 5*time.Second, 10*time.Millisecond)
	f.stop()
	select {
	case err := <-waiting:
		require.Error(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting worker was not released at shutdown")
	}
}

// A job is counted before it is seen completed: whoever polls a job to
// its end and then reads the metrics finds it there. The worker takes the
// queue as it answers, so the daemon drives the flow to its end and stops
// at the one place left, where it completes the job in the queue. The
// counters have moved by then, and the job is still running.
func TestDaemon_AJobIsCountedBeforeItIsSeenCompleted(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate  func(*Config)
		perturb map[[2]int]float32
		refuse  error // the worker gives the job up with it
		counted []string
		ends    string
	}{
		"released": {nil, nil, nil,
			[]string{`sagvd_release_decisions_total{decision="release"} 1`, `sagvd_jobs_completed_total{outcome="success"} 1`}, "succeeded"},
		"refused by validation": {func(c *Config) { c.Genome.Gate.MaxNonCriticalOutliers = 1 }, map[[2]int]float32{{2, 2}: 5}, nil,
			[]string{`sagvd_release_decisions_total{decision="refuse"} 1`, `sagvd_jobs_completed_total{outcome="reject"} 1`}, "failed"},
		"aborted at serve": {nil, nil, errors.New("no GPU today"),
			[]string{`sagvd_jobs_completed_total{outcome="reject"} 1`}, "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDaemonFixture(t, tc.mutate)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			id := f.submit(PolicyProfileGate)
			answer := f.sealed.rightOutput(t, tc.perturb)
			conn, err := net.Dial("tcp", f.daemon.Addr())
			require.NoError(t, err)
			held, done := make(chan struct{}), make(chan error, 1)
			go func() {
				done <- f.workerConn(ctx, conn, func(string) ([]byte, error) {
					f.queue.mu.Lock()
					close(held)
					return answer, tc.refuse
				})
			}()
			select {
			case <-held:
			case err := <-done:
				t.Fatalf("the worker ended before it answered: %v", err)
			}
			var once sync.Once
			release := func() { once.Do(f.queue.mu.Unlock) }
			defer release()
			for _, line := range tc.counted {
				metric := line[:strings.LastIndex(line, " ")]
				require.Eventually(t, func() bool { return f.metric(metric) == line }, 10*time.Second, 5*time.Millisecond,
					"%s did not move before the queue completed the job", metric)
			}
			require.Equal(t, JobStatusRunning, f.queue.jobs[id].Status, "the job is counted while it is still running")
			release()
			<-done
			f.waitJob(id, tc.ends)
		})
	}
}

// A worker that accepts the job and then gives up on it aborts the flow
// at serve: the vault, awaiting the candidate, records a protocol
// violation and the job fails on it, on the record.
func TestDaemon_WorkerRefusalAbortsAtServe(t *testing.T) {
	f := newDaemonFixture(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id := f.submit(PolicyProfileGate)
	conn, err := net.Dial("tcp", f.daemon.Addr())
	require.NoError(t, err)
	err = f.workerConn(ctx, conn, func(string) ([]byte, error) { return nil, errors.New("no GPU today") })
	require.ErrorContains(t, err, "no GPU today")
	view := f.waitJob(id, "failed")
	require.NotNil(t, view.Flow.Abort)
	require.Equal(t, "serve", view.Flow.Abort.Stage)
	require.Equal(t, transport.CodeProtocolViolation, view.Error.Code)
	require.Equal(t, "structural", view.Error.Category)
	require.Nil(t, view.Result)
	require.Equal(t, `sagvd_jobs_completed_total{outcome="reject"} 1`, f.metric(`sagvd_jobs_completed_total{outcome="reject"}`))
	require.NoError(t, f.audit.chain.Verify(f.audit.keys))
}

// With the audit log gone, trust admission cannot be recorded, so it is
// not taken: the job fails at trust and the worker is sent away.
func TestDaemon_ClosedAuditLogStopsTrustAdmission(t *testing.T) {
	f := newDaemonFixture(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id := f.submit(PolicyProfileGate)
	require.NoError(t, f.audit.Close())
	require.Error(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }))
	view := f.waitJob(id, "failed")
	require.Equal(t, "failed", string(view.Status))
	require.Contains(t, view.Error.Code, "audit")
	require.Nil(t, view.Result)
	require.Nil(t, view.Flow.Session, "no session was issued off the record")
}

// A model whose numbers pass within the operator's outlier allowance but
// whose top-1 answer differs on that fixture is refused by validation,
// not by the gate: the verdict is EQUIVALENT, the release is refused.
func TestDaemon_ValidationRefusesWhatTheGatePassed(t *testing.T) {
	f := newDaemonFixture(t, func(c *Config) { c.Genome.Gate.MaxNonCriticalOutliers = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id := f.submit(PolicyProfileGate)
	// fx-002 is not critical; +5 at its third position makes it the top-1.
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, map[[2]int]float32{{2, 2}: 5}) }))
	view := f.waitJob(id, "failed")
	require.Equal(t, CodeReleaseRefused, view.Error.Code)
	require.Contains(t, view.Error.Message, "sem.top1_disagreement")
	require.Equal(t, "EQUIVALENT", view.Gate.Level)
	require.Equal(t, 2, view.Top1.Agreed)
	require.Nil(t, view.Result, "the answer is withheld")
	require.False(t, view.Flow.Decision.Release)
	require.Equal(t, `sagvd_release_decisions_total{decision="refuse"} 1`, f.metric(`sagvd_release_decisions_total{decision="refuse"}`))
	require.Equal(t, `sagvd_jobs_completed_total{outcome="reject"} 1`, f.metric(`sagvd_jobs_completed_total{outcome="reject"}`))
}
