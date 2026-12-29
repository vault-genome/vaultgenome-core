// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath"
	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/client"
	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/server"
	"github.com/vault-genome/vaultgenome-core/internal/compute/worker"
	rjm "github.com/vault-genome/vaultgenome-core/internal/contracts/reconstruction_job_manifest"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/recovery_request"
	"github.com/vault-genome/vaultgenome-core/internal/genome/gatejob"
	"github.com/vault-genome/vaultgenome-core/internal/observability/metrics"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/orchestration"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/internal/vault/trust"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// daemonFixture is a sagvd Daemon wired in process — its keys, its
// simulated TEE and the pin of a worker's, its audit log, its authority —
// with a sealed genome in its bundle dir and a fake worker that dials
// the Return Path and answers as a restored model would.
type daemonFixture struct {
	t         *testing.T
	clock     shared_time.Clock
	cfg       Config
	mat       *materials
	audit     *returnPathAudit
	authority *orchestration.Authority
	queue     *JobQueue
	genomes   *genomeJobs
	daemon    *Daemon
	registry  *metrics.Registry
	dir       string
	sealed    testGenome

	vaultSim, workerSim *tee.Simulated
	workerStore         *keys.InMemoryStore

	// stop cancels the daemon's context: the test's hand on shutdown.
	stop context.CancelFunc
	// logs is what the daemon logged.
	logs *syncBuffer
}

// Addr is the address the daemon listens on: the configured one until Run
// binds it.
func (d *Daemon) Addr() string {
	d.listenerMu.Lock()
	defer d.listenerMu.Unlock()
	if d.listener == nil {
		return d.cfg.Vault.ListenAddress
	}
	return d.listener.Addr().String()
}

func newDaemonFixture(t *testing.T, mutate func(*Config), with ...func(*orchestration.AuthorityOptions)) *daemonFixture {
	t.Helper()
	return newDaemonFixtureWith(t, mutate, func(v tee.Verifier) tee.Verifier { return v }, with...)
}

// newDaemonFixtureWith is the fixture whose vault verifies its worker by
// what verifier makes of the simulated worker's.
func newDaemonFixtureWith(t *testing.T, mutate func(*Config), verifier func(tee.Verifier) tee.Verifier, with ...func(*orchestration.AuthorityOptions)) *daemonFixture {
	t.Helper()
	clock := shared_time.NewSystemClock()
	f := &daemonFixture{t: t, clock: clock, dir: t.TempDir(), registry: metrics.NewRegistry()}

	// The vault's keys: the authority signing key and the session-sealing
	// key the workers hold.
	store := keys.NewInMemoryStore(clock)
	authKID := ids.KeyID("authority-test-1")
	authVK, err := store.RegisterSigningFromSeed(authKID, keys.PurposeSigningAuthority, bytes.Repeat([]byte{7}, crypto.Ed25519SeedSize))
	require.NoError(t, err)
	sealKID := testRegisterSealing(t, store)

	// Two simulated TEEs, each pinned by the other.
	f.vaultSim, err = tee.NewSimulated([]byte("sagvd-flow-test-v1"), bytes.Repeat([]byte{0xA1}, crypto.Ed25519SeedSize))
	require.NoError(t, err)
	f.workerSim, err = tee.NewSimulated([]byte("worker-flow-test-v1"), bytes.Repeat([]byte{0xB2}, crypto.Ed25519SeedSize))
	require.NoError(t, err)

	// The worker's keys: its registered signing key, and the same sealing
	// material as the vault.
	f.workerStore = keys.NewInMemoryStore(clock)
	workerVK, err := f.workerStore.RegisterSigningFromSeed("worker-1", keys.PurposeSigningAuthority, bytes.Repeat([]byte{0xC3}, crypto.Ed25519SeedSize))
	require.NoError(t, err)
	testRegisterSealing(t, f.workerStore)

	f.mat = &materials{
		Store: store, AuthoritySigningKeyID: authKID, AuthoritySigningPublicKey: authVK.PublicKey, SessionSealingKeyID: sealKID,
		Producer: f.vaultSim, Provider: tee.ProviderSimulated,
		Verifier: verifier(tee.NewSimulatedVerifier(f.workerSim.PublicKey(), f.workerSim.Measurement())), PeerProvider: tee.ProviderSimulated,
		WorkerResolver: server.NewPublicKeyResolver(map[ids.KeyID]keys.VerifyingKey{"worker-1": workerVK}),
	}

	f.cfg = DefaultConfig()
	f.cfg.Vault.ListenAddress = "127.0.0.1:0"
	f.cfg.Vault.TLS.Enabled = false
	f.cfg.Genome.BundleDir = f.dir
	f.cfg.Runtime.JobTimeoutSeconds = 10
	f.cfg.Runtime.HandshakeTimeoutSeconds = 3
	f.cfg.Runtime.QueuePollMs = 10
	f.cfg.Runtime.MaxPayloadBytes = 1 << 20
	f.cfg.Runtime.DefaultJobDeadlineSeconds = 60
	if mutate != nil {
		mutate(&f.cfg)
	}
	f.sealed = sealTestGenome(t, f.dir, genomeOptions{})
	f.genomes = newGenomeJobs(f.cfg, clock, nil, false)
	f.audit, _ = newTestAuditWith(t, f.registry)
	opts := orchestration.AuthorityOptions{
		Clock: clock, Signer: store, Sealer: store, Resolver: store, AuthorityKeyID: authKID, RecipientKeyID: sealKID,
		Audit: f.audit.Chain(), AuditSigner: f.audit.Signer(), AuditKeyID: f.audit.KeyID(),
		PolicyVersion: ids.PolicyVersion(f.cfg.PolicyVersion()), Profiles: []string{PolicyProfileGate},
	}
	for _, w := range with {
		w(&opts)
	}
	f.authority, err = orchestration.NewAuthority(opts)
	require.NoError(t, err)
	f.queue = NewJobQueue(clock, f.cfg.Runtime.QueuePoll())

	f.logs = &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(f.logs, nil))
	f.daemon, err = NewDaemon(f.cfg, f.mat, f.queue, f.genomes, f.audit, clock, logger, f.registry)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	f.stop = cancel
	done := make(chan error, 1)
	go func() { done <- f.daemon.Run(ctx) }()
	require.Eventually(t, func() bool { return f.daemon.Addr() != f.cfg.Vault.ListenAddress }, 5*time.Second, 10*time.Millisecond, "daemon did not bind")
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("daemon did not stop")
		}
		f.daemon.Shutdown()
	})
	return f
}

// submit admits a request for the fixture's genome under profile and
// queues it, as POST /v1/jobs does.
func (f *daemonFixture) submit(profile string) string {
	f.t.Helper()
	info, err := f.genomes.inspect(genomeRef{Bundle: f.sealed.Bundle, KeyFile: f.sealed.KeyFile})
	require.NoError(f.t, err)
	reqID, err := orchestration.MintRequestID()
	require.NoError(f.t, err)
	flow, err := f.authority.Intake(recovery_request.RecoveryRequest{
		SchemaVersion: recovery_request.SchemaVersionCurrent, RequestID: reqID, GenomeID: ids.GenomeID(info.GenomeID),
		PolicyProfile: profile, RequesterIdentity: "operator:test", CreatedAt: f.clock.Now(),
	}, nil)
	require.NoError(f.t, err)
	id, err := NewJobID()
	require.NoError(f.t, err)
	_, err = f.queue.Submit(id, flow, info, time.Minute)
	require.NoError(f.t, err)
	return id
}

// reconstructorFunc is a worker backend made of one function.
type reconstructorFunc func(man rjm.ReconstructionJobManifest, comps []worker.ComponentMaterial) ([]byte, error)

func (fn reconstructorFunc) Reconstruct(_ context.Context, man rjm.ReconstructionJobManifest, comps []worker.ComponentMaterial) (returnpath.CandidateOutput, error) {
	out, err := fn(man, comps)
	if err != nil {
		return returnpath.CandidateOutput{}, err
	}
	return returnpath.CandidateOutput{ManifestID: man.ManifestID, SessionID: man.SessionID, OutputKind: man.ExpectedOutputKind, Bytes: out, ProducedAt: time.Now().UTC()}, nil
}

// worker dials the daemon as acp-compute does — the 4-frame handshake
// with the worker's simulated TEE, the disclosures opened with the
// session-sealing key — and answers one job with answer's bytes. It
// returns ServeOneJob's outcome.
func (f *daemonFixture) worker(ctx context.Context, answer func(genomeID string) []byte) error {
	f.t.Helper()
	conn, err := net.Dial("tcp", f.daemon.Addr())
	require.NoError(f.t, err)
	return f.workerConn(ctx, conn, func(genomeID string) ([]byte, error) { return answer(genomeID), nil })
}

// workerConn is worker over a connection the caller dialed (plain or
// TLS); reconstruct answers the job, or refuses it with an error.
func (f *daemonFixture) workerConn(ctx context.Context, conn net.Conn, reconstruct func(genomeID string) ([]byte, error)) error {
	f.t.Helper()
	sess, err := client.Dial(client.SessionConfig{
		Conn: conn, Producer: f.workerSim, LocalProvider: tee.ProviderSimulated,
		Verifier: tee.NewSimulatedVerifier(f.vaultSim.PublicKey(), f.vaultSim.Measurement()), PeerProvider: tee.ProviderSimulated, Clock: f.clock,
		Reconstructor: reconstructorFunc(func(_ rjm.ReconstructionJobManifest, comps []worker.ComponentMaterial) ([]byte, error) {
			desc, err := gatejob.DecodeDescriptor(comps[0].Plaintext)
			if err != nil {
				return nil, err
			}
			return reconstruct(desc.GenomeID)
		}),
		Signer: f.workerStore, SigningKeyID: "worker-1", Opener: client.KeyStoreOpener{Sealer: f.workerStore}, HandshakeTimeout: 3 * time.Second,
	})
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = sess.Close() }()
	return sess.ServeOneJob(ctx)
}

// waitJob polls the queue until the job reaches want.
func (f *daemonFixture) waitJob(id, want string) JobView {
	f.t.Helper()
	var view JobView
	require.Eventually(f.t, func() bool {
		v, ok := f.queue.Get(id)
		view = v
		return ok && string(v.Status) == want
	}, 15*time.Second, 20*time.Millisecond, "job %s did not reach %s", id, want)
	return view
}

func (f *daemonFixture) kinds() []string {
	events := audittest.Events(f.t, f.audit.chain)
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, string(e.Kind))
	}
	return out
}

func (f *daemonFixture) metric(name string) string {
	var buf bytes.Buffer
	require.NoError(f.t, f.registry.WriteMetricsTo(&buf))
	for _, line := range bytes.Split(buf.Bytes(), []byte("\n")) {
		if bytes.HasPrefix(line, []byte(name)) {
			return string(line)
		}
	}
	return ""
}

var flowKinds = []string{"REQUEST_RECEIVED", "TRUST_EVALUATED", "SESSION_ISSUED",
	"DISCLOSURE_AUTHORIZED", "DISCLOSURE_AUTHORIZED", "DISCLOSURE_AUTHORIZED", "DISCLOSURE_AUTHORIZED", "DISCLOSURE_AUTHORIZED",
	"MANIFEST_ISSUED", "CANDIDATE_RECEIVED", "VALIDATION_STARTED",
	"VALIDATION_DIMENSION_EVALUATED", "VALIDATION_DIMENSION_EVALUATED", "VALIDATION_DIMENSION_EVALUATED"}

// The daemon takes a job through the nine stages in process: the fake
// worker attests, receives the disclosures, answers; the release is
// authorised, signed and on the record. Then a request the vault does not
// serve is denied at trust — a signed refusal, no session.
func TestDaemon_DrivesTheNineStagesInProcess(t *testing.T) {
	f := newDaemonFixture(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	id := f.submit(PolicyProfileGate)
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }))
	view := f.waitJob(id, "succeeded")

	require.Equal(t, "release_authorized", view.State)
	require.NotNil(t, view.Result)
	require.Equal(t, f.sealed.rightOutput(t, nil), mustHex(t, view.Result.BytesHex))
	require.Equal(t, "worker-1", view.Result.WorkerSigningKeyID)
	require.NotNil(t, view.Gate)
	require.Equal(t, "EXACT", view.Gate.Level)
	require.Equal(t, "authority-test-1", view.Gate.SignerKeyID)
	require.NotNil(t, view.Top1)
	require.Equal(t, 3, view.Top1.Agreed)
	require.NotNil(t, view.Deadline)
	fl := view.Flow
	require.NotNil(t, fl)
	require.Len(t, fl.Steps, 10)
	require.Len(t, fl.Disclosures, 5)
	require.NotNil(t, fl.Decision)
	require.True(t, fl.Decision.Release)
	require.NoError(t, fl.Decision.VerifySignature(f.mat.Store))
	require.NoError(t, fl.Manifest.VerifySignature(f.mat.Store))
	require.NoError(t, fl.Session.VerifySignature(f.mat.Store))
	require.NoError(t, fl.Attestation.VerifySignature(f.mat.Store))
	require.Equal(t, fl.Manifest.ManifestID.String(), view.ManifestID)
	require.Equal(t, fl.Session.SessionID.String(), view.SessionID)

	want := append(append([]string{}, flowKinds...), "VALIDATION_COMPLETED", "RELEASE_DECIDED")
	require.Equal(t, want, f.kinds())
	require.NoError(t, f.audit.chain.Verify(f.audit.keys))
	require.Equal(t, `sagvd_release_decisions_total{decision="release"} 1`, f.metric(`sagvd_release_decisions_total{decision="release"}`))
	require.Equal(t, `sagvd_jobs_completed_total{outcome="success"} 1`, f.metric(`sagvd_jobs_completed_total{outcome="success"}`))
	require.Equal(t, `sagvd_gate_verdicts_total{level="EXACT"} 1`, f.metric(`sagvd_gate_verdicts_total{level="EXACT"}`))

	// A profile the vault does not serve: admitted at intake, denied at
	// trust when a worker is ready, decided and sealed without a session.
	before := len(f.kinds())
	id2 := f.submit("sovereign-x")
	err := f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) })
	require.ErrorContains(t, err, "Shutdown before any JobRequest", "the worker is sent away without a job")
	view = f.waitJob(id2, "failed")
	require.Equal(t, CodeTrustDenied, view.Error.Code)
	require.Equal(t, "authority", view.Error.Category)
	require.Equal(t, "incident_terminated", view.State)
	require.Nil(t, view.Result)
	require.Nil(t, view.Flow.Session)
	require.Equal(t, "deny", string(view.Flow.Attestation.Outcome))
	require.Equal(t, "trust.policy_profile_not_served", view.Flow.Attestation.Reason)
	require.False(t, view.Flow.Decision.Release)
	require.Equal(t, "trust_denied", string(view.Flow.Decision.Reason))
	require.Equal(t, view.Flow.Attestation.AttestationID, view.Flow.Decision.AttestationID)
	require.Equal(t, []string{"REQUEST_RECEIVED", "TRUST_EVALUATED", "RELEASE_DECIDED"}, f.kinds()[before:])
	require.Equal(t, `sagvd_release_decisions_total{decision="trust_denied"} 1`, f.metric(`sagvd_release_decisions_total{decision="trust_denied"}`))
}

// The operator's stop reaches a job that is under way. One that comes before
// the disclosures keeps the model side here, and the worker is given no job;
// one that comes while the worker computes keeps its answer here, right or
// not. Either way the job ends as a refusal at trust, signed and on the
// record, that names the stop.
func TestDaemon_AStopInTheMiddleOfAJob(t *testing.T) {
	refused := []string{"TRUST_EVALUATED", "SESSION_INVALIDATED", "RELEASE_DECIDED"}
	for _, tc := range []struct {
		name  string
		asked int32 // which time the list is asked it has the stop
		did   []string
		sent  bool // the worker was given the job
	}{
		{"before the disclosures", 2, flowKinds[:3], false},
		{"before the answer is given", 3, append(slices.Clone(flowKinds), "VALIDATION_COMPLETED"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked, held atomic.Int32
			f := newDaemonFixture(t, nil, func(o *orchestration.AuthorityOptions) {
				o.StopList = func() (revocation.List, error) {
					return revocation.List{Serial: 8, StopAll: asked.Add(1) >= tc.asked, Reason: "incident 12"}, nil
				}
				o.StopHold = func() (done func()) {
					held.Add(1)
					return sync.OnceFunc(func() { held.Add(-1) })
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			id := f.submit(PolicyProfileGate)
			err := f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) })
			if tc.sent {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "Shutdown before any JobRequest")
			}
			view := f.waitJob(id, "failed")
			require.Equal(t, CodeTrustDenied, view.Error.Code)
			require.Contains(t, view.Error.Message, "incident 12")
			require.Equal(t, "incident_terminated", view.State)
			require.Nil(t, view.Result, "the answer is not given")
			require.Nil(t, view.Gate)
			require.Equal(t, append(slices.Clone(tc.did), refused...), f.kinds())
			require.NoError(t, f.audit.chain.Verify(f.audit.keys))
			fl := view.Flow
			require.Equal(t, trust.ReasonOperatorStop, fl.Attestation.Reason)
			require.Equal(t, "deny", string(fl.Attestation.Outcome))
			require.False(t, fl.Decision.Release)
			require.Equal(t, "trust_denied", string(fl.Decision.Reason))
			require.Equal(t, fl.Attestation.AttestationID, fl.Decision.AttestationID)
			require.NoError(t, fl.Decision.VerifySignature(f.mat.Store))
			require.Equal(t, `sagvd_release_decisions_total{decision="trust_denied"} 1`, f.metric(`sagvd_release_decisions_total{decision="trust_denied"}`))
			require.Equal(t, `sagvd_jobs_completed_total{outcome="fail"} 1`, f.metric(`sagvd_jobs_completed_total{outcome="fail"}`))
			require.Empty(t, f.metric(`sagvd_release_decisions_total{decision="release"}`))
			require.Eventually(t, func() bool { return strings.Contains(f.logs.String(), "stop_serial=8") }, 5*time.Second, 5*time.Millisecond,
				"the log, to which a job's end is written last, does not name the stop")
			require.Equal(t, tc.asked, asked.Load())
			require.Zero(t, held.Load(), "no list is kept back once the job is over")
		})
	}
}

// A model that misses its references is refused: a signed release=false,
// the session closed as an incident, the answer withheld. An answer that
// is not an answer aborts the flow as an integrity incident. A bundle
// that changed between submission and dispatch aborts it at disclosure.
func TestDaemon_RefusesAndAbortsOnTheRecord(t *testing.T) {
	f := newDaemonFixture(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	id := f.submit(PolicyProfileGate)
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, map[[2]int]float32{{1, 2}: 0.5}) }))
	view := f.waitJob(id, "failed")
	require.Equal(t, CodeGateFailed, view.Error.Code)
	require.Nil(t, view.Result, "a refused answer is withheld")
	require.Equal(t, "FAIL", view.Gate.Level)
	require.Equal(t, "incident_terminated", view.State)
	require.False(t, view.Flow.Decision.Release)
	require.Equal(t, "validation_fail", string(view.Flow.Decision.Reason))
	require.Equal(t, "validation_hard_fail", view.Flow.Incident.Scenario)
	require.Equal(t, "invalidated", string(view.Flow.Session.State))
	want := append(append([]string{}, flowKinds...), "VALIDATION_FINDING", "VALIDATION_FINDING", "VALIDATION_FINDING",
		"VALIDATION_COMPLETED", "RELEASE_DECIDED", "INCIDENT_DETECTED", "SESSION_INVALIDATED", "INCIDENT_TERMINATED")
	require.Equal(t, want, f.kinds())
	require.Equal(t, `sagvd_release_decisions_total{decision="refuse"} 1`, f.metric(`sagvd_release_decisions_total{decision="refuse"}`))

	// Not an answer: the candidate is on record, then the flow aborts.
	before := len(f.kinds())
	id2 := f.submit(PolicyProfileGate)
	require.NoError(t, f.worker(ctx, func(string) []byte { return []byte("not a gate output") }))
	view = f.waitJob(id2, "failed")
	require.Equal(t, CodeGateOutputInvalid, view.Error.Code)
	require.Equal(t, "integrity", view.Error.Category)
	require.Equal(t, "incident_terminated", view.State)
	require.NotNil(t, view.Flow.Abort)
	require.Equal(t, "judge", view.Flow.Abort.Stage)
	require.True(t, view.Flow.Abort.Incident)
	require.Nil(t, view.Flow.Decision)
	tail := f.kinds()[before:]
	require.Equal(t, []string{"CANDIDATE_RECEIVED", "INCIDENT_DETECTED", "SESSION_INVALIDATED"}, tail[len(tail)-3:])

	// The bundle is not the one the job named: the session was issued,
	// nothing was disclosed.
	before = len(f.kinds())
	id3 := f.submit(PolicyProfileGate)
	require.NoError(t, os.WriteFile(filepath.Join(f.dir, f.sealed.Bundle), []byte("no longer the bundle"), 0o644))
	require.Error(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }), "the worker gets no job")
	view = f.waitJob(id3, "failed")
	require.Equal(t, CodeGenomeInvalid, view.Error.Code)
	require.Equal(t, "disclose", view.Flow.Abort.Stage)
	require.False(t, view.Flow.Abort.Incident)
	require.Equal(t, "invalidated", string(view.Flow.Session.State))
	require.Equal(t, []string{"REQUEST_RECEIVED", "TRUST_EVALUATED", "SESSION_ISSUED", "SESSION_INVALIDATED"}, f.kinds()[before:])
	require.NoError(t, f.audit.chain.Verify(f.audit.keys))
}

// movedClock is the system's clock, moved forward by moved.
type movedClock struct{ moved atomic.Int64 }

func (c *movedClock) Now() time.Time { return time.Now().Add(time.Duration(c.moved.Load())) }

func (c *movedClock) Since(t time.Time) time.Duration { return c.Now().Sub(t) }

// onRecordAt is a time as an event or a finding writes it.
var onRecordAt = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z`)

// validation is what validation wrote about the job of view: the payload of
// each of its events, in order, and the result as JSON. MANIFEST and TIME stand
// for what differs from run to run.
func (f *daemonFixture) validation(view JobView) []string {
	f.t.Helper()
	fixed := func(raw []byte) string {
		return onRecordAt.ReplaceAllString(strings.ReplaceAll(string(raw), view.ManifestID, "MANIFEST"), "TIME")
	}
	var out []string
	for _, e := range audittest.Events(f.t, f.audit.chain) {
		if strings.HasPrefix(string(e.Kind), "VALIDATION_") {
			require.Equal(f.t, view.ManifestID, e.ManifestID.String())
			require.Equal(f.t, view.SessionID, e.SessionID.String())
			out = append(out, string(e.Kind)+" "+fixed(e.Payload))
		}
	}
	raw, err := json.Marshal(view.Flow.Validation)
	require.NoError(f.t, err)
	return append(out, fixed(raw))
}

// What validation writes about a job, byte for byte, for each way it can end:
// the answer passes; the gate refuses it; the gate passes it, and one of its
// answers is another than the reference's; an operational check fails, and the
// other two dimensions are left off the record.
func TestDaemon_WhatValidationWritesAboutAJob(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		perturb map[[2]int]float32
		ahead   time.Duration // the authority's clock moves while the worker computes
		status  string
		want    []string
	}{
		{
			name: "the answer passes", status: "succeeded",
			want: []string{
				`VALIDATION_STARTED {"manifest_id":"MANIFEST","session_id":"ses-t1-0000000000000001"}`,
				`VALIDATION_DIMENSION_EVALUATED {"dimension":"operational","findings":0,"manifest_id":"MANIFEST","score":1,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"pass"}`,
				`VALIDATION_DIMENSION_EVALUATED {"detail":{"agreed":3,"critical_disagreed":0,"results":[{"actual_index":0,"agree":true,"critical":true,"expected_index":0,"id":"fx-000"},{"actual_index":1,"agree":true,"critical":true,"expected_index":1,"id":"fx-001"},{"actual_index":1,"agree":true,"critical":false,"expected_index":1,"id":"fx-002"}],"total":3},"dimension":"semantic","evaluator":"top1-agreement","findings":0,"manifest_id":"MANIFEST","score":1,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"pass"}`,
				`VALIDATION_DIMENSION_EVALUATED {"detail":{"atol":0.01,"attempts":[{"kind":"pinned-replay","level":"EXACT","max_abs_err":0,"name":"pinned replay","rung":0}],"door":"pinned replay","fixtures":3,"level":"EXACT","rtol":0.001,"rung":0},"dimension":"behavioral","evaluator":"equivalence-ladder","findings":0,"manifest_id":"MANIFEST","score":1,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"pass"}`,
				`VALIDATION_COMPLETED {"behavioral_evaluated":true,"behavioral_verdict":"pass","manifest_id":"MANIFEST","operational_verdict":"pass","overall_verdict":"pass","semantic_evaluated":true,"semantic_verdict":"pass","session_id":"ses-t1-0000000000000001","total_findings":0,"validation_result_id":"vr-t1-ses-t1-0000000000000001-0000000000000005"}`,
				`{"schema_version":1,"validation_result_id":"vr-t1-ses-t1-0000000000000001-0000000000000005","session_id":"ses-t1-0000000000000001","manifest_id":"MANIFEST","dimensions":{"behavioral":{"verdict":"pass","score":1,"threshold":1},"operational":{"verdict":"pass","score":1,"threshold":1},"semantic":{"verdict":"pass","score":1,"threshold":1}},"overall_verdict":"pass","evidence":[{"audit_event_id":"rp-val-t1-start-0000000000000001","kind":"VALIDATION_STARTED"},{"audit_event_id":"rp-val-t1-dim-0000000000000002","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-dim-0000000000000003","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-dim-0000000000000004","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-done-0000000000000006","kind":"VALIDATION_COMPLETED"}],"validated_at":"TIME"}`,
			},
		},
		{
			name: "the gate refuses it", perturb: map[[2]int]float32{{1, 0}: 10}, status: "failed",
			want: []string{
				`VALIDATION_STARTED {"manifest_id":"MANIFEST","session_id":"ses-t1-0000000000000001"}`,
				`VALIDATION_DIMENSION_EVALUATED {"dimension":"operational","findings":0,"manifest_id":"MANIFEST","score":1,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"pass"}`,
				`VALIDATION_DIMENSION_EVALUATED {"detail":{"agreed":2,"critical_disagreed":1,"results":[{"actual_index":0,"agree":true,"critical":true,"expected_index":0,"id":"fx-000"},{"actual_index":0,"agree":false,"critical":true,"expected_index":1,"id":"fx-001"},{"actual_index":1,"agree":true,"critical":false,"expected_index":1,"id":"fx-002"}],"total":3},"dimension":"semantic","evaluator":"top1-agreement","findings":1,"manifest_id":"MANIFEST","score":0.6666666666666666,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"fail"}`,
				`VALIDATION_DIMENSION_EVALUATED {"detail":{"atol":0.01,"attempts":[{"kind":"pinned-replay","level":"FAIL","max_abs_err":10,"name":"pinned replay","rung":0},{"kind":"native-float","level":"FAIL","max_abs_err":10,"name":"native float","rung":1}],"fixtures":3,"level":"FAIL","rtol":0.001,"rung":0},"dimension":"behavioral","evaluator":"equivalence-ladder","findings":3,"manifest_id":"MANIFEST","score":0,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"fail"}`,
				`VALIDATION_FINDING {"code":"sem.top1_disagreement","dimension":"semantic","manifest_id":"MANIFEST","message":"fixture fx-001: top-1 index 0, reference 1","session_id":"ses-t1-0000000000000001","severity":"error"}`,
				`VALIDATION_FINDING {"code":"reconstruction_door_failed","dimension":"behavioral","manifest_id":"MANIFEST","message":"door \"pinned replay\" (rung 0) failed the gate: FAIL (maxAbs=10)","session_id":"ses-t1-0000000000000001","severity":"error"}`,
				`VALIDATION_FINDING {"code":"reconstruction_door_failed","dimension":"behavioral","manifest_id":"MANIFEST","message":"door \"native float\" (rung 1) failed the gate: FAIL (maxAbs=10)","session_id":"ses-t1-0000000000000001","severity":"error"}`,
				`VALIDATION_FINDING {"code":"reconstruction_no_door_opened","dimension":"behavioral","manifest_id":"MANIFEST","message":"no determinism-ladder door reproduced the sealed reference; reconstitution blocked (fail-closed)","session_id":"ses-t1-0000000000000001","severity":"error"}`,
				`VALIDATION_COMPLETED {"behavioral_evaluated":true,"behavioral_verdict":"fail","manifest_id":"MANIFEST","operational_verdict":"pass","overall_verdict":"fail","semantic_evaluated":true,"semantic_verdict":"fail","session_id":"ses-t1-0000000000000001","total_findings":4,"validation_result_id":"vr-t1-ses-t1-0000000000000001-0000000000000009"}`,
				`{"schema_version":1,"validation_result_id":"vr-t1-ses-t1-0000000000000001-0000000000000009","session_id":"ses-t1-0000000000000001","manifest_id":"MANIFEST","dimensions":{"behavioral":{"verdict":"fail","score":0,"threshold":1,"details":[{"code":"reconstruction_door_failed","severity":"error","message":"door \"pinned replay\" (rung 0) failed the gate: FAIL (maxAbs=10)"},{"code":"reconstruction_door_failed","severity":"error","message":"door \"native float\" (rung 1) failed the gate: FAIL (maxAbs=10)"},{"code":"reconstruction_no_door_opened","severity":"error","message":"no determinism-ladder door reproduced the sealed reference; reconstitution blocked (fail-closed)"}]},"operational":{"verdict":"pass","score":1,"threshold":1},"semantic":{"verdict":"fail","score":0.6666666666666666,"threshold":1,"details":[{"code":"sem.top1_disagreement","severity":"error","message":"fixture fx-001: top-1 index 0, reference 1"}]}},"overall_verdict":"fail","evidence":[{"audit_event_id":"rp-val-t1-start-0000000000000001","kind":"VALIDATION_STARTED"},{"audit_event_id":"rp-val-t1-dim-0000000000000002","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-dim-0000000000000003","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-dim-0000000000000004","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-find-0000000000000005","kind":"VALIDATION_FINDING"},{"audit_event_id":"rp-val-t1-find-0000000000000006","kind":"VALIDATION_FINDING"},{"audit_event_id":"rp-val-t1-find-0000000000000007","kind":"VALIDATION_FINDING"},{"audit_event_id":"rp-val-t1-find-0000000000000008","kind":"VALIDATION_FINDING"},{"audit_event_id":"rp-val-t1-done-000000000000000a","kind":"VALIDATION_COMPLETED"}],"validated_at":"TIME"}`,
			},
		},
		{
			name:    "the gate passes it, one answer is another",
			mutate:  func(c *Config) { c.Genome.Gate.MaxNonCriticalOutliers = 1 },
			perturb: map[[2]int]float32{{2, 2}: 5}, status: "failed",
			want: []string{
				`VALIDATION_STARTED {"manifest_id":"MANIFEST","session_id":"ses-t1-0000000000000001"}`,
				`VALIDATION_DIMENSION_EVALUATED {"dimension":"operational","findings":0,"manifest_id":"MANIFEST","score":1,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"pass"}`,
				`VALIDATION_DIMENSION_EVALUATED {"detail":{"agreed":2,"critical_disagreed":0,"results":[{"actual_index":0,"agree":true,"critical":true,"expected_index":0,"id":"fx-000"},{"actual_index":1,"agree":true,"critical":true,"expected_index":1,"id":"fx-001"},{"actual_index":2,"agree":false,"critical":false,"expected_index":1,"id":"fx-002"}],"total":3},"dimension":"semantic","evaluator":"top1-agreement","findings":1,"manifest_id":"MANIFEST","score":0.6666666666666666,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"fail"}`,
				`VALIDATION_DIMENSION_EVALUATED {"detail":{"atol":0.01,"attempts":[{"kind":"pinned-replay","level":"FAIL","max_abs_err":5,"name":"pinned replay","rung":0},{"kind":"native-float","level":"EQUIVALENT","max_abs_err":5,"name":"native float","rung":1}],"door":"native float","fixtures":3,"level":"EQUIVALENT","rtol":0.001,"rung":1},"dimension":"behavioral","evaluator":"equivalence-ladder","findings":1,"manifest_id":"MANIFEST","score":0.6666666666666666,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"pass"}`,
				`VALIDATION_FINDING {"code":"sem.top1_disagreement","dimension":"semantic","manifest_id":"MANIFEST","message":"fixture fx-002: top-1 index 2, reference 1","session_id":"ses-t1-0000000000000001","severity":"warning"}`,
				`VALIDATION_FINDING {"code":"equivalence_outlier","dimension":"behavioral","manifest_id":"MANIFEST","message":"fixture \"fx-002\" outside tolerance (maxAbs=5 maxRel=0.4)","session_id":"ses-t1-0000000000000001","severity":"error"}`,
				`VALIDATION_COMPLETED {"behavioral_evaluated":true,"behavioral_verdict":"pass","manifest_id":"MANIFEST","operational_verdict":"pass","overall_verdict":"fail","semantic_evaluated":true,"semantic_verdict":"fail","session_id":"ses-t1-0000000000000001","total_findings":2,"validation_result_id":"vr-t1-ses-t1-0000000000000001-0000000000000007"}`,
				`{"schema_version":1,"validation_result_id":"vr-t1-ses-t1-0000000000000001-0000000000000007","session_id":"ses-t1-0000000000000001","manifest_id":"MANIFEST","dimensions":{"behavioral":{"verdict":"pass","score":0.6666666666666666,"threshold":1,"details":[{"code":"equivalence_outlier","severity":"error","message":"fixture \"fx-002\" outside tolerance (maxAbs=5 maxRel=0.4)"}]},"operational":{"verdict":"pass","score":1,"threshold":1},"semantic":{"verdict":"fail","score":0.6666666666666666,"threshold":1,"details":[{"code":"sem.top1_disagreement","severity":"warning","message":"fixture fx-002: top-1 index 2, reference 1"}]}},"overall_verdict":"fail","evidence":[{"audit_event_id":"rp-val-t1-start-0000000000000001","kind":"VALIDATION_STARTED"},{"audit_event_id":"rp-val-t1-dim-0000000000000002","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-dim-0000000000000003","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-dim-0000000000000004","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-find-0000000000000005","kind":"VALIDATION_FINDING"},{"audit_event_id":"rp-val-t1-find-0000000000000006","kind":"VALIDATION_FINDING"},{"audit_event_id":"rp-val-t1-done-0000000000000008","kind":"VALIDATION_COMPLETED"}],"validated_at":"TIME"}`,
			},
		},
		{
			name: "an operational check fails", ahead: 2 * time.Hour, status: "failed",
			want: []string{
				`VALIDATION_STARTED {"manifest_id":"MANIFEST","session_id":"ses-t1-0000000000000001"}`,
				`VALIDATION_DIMENSION_EVALUATED {"dimension":"operational","findings":2,"manifest_id":"MANIFEST","score":0.6666666666666666,"session_id":"ses-t1-0000000000000001","threshold":1,"verdict":"fail"}`,
				`VALIDATION_FINDING {"code":"op.attestation_ttl","dimension":"operational","manifest_id":"MANIFEST","message":"attestation expired at TIME; now is TIME","session_id":"ses-t1-0000000000000001","severity":"error"}`,
				`VALIDATION_FINDING {"code":"op.session_valid","dimension":"operational","manifest_id":"MANIFEST","message":"session expired","session_id":"ses-t1-0000000000000001","severity":"error"}`,
				`VALIDATION_COMPLETED {"behavioral_evaluated":false,"manifest_id":"MANIFEST","operational_verdict":"fail","overall_verdict":"fail","semantic_evaluated":false,"session_id":"ses-t1-0000000000000001","total_findings":2,"validation_result_id":"vr-t1-ses-t1-0000000000000001-0000000000000005"}`,
				`{"schema_version":1,"validation_result_id":"vr-t1-ses-t1-0000000000000001-0000000000000005","session_id":"ses-t1-0000000000000001","manifest_id":"MANIFEST","dimensions":{"operational":{"verdict":"fail","score":0.6666666666666666,"threshold":1,"details":[{"code":"op.attestation_ttl","severity":"error","message":"attestation expired at TIME; now is TIME"},{"code":"op.session_valid","severity":"error","message":"session expired"}]}},"overall_verdict":"fail","evidence":[{"audit_event_id":"rp-val-t1-start-0000000000000001","kind":"VALIDATION_STARTED"},{"audit_event_id":"rp-val-t1-dim-0000000000000002","kind":"VALIDATION_DIMENSION_EVALUATED"},{"audit_event_id":"rp-val-t1-find-0000000000000003","kind":"VALIDATION_FINDING"},{"audit_event_id":"rp-val-t1-find-0000000000000004","kind":"VALIDATION_FINDING"},{"audit_event_id":"rp-val-t1-done-0000000000000006","kind":"VALIDATION_COMPLETED"}],"validated_at":"TIME"}`,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &movedClock{}
			f := newDaemonFixture(t, tc.mutate, func(o *orchestration.AuthorityOptions) { o.Clock, o.IDNonce = clock, "t1" })
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			id := f.submit(PolicyProfileGate)
			require.NoError(t, f.worker(ctx, func(string) []byte {
				clock.moved.Store(int64(tc.ahead))
				return f.sealed.rightOutput(t, tc.perturb)
			}))
			require.Equal(t, tc.want, f.validation(f.waitJob(id, tc.status)))
		})
	}
}

// Whoever reads a job that failed on a file of this host is told what was wrong
// with it, and nowhere in the job where that file is. The daemon's log has it.
func TestDaemon_AJobDoesNotSayWhereThisHostKeepsItsFiles(t *testing.T) {
	f := newDaemonFixture(t, nil)
	id := f.submit(PolicyProfileGate)
	aside := f.dir + ".aside"
	require.NoError(t, os.Rename(f.dir, aside))
	require.NoError(t, os.Symlink(f.dir, f.dir)) // it leads to itself: root does not look into it either
	t.Cleanup(func() { _ = errors.Join(os.Remove(f.dir), os.Rename(aside, f.dir)) })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.Error(t, f.worker(ctx, func(string) []byte { return nil }), "the worker gets no job")
	view := f.waitJob(id, "failed")
	const why = "genome.bundle_dir cannot be opened: open "
	told := why + filepath.Base(f.dir) + ": too many levels of symbolic links"
	require.Contains(t, view.Error.Message, told)
	require.Contains(t, view.Flow.Abort.Reason, told)
	raw, err := json.Marshal(view)
	require.NoError(t, err)
	require.NotContains(t, string(raw), filepath.Dir(f.dir))
	require.Eventually(t, func() bool { return strings.Contains(f.logs.String(), why+f.dir+": ") }, 5*time.Second, 10*time.Millisecond)
}

// A worker whose Evidence is older than runtime.evidence_max_age when a
// job is ready for it is told to attest again; the job keeps its place
// and the next attested session gets it.
func TestDaemon_StaleEvidenceIsToldToAttestAgain(t *testing.T) {
	f := newDaemonFixture(t, func(c *Config) { c.Runtime.EvidenceMaxAgeSeconds = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// The worker attests and waits for a job that arrives too late.
	stale := make(chan error, 1)
	go func() { stale <- f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }) }()
	require.Eventually(t, func() bool { return f.metric("sagvd_sessions_opened_total") == "sagvd_sessions_opened_total 1" }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(1500 * time.Millisecond)
	id := f.submit(PolicyProfileGate)
	select {
	case err := <-stale:
		require.Error(t, err, "the stale worker is sent away without a job")
	case <-time.After(10 * time.Second):
		t.Fatal("the stale worker was not sent away")
	}
	view, ok := f.queue.Get(id)
	require.True(t, ok)
	require.Equal(t, JobStatusQueued, view.Status, "the job kept its place")
	require.Equal(t, "sagvd_queue_depth 1", f.metric("sagvd_queue_depth"), "and waits")
	require.Equal(t, []string{"REQUEST_RECEIVED", "TRUST_EVALUATED"}, f.kinds())
	require.Contains(t, string(audittest.Events(t, f.audit.chain)[1].Payload), `"code":"evidence_stale"`)

	// A fresh session gets it.
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }))
	view = f.waitJob(id, "succeeded")
	require.Equal(t, "release_authorized", view.State)
}

// A worker that goes while it waits for a job takes none with it: its session
// ends then, not with job_timeout_seconds, its slot is free, and the job that
// comes goes to the next worker.
func TestDaemon_NoJobGoesToAWorkerThatHasLeft(t *testing.T) {
	f := newDaemonFixture(t, func(c *Config) { c.Runtime.JobTimeoutSeconds = 600 })
	short, over := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer over()
	require.ErrorIs(t, f.worker(short, nil), client.ErrNoJob, "it waited, and left")
	id := f.submit(PolicyProfileGate)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }))
	view := f.waitJob(id, "succeeded")
	require.Equal(t, "release_authorized", view.State)
	require.Equal(t, 1, countKind(f.kinds(), "TRUST_EVALUATED"), "one worker was ever judged for it")
}

// lateConn is a connection whose reader, once the handshake is over, does not
// come to what is on the wire before its read is ended, as on a busy machine:
// it gives that to the reads after.
type lateConn struct {
	net.Conn
	late  atomic.Bool
	ended chan struct{}
}

func (c *lateConn) SetDeadline(t time.Time) error {
	if t.IsZero() { // the handshake is over
		c.late.Store(true)
	}
	return c.Conn.SetDeadline(t)
}

func (c *lateConn) SetReadDeadline(t time.Time) error {
	if c.late.CompareAndSwap(true, false) {
		close(c.ended)
	}
	if time.Now().Before(t) { // the last look, which ends here only with what is on the wire
		t = t.Add(10 * time.Second)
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

// A job that was taken as its worker left goes back to its place, untouched,
// and the next worker does it.
func TestDaemon_AJobTakenAsItsWorkerLeavesKeepsItsPlace(t *testing.T) {
	f := newDaemonFixture(t, nil)
	first, second := f.submit(PolicyProfileGate), f.submit(PolicyProfileGate)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()
	left := make(chan struct{})
	go func() {
		defer close(left)
		conn, err := net.Dial("tcp", lis.Addr().String())
		if err != nil {
			return
		}
		gone, cancel := context.WithCancel(context.Background())
		cancel()
		_ = f.workerConn(gone, conn, nil) // it attests, and leaves
	}()
	conn, err := lis.Accept()
	require.NoError(t, err)
	f.daemon.serveOne(context.Background(), &lateConn{Conn: conn, ended: make(chan struct{})})
	<-left
	for _, id := range []string{first, second} {
		view, ok := f.queue.Get(id)
		require.True(t, ok)
		require.Equal(t, JobStatusQueued, view.Status)
		require.Nil(t, view.StartedAt)
	}
	require.Equal(t, "sagvd_queue_depth 2", f.metric("sagvd_queue_depth"))
	require.Equal(t, []string{"REQUEST_RECEIVED", "REQUEST_RECEIVED"}, f.kinds(), "nobody was judged for it")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }))
	f.waitJob(first, "succeeded")
	view, _ := f.queue.Get(second)
	require.Equal(t, JobStatusQueued, view.Status, "the first is still the first")
}

// A job has job_timeout_seconds for itself, whenever in the session it comes:
// with 2 s, one that comes after 1.2 s and takes 1.2 s is done.
func TestDaemon_AJobThatComesLateHasItsTimeWhole(t *testing.T) {
	f := newDaemonFixture(t, func(c *Config) { c.Runtime.JobTimeoutSeconds = 2 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- f.worker(ctx, func(string) []byte {
			time.Sleep(1200 * time.Millisecond)
			return f.sealed.rightOutput(t, nil)
		})
	}()
	require.Eventually(t, func() bool { return f.metric("sagvd_sessions_opened_total") == "sagvd_sessions_opened_total 1" }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(1200 * time.Millisecond)
	id := f.submit(PolicyProfileGate)
	require.NoError(t, <-served)
	require.Equal(t, "release_authorized", f.waitJob(id, "succeeded").State)
}

// The jobs that wait are counted while no worker takes them: that is when the
// number is looked at.
func TestDaemon_WaitingJobsAreCountedWithoutAWorker(t *testing.T) {
	f := newDaemonFixture(t, nil)
	require.Equal(t, "sagvd_queue_depth 0", f.metric("sagvd_queue_depth"))
	first := f.submit(PolicyProfileGate)
	f.submit(PolicyProfileGate)
	require.Equal(t, "sagvd_queue_depth 2", f.metric("sagvd_queue_depth"))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }))
	f.waitJob(first, "succeeded")
	require.Equal(t, "sagvd_queue_depth 1", f.metric("sagvd_queue_depth"))
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}
