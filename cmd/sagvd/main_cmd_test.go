// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/jobstore"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/porttest"
)

// captureStdout runs fn with os.Stdout redirected into a pipe and returns
// what fn printed. The commands print their JSON result to stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	old := os.Stdout
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	func() {
		defer func() { os.Stdout = old; _ = w.Close() }()
		fn()
	}()
	out := <-done
	_ = r.Close()
	return out
}

// daemonConfig is a config runDaemon starts under: the material fixture's
// keys and pins, a sealed genome with its audit log, the operator's stop
// list, and every listener on a loopback port of the OS's choosing.
func daemonConfig(t *testing.T) (*materialFixture, Config) {
	t.Helper()
	f := newMaterialFixture(t)
	cfg := f.cfg
	cfg.Vault.ListenAddress = "127.0.0.1:0"
	cfg.HTTPAPI.ListenAddress = "127.0.0.1:0"
	cfg.Health.ListenAddress = ""
	cfg.Log = LogConfig{Level: "error", Format: "json"}
	cfg.Runtime.QueuePollMs = 10
	cfg.Genome.BundleDir = f.dir
	sealTestGenome(t, f.dir, genomeOptions{})
	cfg.Audit.LogPath = filepath.Join(f.dir, "returnpath.db")
	auditSeed := filepath.Join(f.dir, "audit.seed")
	require.NoError(t, os.WriteFile(auditSeed, bytes.Repeat([]byte{0x42}, crypto.Ed25519SeedSize), 0o600))
	cfg.Keys.AuditSigning = SigningKeyConfig{KeyID: "audit-1", SeedPath: auditSeed}
	opPriv, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	cfg.OperatorStop = OperatorStopConfig{KeyID: "operator-test", PublicKeyPath: writeFile(t, f.dir, "operator.pub", opPriv.Public().Bytes), ListPath: filepath.Join(f.dir, "stop.json")}
	writeStopList(t, cfg.OperatorStop.ListPath, opPriv, revocation.List{Serial: 1})
	// A plaintext escrow key, accepted under the simulated TEE only.
	escrowPriv, err := escrow.GenerateKey(kms.DefaultSuitePolicy().Writes())
	require.NoError(t, err)
	cfg.Genome.KeyEscrowPath = writeFile(t, f.dir, "escrow.key", escrow.PrivatePEM(escrowPriv))
	require.NoError(t, os.Chmod(cfg.Genome.KeyEscrowPath, 0o600))
	require.NoError(t, cfg.Validate())
	return f, cfg
}

// runUntilSignalled starts runDaemon on cfgPath, waits until ready says
// so, sends SIGTERM until the daemon has taken it, and returns what
// runDaemon returned. The test holds SIGTERM itself for the duration, so a
// signal that lands before the daemon registers for it cannot end the
// test binary.
func runUntilSignalled(t *testing.T, cfgPath string, ready func() bool) error {
	t.Helper()
	guard := make(chan os.Signal, 8)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)

	done := make(chan error, 1)
	go func() { done <- runDaemon([]string{"-config", cfgPath}) }()
	var early error
	var stoppedEarly bool
	require.Eventually(t, func() bool {
		select {
		case early = <-done:
			stoppedEarly = true
			return true
		default:
		}
		return ready()
	}, 15*time.Second, 20*time.Millisecond, "the daemon did not report ready")
	require.False(t, stoppedEarly, "the daemon stopped before it was ready: %v", early)

	pid := os.Getpid()
	var runErr error
	require.Eventually(t, func() bool {
		if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
			return false
		}
		select {
		case runErr = <-done:
			return true
		case <-time.After(50 * time.Millisecond):
			return false
		}
	}, 15*time.Second, time.Millisecond, "the daemon did not stop on SIGTERM")
	return runErr
}

func writeConfig(t *testing.T, dir, name string, cfg Config) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	return writeFile(t, dir, name, raw)
}

// freePort returns a loopback address of a port this test binary holds,
// for a listener whose bound address the test must know before the daemon
// reports it: no other test takes it while the binary lives (porttest).
func freePort(t *testing.T) string {
	t.Helper()
	return porttest.Addr(t)
}

// The daemon refuses to start on every input it cannot stand behind, in
// the order it reads them: flags, the config file, its validation, the
// secrets it names, the key material, the audit log, the operator's stop
// list, and the listeners it binds.
func TestRunDaemon_RefusesBeforeServing(t *testing.T) {
	f, cfg := daemonConfig(t)
	absent := filepath.Join(f.dir, "absent")
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = taken.Close() }()

	invalid := cfg
	invalid.Vault.ListenAddress = ""
	noToken := cfg
	noToken.HTTPAPI.BearerTokenFile = absent
	noPeer := cfg
	noPeer.TEE.Peer.MeasurementPath = absent
	noAuditDir := cfg
	noAuditDir.Audit.LogPath = filepath.Join(absent, "rp.db")
	noStopList := cfg
	noStopList.OperatorStop.ListPath = absent
	noConsoleDir := cfg
	noConsoleDir.Console = ConsoleConfig{ListenAddress: "127.0.0.1:0", Dir: cfg.TEE.SeedPath}
	apiTaken := cfg
	apiTaken.HTTPAPI.ListenAddress = taken.Addr().String()
	healthTaken := cfg
	healthTaken.Health.ListenAddress = taken.Addr().String()

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no flags":             {nil, "-config is required"},
		"undefined flag":       {[]string{"-nope"}, "flag provided but not defined"},
		"missing config":       {[]string{"-config", absent}, "open config"},
		"invalid config":       {[]string{"-config", writeConfig(t, f.dir, "invalid.json", invalid)}, "sagvd: config validation"},
		"token file missing":   {[]string{"-config", writeConfig(t, f.dir, "notoken.json", noToken)}, "http_api.bearer_token_file"},
		"materials missing":    {[]string{"-config", writeConfig(t, f.dir, "nopeer.json", noPeer)}, "tee.peer.measurement_path"},
		"audit log unopenable": {[]string{"-config", writeConfig(t, f.dir, "noaudit.json", noAuditDir)}, "open audit.log_path"},
		"stop list missing":    {[]string{"-config", writeConfig(t, f.dir, "nostop.json", noStopList)}, "sagvd: operator_stop"},
		"console.dir a file":   {[]string{"-config", writeConfig(t, f.dir, "noconsole.json", noConsoleDir)}, "sagvd: console.dir"},
		"api address taken":    {[]string{"-config", writeConfig(t, f.dir, "apitaken.json", apiTaken)}, "HTTP API listen"},
		"health address taken": {[]string{"-config", writeConfig(t, f.dir, "healthtaken.json", healthTaken)}, "sagvd: health server"},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, runDaemon(tc.args), tc.want)
		})
	}
}

// The daemon starts whole — keys, TEE, audit log, operator stop, gate
// jobs, the Return Path listener, the REST API and the health server —
// answers probes, and stops cleanly on SIGTERM: every listener closed,
// nothing left running.
func TestRunDaemon_ServesUntilSignalled(t *testing.T) {
	f, cfg := daemonConfig(t)
	cfg.Health.ListenAddress = freePort(t)
	cfg.HTTPAPI.ListenAddress = freePort(t)
	cfgPath := writeConfig(t, f.dir, "daemon.json", cfg)
	client := &http.Client{Timeout: 2 * time.Second}
	probe := func(url string) (int, bool) {
		resp, err := client.Get(url)
		if err != nil {
			return 0, false
		}
		_ = resp.Body.Close()
		return resp.StatusCode, true
	}
	health := "http://" + cfg.Health.ListenAddress
	api := "http://" + cfg.HTTPAPI.ListenAddress
	var metricsBody []byte
	runErr := runUntilSignalled(t, cfgPath, func() bool {
		if code, ok := probe(health + "/readyz"); !ok || code != http.StatusOK {
			return false
		}
		code, ok := probe(health + "/healthz")
		require.True(t, ok)
		require.Equal(t, http.StatusOK, code)
		code, ok = probe(api + "/v1/jobs/no-such-job")
		require.True(t, ok, "the REST API is up")
		require.Equal(t, http.StatusNotFound, code)
		resp, err := client.Get(health + "/metrics")
		require.NoError(t, err)
		metricsBody, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err)
		return true
	})
	require.NoError(t, runErr)
	require.Contains(t, string(metricsBody), "sagvd_start_unix")
	require.Contains(t, string(metricsBody), `vg_tee_capability_total{available="true",provider="simulated"} 1`)
	_, ok := probe(health + "/healthz")
	require.False(t, ok, "the health server is closed")
	_, ok = probe(api + "/v1/jobs/no-such-job")
	require.False(t, ok, "the REST API is closed")
	st, err := os.Stat(cfg.Audit.LogPath)
	require.NoError(t, err)
	require.Positive(t, st.Size(), "the audit log was created")

	// Without gate jobs there is no audit log, nobody asks for the stop list,
	// and the REST API accepts no jobs; the daemon says so at start and still
	// serves its listeners.
	bare := cfg
	bare.Genome = GenomeConfig{Gate: cfg.Genome.Gate}
	bare.Audit.LogPath = ""
	bare.OperatorStop = OperatorStopConfig{KeyID: "operator", PublicKeyPath: filepath.Join(f.dir, "no such key"), ListPath: filepath.Join(f.dir, "no such list")}
	bare.Health.ListenAddress = freePort(t)
	bare.HTTPAPI.ListenAddress = freePort(t)
	// It answers for the jobs that it kept, and where its files are stands in no
	// answer: its configuration names them.
	acme := filepath.Join(f.dir, "jobs of acme")
	require.NoError(t, os.Mkdir(acme, 0o700))
	bare.Queue.Path = filepath.Join(acme, "jobs.db")
	jobs, err := jobstore.Open(bare.Queue.Path)
	require.NoError(t, err)
	require.NoError(t, jobs.Put(jobstore.Record{ID: "kept", Status: jobstore.StatusFailed}))
	require.NoError(t, jobs.PutView("kept", []byte(`{"error":{"message":"open `+acme+`/gen-0.key: permission denied"}}`)))
	require.NoError(t, jobs.Close())
	require.NoError(t, bare.Validate())
	bareAPI := "http://" + bare.HTTPAPI.ListenAddress
	var submitCode int
	var kept []byte
	runErr = runUntilSignalled(t, writeConfig(t, f.dir, "bare.json", bare), func() bool {
		code, ok := probe("http://" + bare.Health.ListenAddress + "/readyz")
		if !ok || code != http.StatusOK {
			return false
		}
		resp, err := client.Post(bareAPI+"/v1/jobs", "application/json", strings.NewReader(`{"genome":{"bundle":"gen-0.genome","key_file":"gen-0.key"}}`))
		require.NoError(t, err)
		_ = resp.Body.Close()
		submitCode = resp.StatusCode
		resp, err = client.Get(bareAPI + "/v1/jobs/kept")
		require.NoError(t, err)
		kept, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err)
		return true
	})
	require.NoError(t, runErr)
	require.Equal(t, http.StatusServiceUnavailable, submitCode, "gate jobs are not configured")
	require.JSONEq(t, `{"error":{"message":"open gen-0.key: permission denied"}}`, string(kept))
}

// What the daemon says at its start of the audit log that it goes on with: how
// many events there are, and how many of them stand in the live segment.
func TestRunDaemon_SaysWhatItsAuditLogHolds(t *testing.T) {
	f, cfg := daemonConfig(t)
	a, _ := openSegmentedAudit(t, cfg, shared_time.NewSystemClock())
	require.NoError(t, os.MkdirAll(cfg.Audit.ArchiveDirectory(), 0o700))
	refuse(t, a, 3)
	closeAsV0150(t, a)
	refuse(t, a, 1)
	require.NoError(t, a.Close())

	cfg.Log.Level, cfg.Health.ListenAddress = "info", freePort(t)
	stderr := os.Stderr
	defer func() { os.Stderr = stderr }()
	said, err := os.Create(filepath.Join(t.TempDir(), "said"))
	require.NoError(t, err)
	os.Stderr = said
	require.NoError(t, runUntilSignalled(t, writeConfig(t, f.dir, "daemon.json", cfg), func() bool {
		resp, err := http.Get("http://" + cfg.Health.ListenAddress + "/readyz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}))
	os.Stderr = stderr
	require.NoError(t, said.Close())
	text, err := os.ReadFile(said.Name())
	require.NoError(t, err)
	require.Contains(t, string(text), `"events":5,"live_segment_events":2,`)
}

// workerOf is a worker of the daemon that cfg describes: tee.peer pins its
// TEE, the registry has its signing key, and it holds the session-sealing key.
func workerOf(t *testing.T, f *materialFixture, cfg Config) *daemonFixture {
	t.Helper()
	clock := shared_time.NewSystemClock()
	w := &daemonFixture{t: t, clock: clock, workerStore: keys.NewInMemoryStore(clock)}
	var err error
	w.vaultSim, err = tee.NewSimulated([]byte(cfg.TEE.WorkloadDescriptor), f.teeSeed)
	require.NoError(t, err)
	w.workerSim, err = tee.NewSimulated([]byte("a worker"), nil)
	require.NoError(t, err)
	f.rewrite(t, cfg.TEE.Peer.PublicKeyPath, w.workerSim.PublicKey())
	f.rewrite(t, cfg.TEE.Peer.MeasurementPath, w.workerSim.Measurement())
	signs, err := w.workerStore.GenerateSigning("worker-1", keys.PurposeSigningAuthority)
	require.NoError(t, err)
	registry, err := json.Marshal(WorkerRegistryFile{Workers: []WorkerEntry{{KeyID: "worker-1", SigningPublicKeyHex: hex.EncodeToString(signs.PublicKey)}}})
	require.NoError(t, err)
	f.rewrite(t, cfg.Workers.RegistryPath, registry)
	sealing, err := os.ReadFile(cfg.Keys.SessionSealing.MaterialPath)
	require.NoError(t, err)
	require.NoError(t, w.workerStore.RegisterSealing(ids.KeyID(cfg.Keys.SessionSealing.KeyID), sealing))
	return w
}

// The daemon holds its gate jobs to the operator's stop as its configuration
// has one. With none, and under a list that stops nothing, a job goes through
// to its answer; under a stop it is refused at trust, for the operator's
// reason.
func TestRunDaemon_HoldsItsJobsToTheOperatorsStop(t *testing.T) {
	for name, tc := range map[string]struct {
		stop *revocation.List // nil: the configuration has no operator_stop
		ends JobStatus
	}{
		"no operator_stop":          {nil, JobStatusSucceeded},
		"a list that stops nothing": {&revocation.List{Serial: 2}, JobStatusSucceeded},
		"a stop":                    {&revocation.List{Serial: 2, StopAll: true, Reason: "incident 12"}, JobStatusFailed},
	} {
		t.Run(name, func(t *testing.T) {
			f, cfg := daemonConfig(t)
			cfg.Vault.ListenAddress, cfg.HTTPAPI.ListenAddress, cfg.Health.ListenAddress = freePort(t), freePort(t), freePort(t)
			cfg.OperatorStop = OperatorStopConfig{}
			if tc.stop != nil {
				k := newStopKept(t)
				k.place(t, k.sign(t, *tc.stop))
				cfg.OperatorStop = k.cfg
			}
			w, genome := workerOf(t, f, cfg), sealTestGenome(t, f.dir, genomeOptions{})
			answer := genome.rightOutput(t, nil)

			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			asks := func(method, url, body string, into any) error {
				req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
				if err != nil {
					return err
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					return err
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode >= 300 {
					return errors.New(resp.Status)
				}
				if into == nil {
					return nil
				}
				return json.NewDecoder(resp.Body).Decode(into)
			}
			var job JobView
			carried := func() error {
				var sent submitResponse
				jobs := "http://" + cfg.HTTPAPI.ListenAddress + "/v1/jobs"
				if err := asks(http.MethodPost, jobs, `{"genome":{"bundle":"`+genome.Bundle+`","key_file":"`+genome.KeyFile+`"}}`, &sent); err != nil {
					return err
				}
				conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", cfg.Vault.ListenAddress)
				if err != nil {
					return err
				}
				served := w.workerConn(ctx, conn, func(string) ([]byte, error) { return answer, nil })
				for job.Status != JobStatusSucceeded && job.Status != JobStatusFailed {
					if err := asks(http.MethodGet, jobs+"/"+sent.JobID, "", &job); err != nil {
						return errors.Join(err, served)
					}
					time.Sleep(10 * time.Millisecond)
				}
				return nil
			}
			var failed error
			require.NoError(t, runUntilSignalled(t, writeConfig(t, f.dir, "daemon.json", cfg), func() bool {
				if asks(http.MethodGet, "http://"+cfg.Health.ListenAddress+"/readyz", "", nil) != nil {
					return false
				}
				failed = carried()
				return true
			}))
			require.NoError(t, failed)
			require.Equal(t, tc.ends, job.Status, "%+v", job.Error)
			if tc.ends == JobStatusFailed {
				require.Equal(t, CodeTrustDenied, job.Error.Code)
				require.Contains(t, job.Error.Message, "incident 12")
			} else {
				require.Equal(t, answer, mustHex(t, job.Result.BytesHex))
			}
		})
	}
}

// The logger follows log.level and log.format: the level gates what is
// written, the format picks the handler.
func TestBuildLogger(t *testing.T) {
	ctx := t.Context()
	for level, want := range map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError, "anything-else": slog.LevelInfo} {
		l := buildLogger(LogConfig{Level: level, Format: "json"})
		require.True(t, l.Enabled(ctx, want), level)
		require.False(t, l.Enabled(ctx, want-1), level)
		require.IsType(t, &slog.JSONHandler{}, l.Handler())
	}
	require.IsType(t, &slog.TextHandler{}, buildLogger(LogConfig{Level: "info", Format: "text"}).Handler())
}

// help names every subcommand and its flags.
func TestPrintUsage(t *testing.T) {
	out := captureStdout(t, printUsage)
	reference, err := os.ReadFile("../../docs/reference/cli.md")
	require.NoError(t, err)
	require.Contains(t, string(reference), out, "the reference is made of this text: make cli-reference")
	for _, want := range []string{"Usage:", "sagvd -config PATH", "sagvd identity", "sagvd crosscloud-restore", "sagvd crosscloud-confirm",
		"sagvd failover -config PATH -policy POLICY.json -outbox DIR", "sagvd failover -config PATH -policy FLEET-POLICY.json", "sagvd escrow-provision", "sagvd seal-keys", "sagvd version", "sagvd help", "-config PATH"} {
		require.Contains(t, out, want)
	}
}

// main dispatches on the first argument: version and help print and
// return; identity runs the subcommand against its config.
func TestMain_Dispatch(t *testing.T) {
	f := newMaterialFixture(t)
	cfgPath := writeConfig(t, f.dir, "sagvd.json", f.cfg)
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	os.Args = []string{"sagvd", "version"}
	require.True(t, strings.HasPrefix(captureStdout(t, main), "sagvd "+version+" (commit "))
	os.Args = []string{"sagvd", "--help"}
	require.Contains(t, captureStdout(t, main), "Usage:")
	os.Args = []string{"sagvd", "identity", "-config", cfgPath}
	var id authorityIdentity
	require.NoError(t, json.Unmarshal([]byte(captureStdout(t, main)), &id))
	require.Equal(t, "authority-1", id.AuthorityKID)

	os.Args = []string{"sagvd", "escrow-provision", "-config", cfgPath, "-out", filepath.Join(f.dir, "escrow.sealed"), "-pub", filepath.Join(f.dir, "escrow.pem")}
	var provisioned escrowProvisionOutput
	require.NoError(t, json.Unmarshal([]byte(captureStdout(t, main)), &provisioned))
	require.Equal(t, "generated", provisioned.Source)
	os.Args = []string{"sagvd", "seal-keys", "-config", cfgPath}
	var sealed sealKeysOutput
	require.NoError(t, json.Unmarshal([]byte(captureStdout(t, main)), &sealed))
	require.Len(t, sealed.Sealed, 2)
}

// A command asked for its help prints it, and has not failed.
func TestMain_HelpOfACommandIsNoFailure(t *testing.T) {
	args, stderr := os.Args, os.Stderr
	defer func() { os.Args, os.Stderr = args, stderr }()
	for _, command := range []string{"identity", "crosscloud-restore", "crosscloud-confirm", "failover", "seal-keys", "escrow-provision"} {
		said, err := os.Create(filepath.Join(t.TempDir(), command))
		require.NoError(t, err)
		os.Args, os.Stderr = []string{"sagvd", command, "-h"}, said
		main()
		require.NoError(t, said.Close())
		text, err := os.ReadFile(said.Name())
		require.NoError(t, err)
		require.Contains(t, string(text), "  -config string", command)
		require.NotContains(t, string(text), "help requested", command)
	}
}
