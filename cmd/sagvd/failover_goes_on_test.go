// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel/sentineltest"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// stateDir is a sentinel's source: a directory, read the way `acpctl
// sentinel watch --content-dir` reads one.
type stateDir struct{ dir string }

func (d stateDir) Kind() string                 { return bundle.ContentDir }
func (d stateDir) Ref() string                  { return d.dir }
func (d stateDir) Fingerprint() (string, error) { return contentdir.Fingerprint(d.dir) }
func (d stateDir) Capture() bundle.Capture {
	return func(w io.Writer) (json.RawMessage, int64, error) {
		snap, n, err := contentdir.Capture(d.dir, w)
		if err != nil {
			return nil, 0, err
		}
		raw, err := json.Marshal(snap)
		return raw, n, err
	}
}

// sealing runs a sentinel until it has sealed generation g and leaves it
// running, heartbeat and all. It returns that generation's record and the
// sentinel's canary: touching it is an intrusion.
func sealing(t *testing.T, cfg sentinel.Config, g uint64) (sentinel.SealRecord, string) {
	t.Helper()
	canary := filepath.Join(t.TempDir(), "canary")
	require.NoError(t, os.WriteFile(canary, []byte("no process reads this"), 0o600))
	require.NoError(t, os.MkdirAll(cfg.Outbox, 0o755))
	cfg.Wires, cfg.Interval, cfg.Settle = []sentinel.Wire{&sentinel.PathWire{Path: canary}}, 10*time.Millisecond, 20*time.Millisecond
	// What the sentinel says stands beside what the test does, where it fails.
	cfg.Log = slog.New(slog.NewJSONHandler(t.Output(), nil))
	sn, err := sentinel.New(cfg)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		_, _ = sn.Run(ctx)
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		rec, _, err := sentinel.ReadRecord(cfg.Outbox, g, cfg.Key.Public())
		if err == nil {
			return rec, canary
		}
		require.ErrorIs(t, err, sentinel.ErrAbsent)
		require.True(t, time.Now().Before(deadline), "generation %d was not sealed", g)
	}
}

func modelState(t *testing.T, weights string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "adapter.safetensors"), []byte(weights), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "genome.json"), []byte(`{"step":1}`), 0o644))
	return dir
}

// Under a policy that names the standby's sentinel, sagvd failover started
// after the failover takes it up from the audit log (ADR 0041): it records
// the chain the standby continues, once; it watches the standby; and a
// trigger there is declined on the record, once, with exit code 3.
func TestFailoverCmd_GoesOnAfterTheFailover(t *testing.T) {
	f := newFailoverFixture(t)
	esc, err := escrow.ReadPrivate(f.cfg.CrossCloud.KeyEscrowPath)
	require.NoError(t, err)
	primaryKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	standbyKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte("standby-sentinel"), bytes.Repeat([]byte{0x61}, 32))
	require.NoError(t, err)
	pol := f.signedPolicy(t, string(tee.ProviderSimulated), f.operator, func(p *failover.Policy) {
		p.SentinelPublicKey = primaryKey.Public().Bytes
		p.Standby.Sentinel = &failover.StandbySentinel{PublicKey: standbyKey.Public().Bytes,
			Measurements: []string{hex.EncodeToString(chip.Measurement())}, AttestorPublicKey: chip.PublicKey()}
	})
	require.Equal(t, failover.SchemaV2, pol.Schema)
	policy := f.policyFile(t, pol)
	standbyOutbox := filepath.Join(f.dir, "standby-outbox")
	report := filepath.Join(f.dir, "report.json")
	args := []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-standby-outbox", standbyOutbox, "-poll", "20ms", "-report", report}

	// The flag and the policy go together.
	code, err := runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox})
	require.Equal(t, failoverExitFailed, code)
	require.ErrorContains(t, err, "the policy names the standby's sentinel: -standby-outbox required")
	code, err = runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", f.policy(t, string(tee.ProviderSimulated), f.operator),
		"-outbox", f.outbox, "-standby-outbox", standbyOutbox})
	require.Equal(t, failoverExitFailed, code)
	require.ErrorContains(t, err, "-standby-outbox given, and the policy names no standby sentinel")

	// The primary sealed generation 0, and the authority failed over to
	// it: the decision is on its log.
	released, _ := sealing(t, sentinel.Config{Source: stateDir{modelState(t, "weights v1")}, Outbox: f.outbox, Escrow: esc.PublicKey(), Key: primaryKey}, 0)
	emit := func(kind audit_event.Kind, payload map[string]any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
		require.NoError(t, err)
		_, err = xcc.AuditEmitter.Emit(kind, raw, "", "", "")
		require.NoError(t, err)
		require.NoError(t, xcc.Close())
	}
	emit(audit_event.KindFailoverDecided, map[string]any{"decision": failover.DecisionFailover, "policy_serial": pol.Serial, "policy_sha256": pol.Digest(),
		"decision_id": "dec-live", "generation": 0, "bundle_sha256": released.BundleSHA256, "standby_kind": pol.Standby.Kind, "standby_endpoint": pol.Standby.Endpoint})

	// Decided and never confirmed: there is nothing to go on with.
	code, err = runFailoverCmd(context.Background(), args)
	require.Equal(t, failoverExitFailed, code)
	require.ErrorContains(t, err, "already carried out a failover (decision dec-live), and the standby's restore was never confirmed")
	require.NoFileExists(t, report)

	emit(audit_event.KindCrossCloudRestoreCompleted, map[string]any{"decision_id": "dec-live", "generation": 0, "bundle_sha256": released.BundleSHA256,
		"restored_at": time.Now().UTC()})

	// The standby goes on: its own sentinel, on what it trained from the
	// restored state, the restored bundle its parent.
	parent, err := bundle.Identify(filepath.Join(f.outbox, released.Bundle))
	require.NoError(t, err)
	next, canary := sealing(t, sentinel.Config{Source: stateDir{modelState(t, "weights v2, trained on the standby")}, Outbox: standbyOutbox,
		Escrow: esc.PublicKey(), Key: standbyKey, Parent: &parent, Attestor: chip, AttestorKind: tee.ProviderSimulated}, 1)

	// The run that carried the failover out left its report where this one
	// writes: what it says of the trigger and the timing is kept.
	first, err := json.Marshal(failoverOutput{AuditChainLength: 2, Report: failover.Report{
		Status: failover.StatusRestored, PolicySerial: pol.Serial, PolicySHA256: hex.EncodeToString(pol.Digest()),
		Trigger:  &failover.TriggerReport{Kind: failover.TriggerHeartbeatTimeout},
		Decision: &failover.DecisionReport{Decision: failover.DecisionFailover, DecisionID: "dec-live"},
		Genome:   &failover.GenomeReport{Generation: 0, BundleSHA256: released.BundleSHA256, KeyID: released.KeyID},
		Timing:   &failover.Timing{RPOSeconds: 2.5},
	}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(report, first, 0o644))

	// run starts the command and, when stopWhen is given, stops it by its
	// context once the report holds that; it returns the exit code and
	// the last report written.
	run := func(stopWhen string) (int, failoverOutput) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var (
			code int
			err  error
		)
		captureStdout(t, func() {
			done := make(chan struct{})
			go func() {
				defer close(done)
				code, err = runFailoverCmd(ctx, args)
			}()
			for stopWhen != "" {
				raw, _ := os.ReadFile(report)
				if strings.Contains(string(raw), stopWhen) || ctx.Err() != nil {
					cancel()
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			<-done
		})
		require.NoError(t, err)
		raw, err := os.ReadFile(report)
		require.NoError(t, err)
		var out failoverOutput
		require.NoError(t, json.Unmarshal(raw, &out), string(raw))
		return code, out
	}

	// Started again, the authority takes the failover up from its log and
	// records the chain the standby continues.
	code, out := run(`"continued"`)
	require.Equal(t, failoverExitRestored, code)
	require.True(t, out.Resumed)
	require.Equal(t, failover.StatusRestored, out.Status)
	require.EqualValues(t, "dec-live", out.Decision.DecisionID)
	require.NotNil(t, out.Timing, "the earlier run's report is kept")
	require.Equal(t, 2.5, out.Timing.RPOSeconds)
	require.EqualValues(t, failover.TriggerHeartbeatTimeout, out.Trigger.Kind)
	require.Equal(t, released.KeyID, out.Genome.KeyID)
	require.NotNil(t, out.Continued)
	require.Equal(t, uint64(1), out.Continued.Generation)
	require.Equal(t, next.BundleSHA256, out.Continued.BundleSHA256)
	require.Equal(t, released.BundleSHA256, out.Continued.ParentBundleSHA256)
	require.Equal(t, sentinel.KeyID(standbyKey.Public()), out.Continued.Sentinel)
	require.Equal(t, hex.EncodeToString(chip.Measurement()), out.Continued.MeasurementHex)
	require.NotNil(t, out.Continued.SealedAfterRestoreSeconds)
	require.Nil(t, out.StandbyTrigger)
	// The earlier run's two records, its start under the policy when it was
	// started again (the earlier run wrote none), and the chain continued.
	require.Equal(t, 4, out.AuditChainLength)

	// The standby is intruded on. Started once more, the authority finds
	// the chain on record, sees the standby's report and declines: this
	// policy names nowhere further to go.
	require.NoError(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(standbyOutbox, sentinel.CompromiseFile))
		return err == nil
	}, 10*time.Second, 10*time.Millisecond, "the standby's sentinel did not report")
	code, out = run("")
	require.Equal(t, failoverExitDeclined, code)
	require.True(t, out.Resumed)
	require.NotNil(t, out.Continued, "the chain is read from the log")
	require.Equal(t, next.BundleSHA256, out.Continued.BundleSHA256)
	require.NotNil(t, out.StandbyTrigger)
	require.EqualValues(t, failover.TriggerCompromise, out.StandbyTrigger.Trigger.Kind)
	require.Equal(t, hex.EncodeToString(chip.Measurement()), out.StandbyTrigger.Trigger.PrimaryMeasurementHex)
	require.Equal(t, failover.DecisionDeclined, out.StandbyTrigger.Decision.Decision)
	require.Contains(t, out.StandbyTrigger.Decision.Reason, "names nowhere further to go")
	// The four of the run before, and the declined trigger; no second
	// start under the policy.
	require.Equal(t, 5, out.AuditChainLength)
	declined := out.StandbyTrigger.Decision.AuditID

	// And once more: the same trigger is on record already, and is not
	// recorded twice.
	code, out = run("")
	require.Equal(t, failoverExitDeclined, code)
	require.Equal(t, declined, out.StandbyTrigger.Decision.AuditID)
	require.Equal(t, 5, out.AuditChainLength, "neither the trigger nor the start under the policy is recorded twice")

	xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	defer func() { _ = xcc.Close() }()
	var kinds []string
	for _, e := range audittest.Events(t, xcc.AuditChain) {
		kinds = append(kinds, string(e.Kind))
	}
	require.Equal(t, []string{"FAILOVER_DECIDED", "CROSS_CLOUD_RESTORE_COMPLETED", "POLICY_IN_FORCE", "CHAIN_CONTINUED", "FAILOVER_DECIDED"}, kinds,
		"the earlier run's two records, its start under the policy when it was started again, the chain, the trigger declined")
}

// wordsAt asks one custodian for its word where a test has it answer, and
// nobody else: the other custodians of the policy are not there.
type wordsAt struct {
	endpoint, url string
}

func (w wordsAt) Word(ctx context.Context, endpoint string) ([]byte, error) {
	if endpoint != w.endpoint {
		return nil, io.ErrUnexpectedEOF
	}
	return sentinel.HTTPWords{Client: http.DefaultClient}.Word(ctx, w.url)
}

// Lineage asks that custodian how its set came to be, where the test has
// it answer, as the sentinel asks it when its word names a re-dealing the
// sentinel does not know.
func (w wordsAt) Lineage(ctx context.Context, endpoint string) ([]byte, error) {
	if endpoint != w.endpoint {
		return nil, io.ErrUnexpectedEOF
	}
	return sentinel.HTTPLineage{Client: http.DefaultClient}.Lineage(ctx, w.url)
}

// A custodian goes on after the failover (ADR 0041 with ADR 0042, step
// 9a). Started again after it — its own log holds the decision and the
// confirmed restore — sagvd failover answers the standby's sentinel for
// its word, records the chain the standby continues, once, takes its
// share of the standby's generation, and destroys nothing. It watches the
// standby, and a trigger there is declined on its record with exit code 3.
func TestFailoverCmd_ACustodianGoesOnAfterTheFailover(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	standbyKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte("standby-sentinel"), bytes.Repeat([]byte{0x61}, 32))
	require.NoError(t, err)
	f.standbySentinel = &failover.StandbySentinel{PublicKey: standbyKey.Public().Bytes,
		Measurements: []string{hex.EncodeToString(chip.Measurement())}, AttestorPublicKey: chip.PublicKey()}
	policy := f.custodyPolicyWith(t, "failover-custody-goes-on.json", f.mine(t, 2))
	pol := f.readPolicy(t, policy)
	require.True(t, pol.ContinuesChain())
	require.Equal(t, failover.SchemaV3, pol.Schema)
	standbyID := sentinel.KeyID(standbyKey.Public())
	standbyOutbox := filepath.Join(f.dir, "standby-outbox")
	report := filepath.Join(f.dir, "report.json")
	args := []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-standby-outbox", standbyOutbox, "-poll", "20ms", "-report", report}

	// The standby's outbox is asked for, as of one authority.
	_, err = runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox})
	require.ErrorContains(t, err, "-standby-outbox required")

	// The primary sealed generation 0 in shares, and this custodian carried
	// the failover out: its decision — which names no generation, the
	// standby names the key — and the confirmed restore are on its log.
	var standing []escrow.PublicKey
	for _, m := range pol.Custody.Custodians {
		pub, err := m.EscrowKey()
		require.NoError(t, err)
		standing = append(standing, pub)
	}
	released, _ := sealing(t, sentinel.Config{Source: stateDir{modelState(t, "weights v1")}, Outbox: f.outbox, Key: f.sentinel,
		Custody: sentineltest.SilentCustody(t, 2, standing)}, 0)
	emit := func(kind audit_event.Kind, payload map[string]any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
		require.NoError(t, err)
		_, err = xcc.AuditEmitter.Emit(kind, raw, "", "", "")
		require.NoError(t, err)
		require.NoError(t, xcc.Close())
	}
	decided := func(id string, at time.Time) {
		emit(audit_event.KindFailoverDecided, map[string]any{"decision": failover.DecisionFailover, "policy_serial": pol.Serial, "policy_sha256": pol.Digest(),
			"decision_id": id, "standby_kind": pol.Standby.Kind, "standby_endpoint": pol.Standby.Endpoint, "decided_at": at, "trigger_at": at})
	}

	// Decided an hour ago and never confirmed: the policy is not spent by
	// that (ADR 0042, decision 5). The decision ran out while the custodian
	// was not running; started again, it closes it on its record and is a
	// custodian still: the command arms, answers for its word and watches
	// the primary, until it is stopped.
	decided("dec-early", time.Now().Add(-time.Hour).UTC())
	early, stopEarly := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		code, err := runFailoverCmd(early, args)
		if err == nil && code != failoverExitRestored {
			err = fmt.Errorf("exit code %d", code)
		}
		ended <- err
	}()
	ask(t, http.DefaultClient, "http://"+addr)
	stopEarly()
	require.NoError(t, <-ended, "a custodian whose decision ran out, stopped while it watches")

	// Then it decided again, and the standby's restore was confirmed.
	decided("dec-live", time.Now().UTC())
	emit(audit_event.KindCrossCloudRestoreCompleted, map[string]any{"decision_id": "dec-live", "generation": 0, "bundle_sha256": released.BundleSHA256,
		"restored_at": time.Now().UTC()})

	verifiers, err := pol.CustodianVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	check, err := pol.WordCheck(pol.Custody.Custodians[1], standbyID, verifiers)
	require.NoError(t, err)
	wordNow := func() (sentinel.Word, bool) {
		resp, err := http.Get("http://" + addr + sentinel.WordPath)
		if err != nil {
			return sentinel.Word{}, false
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			return sentinel.Word{}, false
		}
		w, _, err := sentinel.ParseWord(raw, check)
		require.NoError(t, err, "the custodian's word is one the standby's sentinel takes")
		return w, true
	}

	// run starts the command and stops it by its context once until says
	// so; it returns the exit code and the last report written.
	run := func(until func() bool) (int, failoverOutput) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var (
			code   int
			runErr error
		)
		captureStdout(t, func() {
			done := make(chan struct{})
			go func() {
				defer close(done)
				code, runErr = runFailoverCmd(ctx, args)
			}()
			for until != nil && ctx.Err() == nil {
				if until() {
					cancel()
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			<-done
		})
		require.NoError(t, runErr)
		raw, err := os.ReadFile(report)
		require.NoError(t, err)
		var out failoverOutput
		require.NoError(t, json.Unmarshal(raw, &out), string(raw))
		return code, out
	}

	// The standby goes on: its own sentinel under the same policy, the
	// restored bundle its parent, asking this custodian for its word.
	parent, err := bundle.Identify(filepath.Join(f.outbox, released.Bundle))
	require.NoError(t, err)
	machines, err := pol.MachineVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	custody, err := pol.SentinelCustody(machines)
	require.NoError(t, err)
	at := wordsAt{endpoint: pol.Custody.Custodians[1].Endpoint, url: "http://" + addr}
	custody.Ask, custody.AskEvery, custody.Lineage = at, 5*time.Millisecond, at
	var (
		next   sentinel.SealRecord
		canary string
	)
	started := false
	code, out := run(func() bool {
		// Started again, the custodian answers the standby's sentinel: its
		// word is addressed to that sentinel, and holds nothing yet.
		w, ok := wordNow()
		if !ok {
			return false
		}
		require.Equal(t, standbyID, w.Sentinel)
		if !started {
			started = true
			require.Empty(t, w.Held)
			next, canary = sealing(t, sentinel.Config{Source: stateDir{modelState(t, "weights v2, trained on the standby")}, Outbox: standbyOutbox,
				Key: standbyKey, Parent: &parent, Attestor: chip, AttestorKind: tee.ProviderSimulated, Custody: custody}, 1)
		}
		raw, _ := os.ReadFile(report)
		return strings.Contains(string(raw), `"continued"`) && len(w.Held) == 1
	})
	require.Equal(t, failoverExitRestored, code)
	require.True(t, out.Resumed)
	require.NotNil(t, out.Continued)
	require.Equal(t, uint64(1), out.Continued.Generation)
	require.Equal(t, next.BundleSHA256, out.Continued.BundleSHA256)
	require.Equal(t, released.BundleSHA256, out.Continued.ParentBundleSHA256)
	require.Equal(t, standbyID, out.Continued.Sentinel)
	require.Equal(t, hex.EncodeToString(chip.Measurement()), out.Continued.MeasurementHex)
	require.NotNil(t, next.Custody)
	require.Len(t, next.Custody.Custodians, 3)

	kindsOnTheLog := func() []string {
		xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
		require.NoError(t, err)
		defer func() { _ = xcc.Close() }()
		var kinds []string
		for _, e := range audittest.Events(t, xcc.AuditChain) {
			kinds = append(kinds, string(e.Kind))
		}
		return kinds
	}
	kinds := kindsOnTheLog()
	// The decision that ran out — on the log from before the custodian's
	// start was recorded —; its start under the policy, once, though it
	// was started again; the record that closed the decision when the
	// custodian was back; the share of the primary's generation, taken
	// while it watched again; its next decision, and the restore.
	require.Equal(t, []string{"FAILOVER_DECIDED", "POLICY_IN_FORCE", "FAILOVER_NOT_COMPLETED", "KEY_SHARE_HELD", "FAILOVER_DECIDED", "CROSS_CLOUD_RESTORE_COMPLETED"}, kinds[:6])
	require.ElementsMatch(t, []string{"CHAIN_CONTINUED", "KEY_SHARE_HELD"}, kinds[6:], "the chain recorded once, the share of the standby's generation held, nothing destroyed")

	// Started after its failover, the host is the custodian it was (ADR
	// 0042, decision 11): beside the keeper of the standby's chain it has
	// the keeper of the primary's, closed, and what it holds — what it
	// deals when its set is dealt anew — is of both: the standby's
	// generation, then the primary's, whose share it took before the
	// failover. Making the host puts nothing on its log.
	func() {
		clock := shared_time.NewSystemClock()
		mat, err := LoadMaterials(f.cfg, clock)
		require.NoError(t, err)
		defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
		require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
		keys, err := openCustodianKeys(f.cfg, mat, pol)
		require.NoError(t, err)
		primary, err := primaryVerifier(f.cfg, pol)
		require.NoError(t, err)
		standby, err := standbySentinelVerifier(f.cfg, pol)
		require.NoError(t, err)
		logger := slog.New(slog.DiscardHandler)

		// A machine the policy names in its reserve has its place by a
		// re-dealing: started after a failover with none that asked it in, it
		// is no custodian of any place.
		_, err = startAfterFailover(f.cfg, clock, mat, pol, keys, true, f.outbox, primary, time.Second, standbyOutbox, standby, failover.Released{Generation: released.Generation, BundleSHA256: released.BundleSHA256}, logger)
		require.ErrorContains(t, err, "it keeps no re-dealing that brought it into a custodian's place")

		host, err := startAfterFailover(f.cfg, clock, mat, pol, keys, false, f.outbox, primary, time.Second, standbyOutbox, standby, failover.Released{Generation: released.Generation, BundleSHA256: released.BundleSHA256}, logger)
		require.NoError(t, err)
		tending := host.tendingNow()
		require.NotNil(t, tending, "the host tends the standby's chain before it listens")
		require.Len(t, tending.closed, 1, "the primary's chain, closed, beside the standby's")
		require.Empty(t, tending.earlier, "this custodian tends no chain before the policy")
		held, err := tending.held()
		require.NoError(t, err)
		require.Equal(t, []string{next.KeyID, released.KeyID}, held, "what the host holds: the standby's generation, and the primary's")
		require.NotNil(t, host.hearingNow(), "a custodian of the policy hears its set")
		// It listens: asked for its word before its first pass, it answers
		// that it has none yet.
		resp, err := http.Get("http://" + host.Addr() + sentinel.WordPath)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		require.Nil(t, host.replacing, "under a policy with no reserve, and no re-dealing of a policy before kept, it is a member of none")
		host.Close()

		// Under a policy that names a reserve it is a member of the
		// re-dealings of its set, as it was, and says how its set came to be
		// to whoever asks: the policy's own, by no re-dealing.
		withReserve := f.readPolicy(t, f.custodyPolicyWith(t, "failover-custody-goes-on-reserve.json", func(c *failover.Custody) {
			f.mine(t, 2)(c)
			withOneInReserve(t, c)
		}))
		cfg := f.cfg
		cfg.CrossCloud.Custody.RedealingsDir = filepath.Join(f.dir, "re-dealings")
		keys, err = openCustodianKeys(cfg, mat, withReserve)
		require.NoError(t, err)
		member, err := startAfterFailover(cfg, clock, mat, withReserve, keys, false, f.outbox, primary, time.Second, standbyOutbox, standby, failover.Released{Generation: released.Generation, BundleSHA256: released.BundleSHA256}, logger)
		require.NoError(t, err)
		defer member.Close()
		require.NotNil(t, member.replacing, "a custodian started after its failover takes its part in the re-dealings of its set")
		require.Len(t, member.tendingNow().closed, 1)
		var l replace.Lineage
		require.NoError(t, json.Unmarshal(got(t, "http://"+member.Addr()+sentinel.LineagePath, http.StatusOK), &l))
		require.Empty(t, l.Steps)
	}()
	require.Equal(t, kinds, kindsOnTheLog(), "making the host put something on the custodian's log")

	// The standby is intruded on. Started once more, the custodian finds
	// the chain on its record, sees the standby's report and declines.
	require.NoError(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(standbyOutbox, sentinel.CompromiseFile))
		return err == nil
	}, 10*time.Second, 10*time.Millisecond, "the standby's sentinel did not report")
	code, out = run(nil)
	require.Equal(t, failoverExitDeclined, code)
	require.True(t, out.Resumed)
	require.NotNil(t, out.Continued, "the chain is read from the log")
	require.NotNil(t, out.StandbyTrigger)
	require.EqualValues(t, failover.TriggerCompromise, out.StandbyTrigger.Trigger.Kind)
	require.Equal(t, failover.DecisionDeclined, out.StandbyTrigger.Decision.Decision)
	require.Contains(t, out.StandbyTrigger.Decision.Reason, "names nowhere further to go")
	kinds = kindsOnTheLog()
	require.Len(t, kinds, 9, "the eight of before, the start under the policy among them, and the trigger declined")
	require.Equal(t, "FAILOVER_DECIDED", kinds[8])
}

// A report found where this run writes is kept only when it is this
// failover's.
func TestEarlierReportIsKeptOnlyWhenItIsThisFailovers(t *testing.T) {
	dir := t.TempDir()
	want := failover.Report{Status: failover.StatusRestored, PolicySerial: 4, PolicySHA256: strings.Repeat("ab", 32),
		Decision: &failover.DecisionReport{DecisionID: "dec-1"}, Genome: &failover.GenomeReport{Generation: 3, BundleSHA256: strings.Repeat("cd", 32)}}
	write := func(name string, mutate func(*failover.Report)) string {
		r := want
		decision, genome := *want.Decision, *want.Genome
		r.Decision, r.Genome = &decision, &genome
		r.Timing = &failover.Timing{RTOSeconds: 9}
		mutate(&r)
		raw, err := json.Marshal(failoverOutput{Report: r})
		require.NoError(t, err)
		return writeFile(t, dir, name, raw)
	}
	got, ok := earlierReport(write("same.json", func(*failover.Report) {}), want)
	require.True(t, ok)
	require.Equal(t, 9.0, got.Timing.RTOSeconds)

	for name, path := range map[string]string{
		"no path":             "",
		"no file":             filepath.Join(dir, "absent.json"),
		"not a report":        writeFile(t, dir, "junk.json", []byte("{")),
		"another policy":      write("policy.json", func(r *failover.Report) { r.PolicySHA256 = strings.Repeat("ef", 32) }),
		"another serial":      write("serial.json", func(r *failover.Report) { r.PolicySerial = 5 }),
		"another decision":    write("decision.json", func(r *failover.Report) { r.Decision.DecisionID = "dec-2" }),
		"no decision":         write("nodecision.json", func(r *failover.Report) { r.Decision = nil }),
		"another generation":  write("generation.json", func(r *failover.Report) { r.Genome.Generation = 4 }),
		"another bundle":      write("bundle.json", func(r *failover.Report) { r.Genome.BundleSHA256 = strings.Repeat("00", 32) }),
		"no genome":           write("nogenome.json", func(r *failover.Report) { r.Genome = nil }),
		"a failover declined": write("declined.json", func(r *failover.Report) { r.Status = failover.StatusDeclined }),
		"a run stopped":       write("stopped.json", func(r *failover.Report) { r.Status = "stopped" }),
	} {
		_, ok := earlierReport(path, want)
		require.False(t, ok, name)
	}
}

// The standby sentinel's records are verified by a kind this build can
// verify, from the anchors the registry holds for the standby's kind — and
// by nothing under a policy that names no standby sentinel.
func TestStandbySentinelVerifier(t *testing.T) {
	f := newFailoverFixture(t)
	chip, err := tee.NewSimulated([]byte("standby-sentinel"), bytes.Repeat([]byte{0x61}, 32))
	require.NoError(t, err)
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	named := func(p *failover.Policy) {
		p.Standby.Sentinel = &failover.StandbySentinel{PublicKey: key.Public().Bytes, Measurements: []string{hex.EncodeToString(chip.Measurement())}, AttestorPublicKey: chip.PublicKey()}
	}
	v, err := standbySentinelVerifier(f.cfg, f.signedPolicy(t, string(tee.ProviderSimulated), f.operator))
	require.NoError(t, err)
	require.Nil(t, v)

	pol := f.signedPolicy(t, string(tee.ProviderSimulated), f.operator, named)
	v, err = standbySentinelVerifier(f.cfg, pol)
	require.NoError(t, err)
	now := time.Now().UTC()
	h, err := sentinel.AttestHeartbeat(sentinel.Heartbeat{Sentinel: sentinel.KeyID(key.Public()), Seq: 1, At: now, StartedAt: now, Status: sentinel.StatusWatching}, chip, tee.ProviderSimulated)
	require.NoError(t, err)
	h, err = sentinel.SignHeartbeat(h, key)
	require.NoError(t, err)
	m, err := h.Attested(v)
	require.NoError(t, err)
	require.True(t, pol.StandbySentinelAllows(m))
	stranger, err := tee.NewSimulated([]byte("standby-sentinel"), bytes.Repeat([]byte{0x62}, 32))
	require.NoError(t, err)
	h2, err := sentinel.AttestHeartbeat(sentinel.Heartbeat{Sentinel: sentinel.KeyID(key.Public()), Seq: 2, At: now, StartedAt: now, Status: sentinel.StatusWatching}, stranger, tee.ProviderSimulated)
	require.NoError(t, err)
	h2, err = sentinel.SignHeartbeat(h2, key)
	require.NoError(t, err)
	_, err = h2.Attested(v)
	require.Error(t, err)

	// A standby of a kind whose sentinel this build cannot verify is
	// refused before anything is watched.
	meas := makeMeasurementHex(0x55)
	f.cfg.CrossCloud.VerifierRegistryPath = writeFile(t, f.dir, "registry-two.json", []byte(`{"verifiers":[{"provider":"simulated","attestor_pubkey_path":"`+
		writeFile(t, f.dir, "attestor2.pub", generateEd25519PubRaw(t))+`","expected_measurement_hex":"`+meas+`"},{"provider":"gcp-tdx","expected_measurement_hex":"`+strings.Repeat("ab", 48)+`"}]}`))
	f.write(t, "twokinds.json")
	tdx := f.signedPolicy(t, string(tee.ProviderGCPTDX), f.operator, func(p *failover.Policy) {
		p.Standby.Measurements = []string{strings.Repeat("ab", 48)}
		p.Standby.Sentinel = &failover.StandbySentinel{PublicKey: key.Public().Bytes, Measurements: []string{strings.Repeat("ab", 48)}}
	})
	code, err := runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", f.policyFile(t, tdx), "-outbox", f.outbox, "-standby-outbox", t.TempDir()})
	require.Equal(t, failoverExitFailed, code)
	require.ErrorContains(t, err, "the policy pins a gcp-tdx standby sentinel; no verifier this build can run for it")
}

// A custodian started again with a decision open on its log goes on with
// that decision before it does anything else (ADR 0042, decision 5): it
// tends no share and has no word to give while the decision is open, and
// stopped then it has failed at nothing — the decision stays open, and
// the next start goes on with it. When the decision's life has run out
// with no restore confirmed, the command closes it on the record and is
// a custodian on its post again: it answers for its word.
func TestFailoverCmd_ACustodianStartedAgainGoesOnWithItsOpenDecision(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	mine := f.mine(t, 2)
	policy := f.custodyPolicyWith(t, "failover-custody-open.json", func(c *failover.Custody) {
		mine(c)
		c.DecisionSeconds = 2 // a decision of this drill lives two seconds
	})
	pol := f.readPolicy(t, policy)
	report := filepath.Join(f.dir, "report.json")
	args := []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms", "-report", report}

	// The flag of the one release authority is not a custodian's: how long
	// it waits is the policy's to say.
	_, err := runFailoverCmd(context.Background(), append([]string{"-confirm-wait", "5m"}, args...))
	require.ErrorContains(t, err, "-confirm-wait is the one release authority's")
	require.ErrorContains(t, err, "for as long as its decision is open: 2s, as the policy says")

	var standing []escrow.PublicKey
	for _, m := range pol.Custody.Custodians {
		pub, err := m.EscrowKey()
		require.NoError(t, err)
		standing = append(standing, pub)
	}
	sealing(t, sentinel.Config{Source: stateDir{modelState(t, "weights v1")}, Outbox: f.outbox, Key: f.sentinel, Custody: sentineltest.SilentCustody(t, 2, standing)}, 0)
	kinds := func() []string {
		xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
		require.NoError(t, err)
		defer func() { _ = xcc.Close() }()
		var out []string
		for _, e := range audittest.Events(t, xcc.AuditChain) {
			out = append(out, string(e.Kind))
		}
		return out
	}
	decide := func(id string) time.Time {
		at := time.Now().UTC()
		raw, err := json.Marshal(map[string]any{"decision": failover.DecisionFailover, "policy_serial": pol.Serial, "policy_sha256": pol.Digest(),
			"decision_id": id, "standby_kind": pol.Standby.Kind, "standby_endpoint": pol.Standby.Endpoint, "decided_at": at, "trigger_at": at})
		require.NoError(t, err)
		xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
		require.NoError(t, err)
		_, err = xcc.AuditEmitter.Emit(audit_event.KindFailoverDecided, raw, "", "", "")
		require.NoError(t, err)
		require.NoError(t, xcc.Close())
		return at
	}
	type result struct {
		code int
		err  error
	}
	start := func() (stop func() result) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan result, 1)
		go func() {
			code, err := runFailoverCmd(ctx, args)
			done <- result{code, err}
		}()
		return func() result { cancel(); return <-done }
	}
	word := func() int {
		resp, err := http.Get("http://" + addr + sentinel.WordPath)
		if err != nil {
			return 0
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	// Decided, and stopped before anything came of it.
	decide("dec-open")
	stop := start()
	require.Eventually(t, func() bool { return word() == http.StatusNotFound }, 10*time.Second, 10*time.Millisecond, "the custodian's listener")
	time.Sleep(200 * time.Millisecond) // ten looks: nothing is tended while the decision is open
	require.Equal(t, http.StatusNotFound, word(), "a custodian that goes on with its decision has taken no share, and has no word")
	// Its audit log is the command's while it carries the decision out, as
	// during any failover: it is read here once the command is stopped.
	res := stop()
	require.NoError(t, res.err)
	require.Equal(t, failoverExitRestored, res.code, "stopped, and failed at nothing")
	raw, err := os.ReadFile(report)
	require.NoError(t, err)
	var out failoverOutput
	require.NoError(t, json.Unmarshal(raw, &out))
	require.Equal(t, "stopped", out.Status)
	require.Contains(t, out.Error, "the next start goes on with it")
	require.EqualValues(t, "dec-open", out.Decision.DecisionID)
	require.True(t, out.Custody.TakenUp)
	require.Equal(t, []string{"FAILOVER_DECIDED", "POLICY_IN_FORCE"}, kinds(), "the decision is open still; the start under the policy, of which the log held none, is on it now")

	// Started again, it goes on with the same decision; its life runs out,
	// it is closed on the record, and the custodian is on its post again.
	stop = start()
	ask(t, http.DefaultClient, "http://"+addr)
	got := kinds()
	require.Equal(t, []string{"FAILOVER_DECIDED", "POLICY_IN_FORCE", "FAILOVER_NOT_COMPLETED"}, got[:3], "its start under the policy is not recorded twice")
	require.Contains(t, got, "KEY_SHARE_HELD", "back on its post, it took the share the sentinel dealt it")
	res = stop()
	require.NoError(t, res.err)
	require.Equal(t, failoverExitRestored, res.code)
}
