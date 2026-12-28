// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

type failoverFixture struct {
	dir      string
	cfg      Config
	cfgPath  string
	operator *crypto.SigningKey
	outbox   string
	// sentinel is the key of the primary's sentinel the last custody
	// policy names (custodyPolicyWith).
	sentinel *crypto.SigningKey
	// standby is where the next custody policy has the standby reached;
	// https://standby.example:8443, where nothing answers, when empty.
	standby string
	// standbySentinel, when set, is the standby's own sentinel the next
	// custody policy names (ADR 0041).
	standbySentinel *failover.StandbySentinel
}

// newFailoverFixture writes a sagvd config that passes validation, with
// cross-cloud release to a simulated destination, an escrow key and an
// operator key.
func newFailoverFixture(t *testing.T) *failoverFixture {
	t.Helper()
	dir := t.TempDir()
	f := &failoverFixture{dir: dir, outbox: filepath.Join(dir, "outbox")}
	require.NoError(t, os.MkdirAll(f.outbox, 0o755))
	xc := simulatedCrossCloudConfig(t, dir)
	// Real key material: the executor loads the authority's keys, the
	// escrow key among them, before it watches.
	f.cfg = newMaterialFixture(t).cfg
	f.cfg.CrossCloud = xc.CrossCloud
	f.cfg.Keys.AuditSigning = xc.Keys.AuditSigning
	f.operator = withAuditLog(t, dir, &f.cfg) // a fresh operator key the test holds
	esc, err := escrow.GenerateKey(kms.DefaultSuitePolicy().Writes())
	require.NoError(t, err)
	f.cfg.CrossCloud.KeyEscrowPath = writeFile(t, dir, "escrow.key", escrow.PrivatePEM(esc))
	require.NoError(t, os.Chmod(f.cfg.CrossCloud.KeyEscrowPath, 0o600))
	f.write(t, "sagvd.json")
	return f
}

func (f *failoverFixture) write(t *testing.T, name string) {
	t.Helper()
	raw, err := json.Marshal(f.cfg)
	require.NoError(t, err)
	f.cfgPath = writeFile(t, f.dir, name, raw)
}

// policy signs a failover policy to the simulated destination the config
// trusts (or another kind), with key.
func (f *failoverFixture) policy(t *testing.T, kind string, key *crypto.SigningKey) string {
	t.Helper()
	skey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	spub := skey.Public().Bytes
	p, err := failover.Sign(failover.Policy{
		Serial:            4,
		IssuedAt:          time.Now().Add(-time.Minute).UTC(),
		NotAfter:          time.Now().Add(time.Hour).UTC(),
		SentinelPublicKey: spub,
		Standby:           failover.Standby{Kind: kind, Endpoint: "https://standby.example:8443", Measurements: []string{makeMeasurementHex(0x55)}},
		Triggers:          failover.Triggers{CompromiseReport: true, HeartbeatTimeoutSeconds: 60},
		RequireGate:       "EQUIVALENT",
		SigningKeyID:      "operator-test",
	}, key)
	require.NoError(t, err)
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	return writeFile(t, f.dir, "failover-"+kind+".json", raw)
}

// custodyPolicy signs a policy that names three custodians, any two of
// whom release a key (ADR 0042), with the operator's key. None of them
// is this authority.
func (f *failoverFixture) custodyPolicy(t *testing.T) string {
	t.Helper()
	return f.custodyPolicyWith(t, "failover-custody.json", nil)
}

// custodyPolicyWith is custodyPolicy with the custodians edited before
// the operator signs: to make one of them this authority, for one.
func (f *failoverFixture) custodyPolicyWith(t *testing.T, name string, edit func(c *failover.Custody)) string {
	t.Helper()
	skey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	f.sentinel = skey
	custody := &failover.Custody{Threshold: 2}
	for i := 1; i <= 3; i++ {
		signing, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		require.NoError(t, err)
		attestor, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		require.NoError(t, err)
		esc, err := escrow.GenerateKey(kms.DefaultSuitePolicy().Writes())
		require.NoError(t, err)
		escrowPEM, err := escrow.PublicPEM(esc.PublicKey())
		require.NoError(t, err)
		custody.Custodians = append(custody.Custodians, failover.Custodian{
			Index: uint32(i), SigningKeyID: fmt.Sprintf("custodian-%d", i), SigningPublicKey: signing.Public().Bytes,
			EscrowPublicKeyPEM: string(escrowPEM), Kind: string(tee.ProviderSimulated), Measurements: []string{makeMeasurementHex(0x66)},
			AttestorPublicKey: attestor.Public().Bytes, Endpoint: fmt.Sprintf("https://custodian-%d.example:8443", i), Place: fmt.Sprintf("site-%d", i),
		})
	}
	if edit != nil {
		edit(custody)
	}
	standby := "https://standby.example:8443"
	if f.standby != "" {
		standby = f.standby
	}
	p, err := failover.Sign(failover.Policy{
		Serial:            5,
		IssuedAt:          time.Now().Add(-time.Minute).UTC(),
		NotAfter:          time.Now().Add(time.Hour).UTC(),
		SentinelPublicKey: skey.Public().Bytes,
		Standby:           failover.Standby{Kind: string(tee.ProviderSimulated), Endpoint: standby, Measurements: []string{makeMeasurementHex(0x55)}, Sentinel: f.standbySentinel},
		Custody:           custody,
		Triggers:          failover.Triggers{CompromiseReport: true, HeartbeatTimeoutSeconds: 60},
		RequireGate:       "EQUIVALENT",
		SigningKeyID:      "operator-test",
	}, f.operator)
	require.NoError(t, err)
	require.Equal(t, failover.SchemaV3, p.Schema)
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	return writeFile(t, f.dir, name, raw)
}

// asCustodian makes the policy's custodian with the given index this
// authority: its escrow key, and the key it signs under.
func (f *failoverFixture) asCustodian(t *testing.T, index int, signingKeyID string) func(c *failover.Custody) {
	t.Helper()
	raw, err := os.ReadFile(f.cfg.CrossCloud.KeyEscrowPath)
	require.NoError(t, err)
	esc, err := escrow.ParsePrivate(raw)
	require.NoError(t, err)
	pub, err := escrow.PublicPEM(esc.PublicKey())
	require.NoError(t, err)
	return func(c *failover.Custody) {
		c.Custodians[index-1].EscrowPublicKeyPEM = string(pub)
		c.Custodians[index-1].SigningKeyID = signingKeyID
	}
}

func TestFailoverCmd_RefusesBeforeWatching(t *testing.T) {
	f := newFailoverFixture(t)
	good := f.policy(t, string(tee.ProviderSimulated), f.operator)
	custody := f.custodyPolicy(t)
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	forged := f.policy(t, string(tee.ProviderSimulated), stranger)
	unverifiable := f.policy(t, string(tee.ProviderGCPSEVSNP), f.operator)

	disabled := *f
	disabled.cfg.CrossCloud.Enabled = false
	disabled.write(t, "disabled.json")
	noEscrow := *f
	noEscrow.cfg.CrossCloud.KeyEscrowPath = ""
	noEscrow.write(t, "no-escrow.json")

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no flags":       {nil, "-config and -policy required"},
		"bad poll":       {[]string{"-config", f.cfgPath, "-policy", good, "-outbox", f.outbox, "-poll", "0s"}, "must be positive"},
		"bad pace":       {[]string{"-config", f.cfgPath, "-policy", good, "-outbox", f.outbox, "-ask-standby-every", "0s"}, "-ask-standby-every must be positive"},
		"missing config": {[]string{"-config", filepath.Join(f.dir, "absent.json"), "-policy", good, "-outbox", f.outbox}, "absent.json"},
		"disabled":       {[]string{"-config", disabled.cfgPath, "-policy", good, "-outbox", f.outbox}, "crosscloud.enabled=false"},
		"no escrow":      {[]string{"-config", noEscrow.cfgPath, "-policy", good, "-outbox", f.outbox}, "key_escrow_path required"},
		"forged policy":  {[]string{"-config", f.cfgPath, "-policy", forged, "-outbox", f.outbox}, "does not verify under the operator key"},
		"missing policy": {[]string{"-config", f.cfgPath, "-policy", filepath.Join(f.dir, "none.json"), "-outbox", f.outbox}, "-policy"},
		"no verifier":    {[]string{"-config", f.cfgPath, "-policy", unverifiable, "-outbox", f.outbox}, "no verifier for it"},
		"custodians, and this authority none of them": {[]string{"-config", f.cfgPath, "-policy", custody, "-outbox", f.outbox}, "policy serial 5 names 3 custodians, and this authority's escrow key"},
		"a custodian's escrow key under another's signing key": {[]string{"-config", f.cfgPath, "-policy", f.custodyPolicyWith(t, "failover-custody-other-signer.json", f.asCustodian(t, 2, "another-authority")), "-outbox", f.outbox},
			`as custodian 2's, who signs under "another-authority"; this authority signs under "` + f.cfg.Keys.AuthoritySigning.KeyID + `"`},
		"undefined flag": {[]string{"-key-file", "x"}, "flag provided but not defined"},
	} {
		t.Run(name, func(t *testing.T) {
			code, err := runFailoverCmd(context.Background(), tc.args)
			require.Equal(t, failoverExitFailed, code)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// Armed and watching an outbox where nothing happens: stopping it is not a
// failure, and it says it stopped.
func TestFailoverCmd_WatchesUntilStopped(t *testing.T) {
	f := newFailoverFixture(t)
	report := filepath.Join(f.dir, "report.json")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", f.policy(t, string(tee.ProviderSimulated), f.operator),
		"-outbox", f.outbox, "-poll", "20ms", "-report", report})
	require.NoError(t, err)
	require.Equal(t, failoverExitRestored, code)
	raw, err := os.ReadFile(report)
	require.NoError(t, err)
	var out failoverOutput
	require.NoError(t, json.Unmarshal(raw, &out))
	require.Equal(t, "stopped", out.Status)
	require.Equal(t, uint64(4), out.PolicySerial)
	require.True(t, strings.HasPrefix(out.Sentinel, "sentinel-"))
}

// A policy that already carried out a failover does not arm again.
func TestFailoverCmd_RefusesASpentPolicy(t *testing.T) {
	f := newFailoverFixture(t)
	path := f.policy(t, string(tee.ProviderSimulated), f.operator)
	xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	_, err = xcc.AuditEmitter.Emit(audit_event.KindFailoverDecided, []byte(`{"decision":"failover","policy_serial":4}`), "", "", "")
	require.NoError(t, err)
	require.NoError(t, xcc.Close())
	code, err := runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", path, "-outbox", f.outbox})
	require.Equal(t, failoverExitFailed, code)
	require.ErrorContains(t, err, "already carried out a failover")
}

// A run opens its log anew for each act, and the one release authority goes by
// one memory of the newest list all the same: a list from before the newest it
// has read is refused at the next opening too, though nothing was released
// under that one, so that the log does not name it.
func TestFailoverRun_RemembersTheStopFromOneOpeningOfItsLogToTheNext(t *testing.T) {
	f := newFailoverFixture(t)
	pol := f.readPolicy(t, f.policy(t, string(tee.ProviderSimulated), f.operator))
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	r := &failoverRun{cfg: f.cfg, pol: pol, clock: clock, mat: mat, logger: slog.New(slog.DiscardHandler), outbox: f.outbox, poll: time.Second, confirmWait: time.Second}
	opens := func(serial uint64) error {
		writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, revocation.List{Serial: serial})
		_, err := r.onTheLog(false, func(*failover.Executor) error { return nil })
		return err
	}
	require.NoError(t, opens(2))
	require.ErrorIs(t, opens(1), revocation.ErrRollback)
	require.NoError(t, opens(3))
}
