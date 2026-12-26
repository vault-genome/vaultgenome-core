// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
)

const testConsoleCert = `-----BEGIN CERTIFICATE-----
MIIBTDCB/6ADAgECAgEBMAUGAytlcDAmMSQwIgYDVQQDExtjb25zb2xlLnZhdWx0
Z2Vub21lLmludmFsaWQwHhcNMjYxMDMwMDAwMDAwWhcNNDYxMDMwMDAwMDAwWjAm
MSQwIgYDVQQDExtjb25zb2xlLnZhdWx0Z2Vub21lLmludmFsaWQwKjAFBgMrZXAD
IQDGkKw8wO+6dS7wzZ5fI6U3s+o6n2eC1wG1X9f6p1vZ3qNSMFAwDgYDVR0PAQH/
BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMCkGA1UdEQQiMCCCHmNvbnNvbGUu
dmF1bHRnZW5vbWUuaW52YWxpZDAFBgMrZXADQQA=
-----END CERTIFICATE-----
`

// consoleDeployment writes what `acpctl console invite` reads of a deployment.
func consoleDeployment(t *testing.T, withConsole bool) (sagvd, worker, dir string) {
	t.Helper()
	dir = t.TempDir()
	cfg := map[string]any{"keys": map[string]any{"audit_signing": map[string]any{"kid": "audit-kid"}}}
	if withConsole {
		cfg["console"] = map[string]any{"dir": filepath.Join(dir, "console"), "listen_address": "0.0.0.0:9444"}
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "console"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "console", "tls.crt"), []byte(testConsoleCert), 0o644))
	}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	sagvd = filepath.Join(dir, "sagvd.json")
	require.NoError(t, os.WriteFile(sagvd, raw, 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "operator"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "operator", "audit_public_key.pem"), []byte("audit key"), 0o644))
	measurement := filepath.Join(dir, "vault.measurement")
	require.NoError(t, os.WriteFile(measurement, bytes.Repeat([]byte{0xab}, 48), 0o600))
	worker = workerPinning(t, map[string]any{
		"provider": "aws-sev-snp", "measurement_path": measurement, "amd_cert_chain_path": amdVLEKChain,
		"csp_ids": []string{"CN=cc-us-east-2.amazonaws.com"}, "min_reported_tcb": 7,
	})
	return sagvd, worker, dir
}

// amdVLEKChain is AMD's chain for a Genoa, as the KDS serves it, of the VLEKs
// Amazon signs reports with.
const amdVLEKChain = "../../internal/shared/tee/testdata/amd/kds-vlek-Genoa-cert_chain.pem"

// workerPinning is a worker's configuration that pins its authority so.
func workerPinning(t *testing.T, peer map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"tee": map[string]any{"provider": "aws-sev-snp", "peer": peer}})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "acp-compute.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

// A pass carries the deployment's own pin with its files inline and a code whose
// hash alone stays on the server.
func TestConsoleInvite(t *testing.T) {
	sagvd, worker, dir := consoleDeployment(t, true)
	out := filepath.Join(t.TempDir(), "anna.vgpass")
	var stdout, stderr bytes.Buffer
	rc := consoleCmd([]string{"invite", "--sagvd-config", sagvd, "--worker-config", worker, "--address", "203.0.113.10:9444", "--name", "Anna", "--role", "owner", "--valid", "2h", "--out", out}, &stdout, &stderr)
	require.Equal(t, 0, rc, stderr.String())
	require.Contains(t, stdout.String(), "it works once")

	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	info, err := os.Stat(out)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	var pass console.Pass
	require.NoError(t, json.Unmarshal(raw, &pass))
	require.Equal(t, console.PassSchema, pass.Schema)
	require.Equal(t, "203.0.113.10:9444", pass.ServerLabel, "the address unless a label is given")
	require.Equal(t, "audit-kid", pass.AuditKeyID)
	require.Equal(t, "audit key", pass.AuditPublicKeyPEM)
	require.Equal(t, testConsoleCert, pass.ServerCertPEM)
	require.Equal(t, "aws-sev-snp", pass.Pin.Provider)
	require.Equal(t, hex.EncodeToString(bytes.Repeat([]byte{0xab}, 48)), pass.Pin.MeasurementHex)
	chain, err := os.ReadFile(amdVLEKChain)
	require.NoError(t, err)
	require.Equal(t, string(chain), pass.Pin.AMDCertChainPEM)
	require.Equal(t, []string{"CN=cc-us-east-2.amazonaws.com"}, pass.Pin.CSPIDs)
	require.Equal(t, uint64(7), pass.Pin.MinReportedTCB)
	require.Len(t, pass.InviteCode, 64)
	require.WithinDuration(t, time.Now().Add(2*time.Hour), pass.ExpiresAt, time.Minute)

	stored := filepath.Join(dir, "console", "invites", console.InviteKey(pass.InviteCode)+".json")
	inviteRaw, err := os.ReadFile(stored)
	require.NoError(t, err)
	require.NotContains(t, string(inviteRaw), pass.InviteCode, "the server keeps the hash, not the code")
	var inv console.Invite
	require.NoError(t, json.Unmarshal(inviteRaw, &inv))
	require.Equal(t, "Anna", inv.Name)
	require.Equal(t, console.RoleOwner, inv.Role)

	// Never over a file already there.
	rc = consoleCmd([]string{"invite", "--sagvd-config", sagvd, "--worker-config", worker, "--address", "a:1", "--name", "Anna", "--out", out}, &stdout, &stderr)
	require.Equal(t, 1, rc)
}

func TestConsoleInviteRefusals(t *testing.T) {
	sagvd, worker, dir := consoleDeployment(t, true)
	noConsole, _, _ := consoleDeployment(t, false)
	out := func() string { return filepath.Join(t.TempDir(), "p.vgpass") }
	badJSON := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(badJSON, []byte("not json"), 0o600))
	peerless := filepath.Join(dir, "peerless.json")
	require.NoError(t, os.WriteFile(peerless, []byte(`{"tee":{"peer":{"provider":"aws-sev-snp","measurement_path":"/no/such"}}}`), 0o600))
	cases := []struct {
		name string
		args []string
		rc   int
		want string
	}{
		{"nothing", nil, 2, "usage"},
		{"unknown", []string{"nonsense"}, 2, "unknown subcommand"},
		{"no flags", []string{"invite"}, 2, "required"},
		{"bad flag", []string{"invite", "--nope"}, 2, ""},
		{"bad role", []string{"invite", "--sagvd-config", sagvd, "--worker-config", worker, "--address", "a:1", "--name", "A", "--role", "admin", "--out", out()}, 2, "--role"},
		{"no daemon config", []string{"invite", "--sagvd-config", "/no/such", "--worker-config", worker, "--address", "a:1", "--name", "A", "--out", out()}, 1, "--sagvd-config"},
		{"bad daemon config", []string{"invite", "--sagvd-config", badJSON, "--worker-config", worker, "--address", "a:1", "--name", "A", "--out", out()}, 1, "--sagvd-config"},
		{"no console", []string{"invite", "--sagvd-config", noConsole, "--worker-config", worker, "--address", "a:1", "--name", "A", "--out", out()}, 1, "no console listener"},
		{"no worker config", []string{"invite", "--sagvd-config", sagvd, "--worker-config", "/no/such", "--address", "a:1", "--name", "A", "--out", out()}, 1, "--worker-config"},
		{"bad worker config", []string{"invite", "--sagvd-config", sagvd, "--worker-config", badJSON, "--address", "a:1", "--name", "A", "--out", out()}, 1, "--worker-config"},
		{"no pin", []string{"invite", "--sagvd-config", sagvd, "--worker-config", peerless, "--address", "a:1", "--name", "A", "--out", out()}, 1, "measurement_path"},
		{"no audit key", []string{"invite", "--sagvd-config", sagvd, "--worker-config", worker, "--audit-pubkey", "/no/such", "--address", "a:1", "--name", "A", "--out", out()}, 1, "--audit-pubkey"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			rc := consoleCmd(c.args, &stdout, &stderr)
			require.Equal(t, c.rc, rc, stderr.String())
			require.Contains(t, stderr.String(), c.want)
		})
	}
	var stdout, stderr bytes.Buffer
	require.Equal(t, 0, consoleCmd([]string{"help"}, &stdout, &stderr))
	require.Contains(t, stdout.String(), "invite")

	// Before sagvd has started there is no certificate to pin.
	fresh, freshWorker, freshDir := consoleDeployment(t, true)
	require.NoError(t, os.Remove(filepath.Join(freshDir, "console", "tls.crt")))
	rc := consoleCmd([]string{"invite", "--sagvd-config", fresh, "--worker-config", freshWorker, "--address", "a:1", "--name", "A", "--out", out()}, &stdout, &stderr)
	require.Equal(t, 1, rc)
	require.Contains(t, stderr.String(), "first starts")
}

// The pin refuses a file it cannot read, one by one, and a kind of TEE nobody
// knows.
func TestConsolePinOf(t *testing.T) {
	dir := t.TempDir()
	m := filepath.Join(dir, "m")
	require.NoError(t, os.WriteFile(m, []byte{1, 2}, 0o600))
	for want, p := range map[string]peerSection{
		"tee.peer.provider":             {Provider: "x", MeasurementPath: m},
		"tee.peer.measurement_path":     {Provider: "gcp-tdx", MeasurementPath: "/no/such"},
		"tee.peer.amd_cert_chain_path":  {Provider: "aws-sev-snp", MeasurementPath: m, AMDCertChainPath: "/no/such"},
		"tee.peer.gce_ek_ak_roots_path": {Provider: "gcp-sev-snp-vtpm", MeasurementPath: m, GCEEKAKRootsPath: "/no/such"},
		"tee.peer.public_key_path":      {Provider: "simulated", MeasurementPath: m, PublicKeyPath: "/no/such"},
	} {
		_, err := consolePinOf(p)
		require.ErrorContains(t, err, "the pin of the authority: "+want)
	}
}

// A pass that would hold the server to less than the worker's configuration
// says, or that the person's console would not open, is not made: nothing is
// written, neither a pass nor the invite the server would admit by.
func TestConsoleInvite_MakesNoPassTheWorkerWouldNotHoldTo(t *testing.T) {
	sagvd, worker, dir := consoleDeployment(t, true)
	raw, err := os.ReadFile(worker)
	require.NoError(t, err)
	invite := func(config string) (rc int, says, out string) {
		out = filepath.Join(t.TempDir(), "p.vgpass")
		var stdout, stderr bytes.Buffer
		path := filepath.Join(t.TempDir(), "acp-compute.json")
		require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
		rc = consoleCmd([]string{"invite", "--sagvd-config", sagvd, "--worker-config", path, "--address", "a:1", "--name", "A", "--out", out}, &stdout, &stderr)
		return rc, stderr.String(), out
	}
	with := func(settings string) string {
		return strings.Replace(string(raw), `"peer":{`, `"peer":{`+settings+`,`, 1)
	}
	for settings, want := range map[string]string{
		`"min_reportd_tcb":7`:                                                      `--worker-config: tee.peer: json: unknown field "min_reportd_tcb"`,
		`"csp_ids":["CN=another"]`:                                                 `--worker-config: tee.peer: the name "csp_ids" is given twice in one object`,
		`"sev_snp":{"acept_without":["AMD-SB-3059"]}`:                              `sev_snp: json: unknown field "acept_without"`,
		`"sev_snp":{"tcb_floor":{"snp":32,"microcod":225}}`:                        `sev_snp: json: unknown field "microcod"`,
		`"sev_snp":{"require_smt_disallowed":true,"Require_SMT_disallowed":false}`: `sev_snp: the name "Require_SMT_disallowed" is given twice in one object`,
		`"sev_snp":{"tcb_floor":{}}`:                                               "sev_snp.tcb_floor",
		`"sev_snp":{"accept_without":["AMD-SB-1"]}`:                                `sev_snp.accept_without[0]: "AMD-SB-1" is no bulletin`,
		`"pcr_digests":["` + strings.Repeat("00", 32) + `"]`:                       "tee.peer.pcr_digests applies to gcp-sev-snp-vtpm, azure-sev-snp, azure-cgpu only, not aws-sev-snp",
		`"public_key_path":"/k"`:                                                   "tee.peer.public_key_path applies to simulated only, not aws-sev-snp",
		`"verifier":{"mode":"rats","url":"https://v.example"}`:                     "tee.peer.verifier has a Verifier outside appraise the authority",
		`"verifier":{"url":"https://v.example"}`:                                   "tee.peer.verifier has a Verifier outside appraise the authority",
		`"verifier":{"mode":"builtin","ulr":"https://v.example"}`:                  `tee.peer: json: unknown field "ulr"`,
	} {
		rc, says, out := invite(with(settings))
		require.Equal(t, 1, rc, settings)
		require.Contains(t, says, want, settings)
		require.NoFileExists(t, out, settings)
	}
	// A chain the console would not take, though the file is there.
	rc, says, out := invite(strings.Replace(string(raw), amdVLEKChain, filepath.Join(dir, "vault.measurement"), 1))
	require.Equal(t, 1, rc)
	require.Contains(t, says, "the pin of the authority: console: build the verifier for aws-sev-snp")
	require.NoFileExists(t, out)
	invites, err := os.ReadDir(filepath.Join(dir, "console", "invites"))
	require.True(t, os.IsNotExist(err) || len(invites) == 0, "an invite was left on the server: %v", invites)

	// The daemon's own verifier, said in so many words, is what a pass has.
	rc, says, _ = invite(with(`"verifier":{"mode":"builtin"},"sev_snp":{"tcb_floor":{"snp":32}}`))
	require.Equal(t, 0, rc, says)
}
