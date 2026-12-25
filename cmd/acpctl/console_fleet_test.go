// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// The operator of a fleet makes its pass of what they have at hand: the
// policy they signed, and their public key. It is the pass their console
// reads, for their eyes only, and is never written over another file.
func TestConsoleFleetPass(t *testing.T) {
	r, dir := fleettest.NewRing(t, 3), t.TempDir()
	policy, key, raw := filepath.Join(dir, "policy.json"), filepath.Join(dir, "operator.pem"), filepath.Join(dir, "operator.raw")
	pem, err := crypto.PublicKeyPEMSuite(crypto.SuiteEd25519, r.Operator.Public().Bytes)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(policy, r.Raw, 0o600))
	require.NoError(t, os.WriteFile(key, pem, 0o600))
	require.NoError(t, os.WriteFile(raw, r.Operator.Public().Bytes, 0o600))

	makes := func(args ...string) (console.FleetPass, string) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "fleet.vgpass")
		var stdout, stderr bytes.Buffer
		rc := consoleCmd(append([]string{"fleet-pass", "--policy", policy, "--kid", fleettest.OperatorKeyID, "--out", out}, args...), &stdout, &stderr)
		require.Equal(t, 0, rc, stderr.String())
		require.Contains(t, stdout.String(), "the fleet of policy serial 7 and the 4 machines that keep its keys")
		info, err := os.Stat(out)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		written, err := os.ReadFile(out)
		require.NoError(t, err)
		pass, err := console.ParseFleetPass(written)
		require.NoError(t, err)
		return pass, out
	}
	pass, out := makes("--pubkey", key, "--port", "9444")
	require.Equal(t, r.Policy.Digest(), pass.Policy().Digest())
	require.Equal(t, []console.FleetMachine{{SigningKeyID: "custodian-1", Address: "custody-1.example:9444"}, {SigningKeyID: "custodian-2", Address: "custody-2.example:9444"},
		{SigningKeyID: "custodian-3", Address: "custody-3.example:9444"}, {SigningKeyID: "reserve-1", Address: "custody-4.example:9444"}}, pass.Machines)
	pass, _ = makes("--pubkey", raw, "--port", "9444", "--at", "custodian-2=10.0.0.2:7000", "--at", "reserve-1=[2001:db8::1]:9444")
	require.Equal(t, []string{"custody-1.example:9444", "10.0.0.2:7000", "custody-3.example:9444", "[2001:db8::1]:9444"},
		[]string{pass.Machines[0].Address, pass.Machines[1].Address, pass.Machines[2].Address, pass.Machines[3].Address})

	var stdout, stderr bytes.Buffer
	require.Equal(t, 1, consoleCmd([]string{"fleet-pass", "--policy", policy, "--pubkey", key, "--kid", fleettest.OperatorKeyID, "--port", "9445", "--out", out}, &stdout, &stderr))
	require.Contains(t, stderr.String(), "exists")
}

func TestConsoleFleetPassRefusals(t *testing.T) {
	r, other, dir := fleettest.NewRing(t, 3), fleettest.NewRing(t, 3), t.TempDir()
	file := func(name string, raw []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, raw, 0o600))
		return path
	}
	signed := func(p failover.Policy, by *crypto.SigningKey) []byte {
		p, err := failover.Sign(p, by)
		require.NoError(t, err)
		raw, err := json.Marshal(p)
		require.NoError(t, err)
		return raw
	}
	alone := r.Policy
	alone.Schema, alone.Fleet, alone.Custody = "", nil, nil
	alone.SentinelPublicKey = r.Policy.Fleet.Servers[0].Sentinel.PublicKey
	alone.Standby = failover.Standby{Kind: "simulated", Endpoint: "https://standby.example:8443", Measurements: r.Policy.Fleet.Servers[0].Measurements}
	p384, err := crypto.GenerateSigningKey(crypto.SuiteECDSAP384SHA384, nil)
	require.NoError(t, err)
	p384PEM, err := crypto.PublicKeyPEMSuite(crypto.SuiteECDSAP384SHA384, p384.Public().Bytes)
	require.NoError(t, err)
	policy, key := file("policy.json", r.Raw), file("operator.raw", r.Operator.Public().Bytes)
	out := filepath.Join(dir, "never.vgpass")
	for name, tc := range map[string]struct {
		args []string
		rc   int
		want string
	}{
		"nothing given":        {nil, 2, "are required"},
		"no such flag":         {[]string{"--nope"}, 2, "nope"},
		"something beside":     {[]string{"--policy", policy, "--pubkey", key, "--kid", "operator", "--port", "9444", "--out", out, "more"}, 2, "nothing beside flags"},
		"no policy there":      {[]string{"--policy", "/no/such", "--pubkey", key, "--kid", "operator", "--port", "9444", "--out", out}, 1, "--policy"},
		"no key there":         {[]string{"--policy", policy, "--pubkey", "/no/such", "--kid", "operator", "--port", "9444", "--out", out}, 1, "--pubkey"},
		"another's key":        {[]string{"--policy", policy, "--pubkey", file("other.raw", other.Operator.Public().Bytes), "--kid", "operator", "--port", "9444", "--out", out}, 1, "does not verify"},
		"a key of a name":      {[]string{"--policy", policy, "--pubkey", key, "--kid", "somebody", "--port", "9444", "--out", out}, 1, "is signed by"},
		"no fleet":             {[]string{"--policy", file("alone.json", signed(alone, r.Operator)), "--pubkey", key, "--kid", "operator", "--port", "9444", "--out", out}, 1, "names no fleet"},
		"not a console's key":  {[]string{"--policy", file("p384.json", signed(r.Policy, p384)), "--pubkey", file("p384.pem", p384PEM), "--kid", "operator", "--port", "9444", "--out", out}, 1, "a person's console signs with Ed25519"},
		"no port":              {[]string{"--policy", policy, "--pubkey", key, "--kid", "operator", "--at", "custodian-1=a:1", "--out", out}, 1, "say where the listener of custodian-2 for consoles is"},
		"no such port":         {[]string{"--policy", policy, "--pubkey", key, "--kid", "operator", "--port", "70000", "--out", out}, 1, "say where the listener of custodian-1"},
		"a stranger's address": {[]string{"--policy", policy, "--pubkey", key, "--kid", "operator", "--port", "9444", "--at", "stranger=a:1", "--out", out}, 1, "--at stranger"},
		"an address of none":   {[]string{"--policy", policy, "--pubkey", key, "--kid", "operator", "--at", "a:1", "--out", out}, 2, "SIGNING_KEY_ID=HOST:PORT"},
		"one machine twice":    {[]string{"--policy", policy, "--pubkey", key, "--kid", "operator", "--at", "custodian-1=a:1", "--at", "custodian-1=b:1", "--out", out}, 2, "once for a machine"},
		"two at one address":   {[]string{"--policy", policy, "--pubkey", key, "--kid", "operator", "--port", "9444", "--at", "custodian-1=custody-2.example:9444", "--out", out}, 1, "are named at one address"},
		"not an address":       {[]string{"--policy", policy, "--pubkey", key, "--kid", "operator", "--port", "9444", "--at", "custodian-1=https://a", "--out", out}, 1, "is not a host and a port"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			require.Equal(t, tc.rc, consoleCmd(append([]string{"fleet-pass"}, tc.args...), &stdout, &stderr), stderr.String())
			require.Contains(t, stderr.String(), tc.want)
			require.NoFileExists(t, out)
		})
	}
}
