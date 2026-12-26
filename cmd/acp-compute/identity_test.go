// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee/ratstest"
)

// identity refuses what it cannot print from — a bad flag, a config it
// cannot read or that does not validate, key material it cannot load —
// and prints nothing then.
func TestIdentity_Refusals(t *testing.T) {
	t.Parallel()
	cfg, dir := testKeyDir(t)
	writeConfig := func(name string, c Config) string {
		raw, err := json.Marshal(c)
		require.NoError(t, err)
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, raw, 0o600))
		return p
	}
	invalid := cfg
	invalid.Vault.Address = ""
	noSeed := cfg
	noSeed.TEE.SeedPath = filepath.Join(dir, "absent.seed")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"unknown flag":                  {[]string{"-bogus"}, "flag provided but not defined"},
		"missing config file":           {[]string{"-config", filepath.Join(dir, "absent.json")}, "open config"},
		"config that does not validate": {[]string{"-config", writeConfig("invalid.json", invalid)}, "identity: config validation"},
		"material that does not load":   {[]string{"-config", writeConfig("no-seed.json", noSeed)}, "read tee.seed_path"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			require.ErrorContains(t, runIdentityCmd(tc.args, &out), tc.want)
			require.Empty(t, out.String(), "nothing is printed on refusal")
		})
	}
}

// Of a SEV-SNP vault identity prints what this worker holds the chip to,
// and nothing where an outside Verifier holds it to a policy of its own.
func TestIdentity_ThePolicyOfTheVaultsChip(t *testing.T) {
	t.Parallel()
	cfg, dir := testKeyDir(t)
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	cfg.TEE.Peer = PeerTEEConfig{Provider: "gcp-sev-snp", MeasurementPath: write("m48", bytes.Repeat([]byte{2}, 48)), AMDCertChainPath: write("chain.pem", genuineAMDChain(t, "Genoa"))}
	printed := func(name string, c Config) string {
		raw, err := json.Marshal(c)
		require.NoError(t, err)
		var out bytes.Buffer
		require.NoError(t, runIdentityCmd([]string{"-config", write(name, raw)}, &out))
		return out.String()
	}
	require.Contains(t, printed("builtin.json", cfg), `"sev_snp_policy"`)
	own := cfg
	own.TEE.Peer.SEVSNP = &tee.SEVSNPPolicyConfig{TCBFloorByVariant: map[string]tee.SEVTCBFloor{"Genoa": {Microcode: 0x5C}}}
	require.Contains(t, printed("own.json", own), `"operator_floor_by_variant"`)
	require.NotContains(t, printed("own.json", own), `"min_reported_tcb"`)
	own.TEE.Peer.MinReportedTCB = 0xE11F_0000_0000_0004
	require.Contains(t, printed("least.json", own), `"min_reported_tcb": 16221684382811815940`)
	ec2 := cfg
	ec2.TEE.Peer = PeerTEEConfig{Provider: "aws-sev-snp", MeasurementPath: cfg.TEE.Peer.MeasurementPath, AMDCertChainPath: "../../internal/shared/tee/testdata/amd/kds-vlek-Genoa-cert_chain.pem",
		CSPIDs: []string{"CN=cc-us-east-2.amazonaws.com", "CN=cc-eu-west-1.amazonaws.com"}}
	require.Regexp(t, `"csp_ids": \[\s+"CN=cc-eu-west-1.amazonaws.com",\s+"CN=cc-us-east-2.amazonaws.com"\s+\]`, printed("ec2.json", ec2))
	double := &ratstest.Server{}
	cfg.TEE.Peer.Verifier = &PeerVerifierConfig{Mode: "rats", URL: "https://verifier.bank.example", EARPublicKeyPath: write("ear.jwk", double.PublicJWK())}
	require.NotContains(t, printed("rats.json", cfg), `"sev_snp_policy"`)
}

// A TDX producer's identity is what its measurement is made of — MRTD and
// the four RTMRs, hex, 48 bytes each — and every other producer has none.
func TestTDXIdentityOf(t *testing.T) {
	t.Parallel()
	sim, err := tee.NewSimulated([]byte("w"), bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	require.Nil(t, tdxIdentityOf(sim))
	require.Nil(t, tdxIdentityOf(nil))

	id := tdxIdentityOf(&tee.GCPTDXProducer{})
	require.NotNil(t, id)
	require.Equal(t, strings.Repeat("00", 48), id.MRTDHex)
	require.Len(t, id.RTMRHex, 4)
	for _, r := range id.RTMRHex {
		require.Equal(t, strings.Repeat("00", 48), r)
	}
}

// Only an Azure confidential GPU producer has a vTPM boot to report.
func TestVTPMIdentityOf_OtherProducersHaveNone(t *testing.T) {
	t.Parallel()
	sim, err := tee.NewSimulated([]byte("w"), bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	require.Nil(t, vtpmIdentityOf(sim))
	require.Nil(t, vtpmIdentityOf(&tee.GCPTDXProducer{}))
	require.Nil(t, vtpmIdentityOf(nil))
}
