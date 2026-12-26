// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// A setting is refused by its name where the kind does not read it, and only
// where it is set.
func TestReadBy(t *testing.T) {
	settings := []Setting{{Name: "a", Of: KindsOnTDX}, {Name: "b", Set: true, Of: []Provider{ProviderGCPSEVSNP, ProviderAWSSEVSNP}}, {Name: "c", Set: true, Of: KindsOnTDX}}
	require.NoError(t, ReadBy(ProviderGCPSEVSNP, settings[:2]))
	require.EqualError(t, ReadBy(ProviderGCPSEVSNP, settings), "c applies to gcp-tdx only, not gcp-sev-snp")
	require.EqualError(t, ReadBy(ProviderGCPTDX, settings), "b applies to gcp-sev-snp, aws-sev-snp only, not gcp-tdx")
	require.NoError(t, ReadBy(ProviderGCPTDX, nil))
}

// The policy for a chip is read whole or refused, whoever reads the file around
// it: a decoder that passes over what it does not know, as most do, takes no
// misspelt setting for a default.
func TestSEVSNPPolicyConfig_IsStrictWhoeverReadsTheFile(t *testing.T) {
	type file struct {
		Peer struct {
			SEVSNP *SEVSNPPolicyConfig `json:"sev_snp"`
		} `json:"peer"`
	}
	for policy, want := range map[string]string{
		`{"acept_without":["AMD-SB-3059"]}`:                               `sev_snp: json: unknown field "acept_without"`,
		`{"tcb_floor":{"snp":32,"microcod":225}}`:                         `sev_snp: json: unknown field "microcod"`,
		`{"tcb_floor_by_variant":{"Genoa":{"ucode":92}}}`:                 `sev_snp: json: unknown field "ucode"`,
		`{"tcb_floor_by_variant":{"Genoa":{"snp":31},"Genoa":{"snp":1}}}`: `sev_snp: the name "Genoa" is given twice in one object`,
		`{"tcb_floor":{"snp":32},"tcb_floor":{"bootloader":4}}`:           `sev_snp: the name "tcb_floor" is given twice in one object`,
		`{"tcb_floor":{"snp":32,"SNP":1}}`:                                `sev_snp: the name "SNP" is given twice in one object`,
		`{"require_smt_disallowed":true,"require_SMT_disallowed":false}`:  `sev_snp: the name "require_SMT_disallowed" is given twice in one object`,
		`[]`: "sev_snp: json: cannot unmarshal array",
	} {
		var f file
		require.ErrorContains(t, json.Unmarshal([]byte(`{"another":1,"peer":{"another":1,"sev_snp":`+policy+`}}`), &f), want, policy)
	}
	var f file
	require.NoError(t, json.Unmarshal([]byte(`{"another":1,"peer":{"sev_snp":{"tcb_floor":{"snp":32},"accept_without":["AMD-SB-3059"]}}}`), &f))
	require.Equal(t, &SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 32}, AcceptWithout: []string{"AMD-SB-3059"}}, f.Peer.SEVSNP)
	f = file{}
	require.NoError(t, json.Unmarshal([]byte(`{"peer":{"sev_snp":null}}`), &f))
	require.Nil(t, f.Peer.SEVSNP, "null is no policy, and the default is in force")
	// Written out again, it is the same policy.
	raw, err := json.Marshal(SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 32}})
	require.NoError(t, err)
	require.JSONEq(t, `{"tcb_floor":{"snp":32}}`, string(raw))
}

// Only a verifier that holds a SEV-SNP chip to a policy of its own says one.
func TestSEVSNPPolicyOf_SaysNothingForOthers(t *testing.T) {
	m := make(Measurement, 48)
	sim, err := BuildVerifier(VerifierSpec{Provider: ProviderSimulated, ExpectedMeasurement: m[:32], AttestorPubKey: make(crypto.PublicKey, crypto.Ed25519PublicKeySize)})
	require.NoError(t, err)
	tdx, err := BuildVerifier(VerifierSpec{Provider: ProviderGCPTDX, ExpectedMeasurement: m})
	require.NoError(t, err)
	nitro, err := BuildVerifier(VerifierSpec{Provider: ProviderAWSNitro, ExpectedMeasurement: m})
	require.NoError(t, err)
	for _, v := range []Verifier{sim, tdx, nitro, &RATSVerifier{}, nil} {
		_, ok := SEVSNPPolicyOf(v)
		require.False(t, ok, "%T", v)
	}
}

// A registry says one thing of each kind: a name given twice in it, whose last
// value alone would be read, is refused, in the policy for a chip as elsewhere.
func TestLoadRegistrySpecs_RefusesANameGivenTwice(t *testing.T) {
	chain := filepath.Join(t.TempDir(), "chain.pem")
	pem, err := os.ReadFile("testdata/amd/kds-Genoa-cert_chain.pem")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(chain, pem, 0o600))
	entry := `{"provider":"gcp-sev-snp","expected_measurement_hex":"` + strings.Repeat("ab", 48) + `","amd_cert_chain_path":"` + chain + `"`
	load := func(registry string) error {
		path := filepath.Join(t.TempDir(), "registry.json")
		require.NoError(t, os.WriteFile(path, []byte(registry), 0o600))
		_, err := LoadRegistrySpecs(path, false)
		return err
	}
	require.NoError(t, load(`{"verifiers":[`+entry+`,"sev_snp":{"tcb_floor":{"snp":32}}}]}`))
	for registry, want := range map[string]string{
		`{"verifiers":[` + entry + `,"min_reported_tcb":9,"min_reported_tcb":1}]}`:                                `the name "min_reported_tcb" is given twice in one object`,
		`{"verifiers":[` + entry + `,"sev_snp":{"tcb_floor":{"snp":32}},"sev_snp":{}}]}`:                          `the name "sev_snp" is given twice in one object`,
		`{"verifiers":[` + entry + `,"sev_snp":{"require_smt_disallowed":true,"Require_Smt_Disallowed":false}}]}`: `the name "Require_Smt_Disallowed" is given twice in one object`,
		`{"verifiers":[` + entry + `}],"verifiers":[]}`:                                                           `the name "verifiers" is given twice in one object`,
		`{"verifiers":[` + entry + `}]} {}`:                                                                       "there is more after the end of the document",
	} {
		require.ErrorContains(t, load(registry), want, registry)
	}
}
