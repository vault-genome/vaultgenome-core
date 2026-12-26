// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fileIn writes content to name in dir and returns the path.
func fileIn(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

// registryIn writes a registry file whose entries are the given JSON
// objects, each without its braces.
func registryIn(t *testing.T, dir string, entries ...string) string {
	t.Helper()
	return fileIn(t, dir, "registry.json", []byte(`{"verifiers":[{`+strings.Join(entries, `},{`)+`}]}`))
}

// ed25519PEM is a fresh Ed25519 public key as a PEM SubjectPublicKeyInfo.
func ed25519PEM(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// One file holds an entry for each kind of TEE, and each comes out as the
// spec its verifier is built from: the chain as the file holds it, the
// cache, the floor, the boots it may run, the providers whose VLEK counts.
func TestLoadRegistrySpecs_AnEntryOfEachKind(t *testing.T) {
	dir := t.TempDir()
	chain := fileIn(t, dir, "ask-ark.pem", []byte("the ASK and the ARK"))
	asvk := fileIn(t, dir, "asvk-ark.pem", []byte("the ASVK and the ARK"))
	key := fileIn(t, dir, "attestor.pem", ed25519PEM(t))
	m48, m32, boot := strings.Repeat("ab", 48), strings.Repeat("cd", 32), strings.Repeat("0f", 32)
	specs, err := LoadRegistrySpecs(registryIn(t, dir,
		`"provider":"gcp-sev-snp","expected_measurement_hex":"`+m48+`","amd_cert_chain_path":"`+chain+`","amd_kds_url":"https://kds.example","vcek_cache_dir":"`+dir+`","min_reported_tcb":7`,
		`"provider":"aws-sev-snp","expected_measurement_hex":"`+m48+`","amd_cert_chain_path":"`+asvk+`","csp_ids":["aws"],"min_reported_tcb":9`,
		`"provider":"azure-sev-snp","expected_measurement_hex":"`+m48+`","amd_cert_chain_path":"`+chain+`","vcek_cache_dir":"`+dir+`","pcr_digests":["`+boot+`"]`,
		`"provider":"gcp-tdx","expected_measurement_hex":"`+m48+`","pcs_url":"https://pcs.example","pcs_cache_dir":"`+dir+`","acceptable_tcb_statuses":["UpToDate"]`,
		`"provider":"aws-nitro","expected_measurement_hex":"`+m48+`"`,
		`"provider":"simulated","expected_measurement_hex":"`+m32+`","attestor_pubkey_path":"`+key+`"`,
	), true)
	require.NoError(t, err)
	require.Len(t, specs, 6)
	for i, kind := range []Provider{ProviderGCPSEVSNP, ProviderAWSSEVSNP, ProviderAzureSEVSNP, ProviderGCPTDX, ProviderAWSNitro, ProviderSimulated} {
		require.Equal(t, kind, specs[i].Provider)
		require.Equal(t, kind, specs[i].Spec.Provider)
		require.NotEmpty(t, specs[i].Spec.ExpectedMeasurement)
	}
	sev := specs[0].Spec.GCPSEV
	require.Equal(t, []byte("the ASK and the ARK"), sev.AMDRootPEM)
	require.Equal(t, "https://kds.example", sev.AMDKDSURL)
	require.Equal(t, dir, sev.VCEKCacheDir)
	require.EqualValues(t, 7, sev.MinReportedTCB)
	aws := specs[1].Spec.AWSSEVSNP
	require.Equal(t, []byte("the ASVK and the ARK"), aws.SEV.AMDRootPEM)
	require.Equal(t, []string{"aws"}, aws.CSPIDs)
	require.EqualValues(t, 9, aws.SEV.MinReportedTCB)
	azure := specs[2].Spec.AzureSEVSNP
	require.Equal(t, []byte("the ASK and the ARK"), azure.AMDRootPEM)
	require.Equal(t, dir, azure.VCEKCacheDir)
	require.Len(t, azure.AcceptablePCRDigests, 1)
	require.Len(t, azure.AcceptablePCRDigests[0], 32)
	require.Equal(t, GCPTDXVerifierConfig{PCSURL: "https://pcs.example", PCSCacheDir: dir, AcceptableTCBStatuses: []string{"UpToDate"}}, specs[3].Spec.GCPTDX)
	require.Len(t, specs[5].Spec.AttestorPubKey, ed25519.PublicKeySize)
}

// A simulated entry is read only when the caller allows it. The refusal
// names the entry and the reason, and nothing of the caller: what allows
// one is the caller's to say, in its own words.
func TestLoadRegistrySpecs_ASimulatedEntryOnlyWhenAllowed(t *testing.T) {
	dir := t.TempDir()
	key := fileIn(t, dir, "attestor.pem", ed25519PEM(t))
	path := registryIn(t, dir,
		`"provider":"gcp-tdx","expected_measurement_hex":"`+strings.Repeat("ab", 48)+`"`,
		`"provider":"simulated","expected_measurement_hex":"`+strings.Repeat("cd", 32)+`","attestor_pubkey_path":"`+key+`"`,
	)
	_, err := LoadRegistrySpecs(path, false)
	require.ErrorIs(t, err, ErrSimulatedEntry)
	require.ErrorContains(t, err, "verifier_registry[1]")
	for _, callers := range []string{"sagvd", "acpctl", "crosscloud", "--"} {
		require.NotContains(t, err.Error(), callers)
	}
	specs, err := LoadRegistrySpecs(path, true)
	require.NoError(t, err)
	require.Len(t, specs, 2)
}

// What a registry file is refused for, each named by its entry or by the
// file.
func TestLoadRegistrySpecs_Refusals(t *testing.T) {
	dir := t.TempDir()
	chain := fileIn(t, dir, "ask-ark.pem", []byte("the ASK and the ARK"))
	m48, m32 := strings.Repeat("ab", 48), strings.Repeat("cd", 32)
	sev := `"provider":"gcp-sev-snp","expected_measurement_hex":"` + m48 + `"`
	for name, tc := range map[string]struct{ entry, want string }{
		"an unknown kind":                        {`"provider":"vibes-tee","expected_measurement_hex":"` + m48 + `"`, `verifier_registry[0].provider "vibes-tee" invalid`},
		"a kind no verifier here can run":        {`"provider":"azure-sgx","expected_measurement_hex":"` + m48 + `"`, "no verifier this build can run end to end (supported: simulated, gcp-sev-snp, gcp-sev-snp-vtpm, gcp-tdx, azure-cgpu, azure-sev-snp, aws-sev-snp, aws-nitro)"},
		"a measurement that is not hex":          {`"provider":"gcp-tdx","expected_measurement_hex":"zz"`, "verifier_registry[0].expected_measurement_hex"},
		"a measurement of another length":        {`"provider":"gcp-tdx","expected_measurement_hex":"abcd"`, "32-, 48- or 64-byte measurement"},
		"a field the schema does not know":       {sev + `,"mystery_field":1`, "mystery_field"},
		"SEV-SNP without its chain":              {sev, "gcp-sev-snp requires amd_cert_chain_path"},
		"a chain that is not there":              {sev + `,"amd_cert_chain_path":"` + filepath.Join(dir, "absent.pem") + `"`, "verifier_registry[0].amd_cert_chain_path"},
		"a VLEK chain with a VCEK cache":         {`"provider":"aws-sev-snp","expected_measurement_hex":"` + m48 + `","amd_cert_chain_path":"` + chain + `","vcek_cache_dir":"` + dir + `"`, "verifier_registry[0].vcek_cache_dir applies to gcp-sev-snp, gcp-sev-snp-vtpm, azure-sev-snp, azure-cgpu only, not aws-sev-snp"},
		"a chip pinned where none is named":      {`"provider":"aws-sev-snp","expected_measurement_hex":"` + m48 + `","amd_cert_chain_path":"` + chain + `","sev_snp":{"chip_ids":["` + strings.Repeat("11", 64) + `"]}`, "verifier_registry[0].sev_snp.chip_ids applies to "},
		"a chip's policy on another kind":        {`"provider":"gcp-tdx","expected_measurement_hex":"` + m48 + `","sev_snp":{"require_smt_disallowed":true}`, "verifier_registry[0].sev_snp applies to gcp-sev-snp, gcp-sev-snp-vtpm, azure-sev-snp, azure-cgpu, aws-sev-snp only, not gcp-tdx"},
		"a floor that names nothing":             {sev + `,"amd_cert_chain_path":"` + chain + `","sev_snp":{"tcb_floor":{}}`, "verifier_registry[0].sev_snp.tcb_floor names no component"},
		"a second entry of a kind":               {sev + `,"amd_cert_chain_path":"` + chain + `"},{"provider":"gcp-tdx","expected_measurement_hex":"` + m48 + `"},{` + sev + `,"amd_cert_chain_path":"` + chain + `","sev_snp":{"require_smt_disallowed":true}`, "verifier_registry[2]: a second entry for gcp-sev-snp, beside verifier_registry[0]"},
		"Azure SEV-SNP without its boots":        {`"provider":"azure-sev-snp","expected_measurement_hex":"` + m48 + `","amd_cert_chain_path":"` + chain + `"`, "azure-sev-snp requires pcr_digests"},
		"a boot that is no digest":               {`"provider":"azure-sev-snp","expected_measurement_hex":"` + m48 + `","amd_cert_chain_path":"` + chain + `","pcr_digests":["abcd"]`, "is not a 32-byte hex digest"},
		"a Nitro section on another kind":        {`"provider":"gcp-tdx","expected_measurement_hex":"` + m48 + `","nitro":{}`, "nitro applies to aws-nitro only"},
		"a Nitro image that is no SHA-384":       {`"provider":"aws-nitro","expected_measurement_hex":"` + m32 + `"`, "the image's PCR0"},
		"a GPU evaluation no one knows":          {`"provider":"azure-cgpu","expected_measurement_hex":"` + m48 + `","amd_cert_chain_path":"` + chain + `","pcr_digests":["` + strings.Repeat("00", 32) + `"],"gpu_policy":{"evaluation":"trust-me"}`, "gpu_policy.evaluation"},
		"a simulated attestor that is not there": {`"provider":"simulated","expected_measurement_hex":"` + m32 + `","attestor_pubkey_path":"` + filepath.Join(dir, "absent.pub") + `"`, "verifier_registry[0].attestor_pubkey_path"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadRegistrySpecs(registryIn(t, t.TempDir(), tc.entry), true)
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "sagvd")
		})
	}

	_, err := LoadRegistrySpecs(filepath.Join(dir, "absent.json"), true)
	require.ErrorContains(t, err, "read verifier_registry_path")
	_, err = LoadRegistrySpecs(fileIn(t, dir, "broken.json", []byte("{")), true)
	require.ErrorContains(t, err, "decode verifier_registry_path")
	_, err = LoadRegistrySpecs(fileIn(t, dir, "empty.json", []byte(`{"verifiers":[]}`)), true)
	require.ErrorContains(t, err, "at least one verifier entry required")
}

// Every field of an entry is read by some kinds and not by others, and one
// its own kind does not read is refused by its name. The table is held
// against the entry's own fields: a field added to the entry and not to it
// fails here.
func TestRegistryEntry_AFieldItsKindDoesNotReadIsRefused(t *testing.T) {
	kinds := []Provider{ProviderSimulated, ProviderGCPSEVSNP, ProviderGCPSEVSNPVTPM, ProviderAWSSEVSNP, ProviderAzureSEVSNP, ProviderAzureCGPU, ProviderGCPTDX, ProviderAWSNitro}
	readers := map[string]string{ // by field, the kinds that read it, in that order
		"attestor_pubkey_path":    "simulated",
		"amd_cert_chain_path":     "gcp-sev-snp gcp-sev-snp-vtpm aws-sev-snp azure-sev-snp azure-cgpu",
		"min_reported_tcb":        "gcp-sev-snp gcp-sev-snp-vtpm aws-sev-snp azure-sev-snp azure-cgpu",
		"sev_snp":                 "gcp-sev-snp gcp-sev-snp-vtpm aws-sev-snp azure-sev-snp azure-cgpu",
		"amd_kds_url":             "gcp-sev-snp gcp-sev-snp-vtpm azure-sev-snp azure-cgpu",
		"vcek_cache_dir":          "gcp-sev-snp gcp-sev-snp-vtpm azure-sev-snp azure-cgpu",
		"csp_ids":                 "aws-sev-snp",
		"pcs_url":                 "gcp-tdx",
		"pcs_cache_dir":           "gcp-tdx",
		"acceptable_tcb_statuses": "gcp-tdx",
		"nras_jwks_url":           "azure-cgpu",
		"nras_cache_dir":          "azure-cgpu",
		"gpu_policy":              "azure-cgpu",
		"pcr_digests":             "gcp-sev-snp-vtpm azure-sev-snp azure-cgpu",
		"pcr_selection":           "gcp-sev-snp-vtpm",
		"gce_project_ids":         "gcp-sev-snp-vtpm",
		"gce_ek_ak_roots_path":    "gcp-sev-snp-vtpm",
		"nitro":                   "aws-nitro",
	}
	fields := reflect.TypeFor[RegistryEntry]()
	for i := range fields.NumField() {
		name, _, _ := strings.Cut(fields.Field(i).Tag.Get("json"), ",")
		if name == "provider" || name == "expected_measurement_hex" {
			continue
		}
		var entry RegistryEntry
		switch set := reflect.ValueOf(&entry).Elem().Field(i); set.Kind() {
		case reflect.String:
			set.SetString("set")
		case reflect.Uint64:
			set.SetUint(1)
		case reflect.Slice:
			set.Set(reflect.MakeSlice(set.Type(), 1, 1))
		case reflect.Pointer:
			set.Set(reflect.New(set.Type().Elem()))
		default:
			t.Fatalf("%s is a %s: say here how it is set", name, set.Kind())
		}
		var by []string
		for _, kind := range kinds {
			if err := entry.readBy(kind); err == nil {
				by = append(by, string(kind))
			} else {
				require.ErrorContains(t, err, name+" applies to ")
				require.ErrorContains(t, err, " only, not "+string(kind))
			}
		}
		require.Contains(t, readers, name)
		require.Equal(t, readers[name], strings.Join(by, " "), name)
		delete(readers, name)
	}
	require.Empty(t, readers, "fields the entry has no more")
}

// Anchors gives the entry of a kind, and none for a kind the registry has no
// entry of.
func TestAnchors(t *testing.T) {
	specs := []RegistrySpec{
		{Provider: ProviderGCPSEVSNP, Spec: VerifierSpec{Provider: ProviderGCPSEVSNP, GCPSEV: GCPSEVVerifierConfig{VCEKCacheDir: "vcek"}}},
		{Provider: ProviderGCPTDX, Spec: VerifierSpec{Provider: ProviderGCPTDX}},
	}
	anchor := Anchors(specs)
	require.Equal(t, "vcek", anchor(ProviderGCPSEVSNP).GCPSEV.VCEKCacheDir)
	require.Equal(t, ProviderGCPTDX, anchor(ProviderGCPTDX).Provider)
	require.Nil(t, anchor(ProviderAWSSEVSNP))
	require.Nil(t, Anchors(nil)(ProviderGCPSEVSNP))
}

// The boots a TEE may run are 32-byte digests in hex; anything else is
// named.
func TestPCRDigests(t *testing.T) {
	got, err := PCRDigests([]string{strings.Repeat("0f", 32), " " + strings.Repeat("a0", 32) + "\n"})
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, byte(0xa0), got[1][0])
	_, err = PCRDigests([]string{strings.Repeat("0f", 31)})
	require.ErrorContains(t, err, "is not a 32-byte hex digest")
	_, err = PCRDigests([]string{"not hex"})
	require.ErrorContains(t, err, `"not hex"`)
	none, err := PCRDigests(nil)
	require.NoError(t, err)
	require.Empty(t, none)
}

// An attestor key file is raw 32 bytes or a PEM SubjectPublicKeyInfo of an
// Ed25519 key; a PEM that does not decode, or does not parse, or holds
// another kind of key, and a raw file of another length, are each named.
func TestLoadAttestorPubKey(t *testing.T) {
	dir := t.TempDir()
	got, err := LoadAttestorPubKey(fileIn(t, dir, "good.pem", ed25519PEM(t)))
	require.NoError(t, err)
	require.Len(t, got, ed25519.PublicKeySize)
	raw := make([]byte, ed25519.PublicKeySize)
	got, err = LoadAttestorPubKey(fileIn(t, dir, "good.raw", raw))
	require.NoError(t, err)
	require.Len(t, got, ed25519.PublicKeySize)

	_, err = LoadAttestorPubKey(filepath.Join(dir, "absent.pub"))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = LoadAttestorPubKey(fileIn(t, dir, "short.raw", []byte{1, 2, 3}))
	require.ErrorContains(t, err, "want 32")
	_, err = LoadAttestorPubKey(fileIn(t, dir, "broken.pem", []byte("-----BEGIN PUBLIC KEY-----\nnot base64 and no end\n")))
	require.ErrorContains(t, err, "invalid PEM")
	notPKIX := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not a SubjectPublicKeyInfo")})
	_, err = LoadAttestorPubKey(fileIn(t, dir, "notpkix.pem", notPKIX))
	require.ErrorContains(t, err, "parse PKIX")
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	require.NoError(t, err)
	_, err = LoadAttestorPubKey(fileIn(t, dir, "ec.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	require.ErrorContains(t, err, "want ed25519.PublicKey")
}

// The GPU claims policy the verifier gets is the operator's, field for
// field; no policy is the strict default.
func TestGPUPolicyConfig_Policy(t *testing.T) {
	var none *GPUPolicyConfig
	require.Equal(t, GPUClaimsPolicy{}, none.Policy())
	g := &GPUPolicyConfig{AllowSecureBootOff: true, AllowDebug: true, AllowUnsignedRIM: true, HWModels: []string{"GH100"}, DriverVersions: []string{"570.1"}, VBIOSVersions: []string{"96.00"}}
	require.Equal(t, GPUClaimsPolicy{AllowSecureBootOff: true, AllowDebug: true, AllowUnsignedRIM: true,
		AcceptableHWModels: []string{"GH100"}, AcceptableDriverVersions: []string{"570.1"}, AcceptableVBIOSVersions: []string{"96.00"}}, g.Policy())
}

// The GPU policy names whose evaluation the verdict rests on: NVIDIA's
// (the default), both, or the verifier's own; and whether that evaluation
// asks NVIDIA's OCSP responder about the chain (ocsp, the default, or off
// — only where there is an evaluation of our own).
func TestGPUPolicyConfig_Evaluation(t *testing.T) {
	var none *GPUPolicyConfig
	require.NoError(t, none.Validate())
	for _, ok := range []string{"", "nras", "both", "own"} {
		require.NoError(t, (&GPUPolicyConfig{Evaluation: ok}).Validate(), ok)
	}
	require.ErrorContains(t, (&GPUPolicyConfig{Evaluation: "nvidia-plus"}).Validate(), "one of nras, both, own")
	for _, ok := range []string{"", "ocsp", "off"} {
		require.NoError(t, (&GPUPolicyConfig{Evaluation: "both", Revocation: ok}).Validate(), ok)
		require.NoError(t, (&GPUPolicyConfig{Evaluation: "own", Revocation: ok, OCSPURL: "http://ocsp.example"}).Validate(), ok)
	}
	require.ErrorContains(t, (&GPUPolicyConfig{Evaluation: "both", Revocation: "crl"}).Validate(), "one of ocsp, off")
	require.ErrorContains(t, (&GPUPolicyConfig{Evaluation: "nras", Revocation: "ocsp"}).Validate(), "apply to the verifier's own evaluation")
	require.ErrorContains(t, (&GPUPolicyConfig{OCSPURL: "http://ocsp.example"}).Validate(), "apply to the verifier's own evaluation")

	dir := t.TempDir()
	root := fileIn(t, dir, "root.pem", []byte(NVIDIADeviceRootPEM))
	g := &GPUPolicyConfig{Evaluation: "both", RIMServiceURL: "https://rim.example/v1/rim/", RIMCacheDir: dir, NVIDIADeviceRootPath: root, Revocation: "off", OCSPURL: "http://ocsp.example"}
	var cfg AzureCGPUVerifierConfig
	require.NoError(t, g.Apply(&cfg))
	require.Equal(t, GPUEvaluationBoth, cfg.GPUEvaluation)
	require.Equal(t, GPURevocationOff, cfg.GPURevocation)
	require.Equal(t, "http://ocsp.example", cfg.OCSPURL)
	require.Equal(t, "https://rim.example/v1/rim/", cfg.RIMServiceURL)
	require.Equal(t, dir, cfg.RIMCacheDir)
	require.Equal(t, []byte(NVIDIADeviceRootPEM), cfg.NVIDIADeviceRootPEM)
	require.Nil(t, cfg.NVIDIARIMRootPEM, "the pinned RIM root stays")
	g.NVIDIARIMRootPath = filepath.Join(dir, "missing.pem")
	require.ErrorContains(t, g.Apply(&cfg), "nvidia_rim_root_path")
	require.NoError(t, none.Apply(&cfg))
}
