// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// writeFile is a t.Helper that writes data to <dir>/<name> with
// 0600 permissions and returns the absolute path. Used to lay down
// fixtures (allow-list JSON, attestor pubkey files, registry JSON)
// in temp directories.
func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// makeMeasurementHex returns 64 hex chars (32 bytes) where every
// byte equals fillByte. Useful for distinct measurements per test.
func makeMeasurementHex(fillByte byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = fillByte
	}
	return hex.EncodeToString(b)
}

// generateEd25519PubRaw returns a fresh 32-byte Ed25519 public key
// (raw, no PEM wrap).
func generateEd25519PubRaw(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return pub
}

// generateEd25519PubPEM returns a PEM-encoded SubjectPublicKeyInfo
// for a fresh Ed25519 key.
func generateEd25519PubPEM(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// --- LoadCrossCloudMaterials top-level path ------------------------

func TestLoadCrossCloudMaterials_DisabledReturnsNil(t *testing.T) {
	cfg := Config{} // CrossCloud.Enabled defaults to false
	materials, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
	if err != nil {
		t.Fatalf("LoadCrossCloudMaterials(disabled): %v", err)
	}
	if materials != nil {
		t.Fatal("LoadCrossCloudMaterials(disabled): want nil bundle")
	}
}

// --- loadVerifierRegistry -----------------------------------------

func TestLoadVerifierRegistry_HappyPath_RawPubkey(t *testing.T) {
	dir := t.TempDir()
	pubRaw := generateEd25519PubRaw(t)
	pubPath := writeFile(t, dir, "attestor.pub", pubRaw)

	registryJSON := `{
		"verifiers": [
			{
				"provider": "simulated",
				"attestor_pubkey_path": "` + pubPath + `",
				"expected_measurement_hex": "` + makeMeasurementHex(0x42) + `"
			}
		]
	}`
	regPath := writeFile(t, dir, "registry.json", []byte(registryJSON))

	registry, err := loadVerifierRegistry(regPath, true)
	if err != nil {
		t.Fatalf("loadVerifierRegistry: %v", err)
	}
	if registry.Len() != 1 {
		t.Errorf("registry.Len() = %d; want 1", registry.Len())
	}
	if !registry.Has(tee.ProviderSimulated) {
		t.Error("registry must hold ProviderSimulated entry")
	}
}

// A simulated destination proves the protocol, not hardware: the
// registry refuses one unless the operator says so in the config.
func TestLoadVerifierRegistry_RefusesSimulatedUnlessAcknowledged(t *testing.T) {
	dir := t.TempDir()
	pubPath := writeFile(t, dir, "attestor.pem", generateEd25519PubPEM(t))
	regPath := writeFile(t, dir, "registry.json", []byte(`{"verifiers":[{"provider":"simulated","attestor_pubkey_path":"`+
		pubPath+`","expected_measurement_hex":"`+makeMeasurementHex(0x42)+`"}]}`))
	_, err := loadVerifierRegistry(regPath, false)
	if err == nil || !strings.Contains(err.Error(), "insecure_simulated_destinations") {
		t.Fatalf("simulated entry without the acknowledgement: err = %v", err)
	}
	// The file is read by the reader the sentinel reads it with; sagvd
	// puts its name before the entry and says what allows one here.
	require.ErrorIs(t, err, tee.ErrSimulatedEntry)
	require.True(t, strings.HasPrefix(err.Error(), "sagvd: verifier_registry[0]: "), err.Error())
	if _, err := loadVerifierRegistry(regPath, true); err != nil {
		t.Fatalf("simulated entry with the acknowledgement: %v", err)
	}
}

func TestLoadVerifierRegistry_HappyPath_PEMPubkey(t *testing.T) {
	dir := t.TempDir()
	pubPEM := generateEd25519PubPEM(t)
	pubPath := writeFile(t, dir, "attestor.pem", pubPEM)

	registryJSON := `{
		"verifiers": [
			{
				"provider": "simulated",
				"attestor_pubkey_path": "` + pubPath + `",
				"expected_measurement_hex": "` + makeMeasurementHex(0x42) + `"
			}
		]
	}`
	regPath := writeFile(t, dir, "registry.json", []byte(registryJSON))

	registry, err := loadVerifierRegistry(regPath, true)
	if err != nil {
		t.Fatalf("loadVerifierRegistry(PEM): %v", err)
	}
	if !registry.Has(tee.ProviderSimulated) {
		t.Error("registry must hold the PEM-keyed simulated entry")
	}
}

// Real SEV-SNP: the Evidence is signed by the chip's VCEK, which must
// chain to the AMD root the operator pins; measurements are 48 bytes.
func TestLoadVerifierRegistry_SEVSNP(t *testing.T) {
	dir := t.TempDir()
	chain := writeFile(t, dir, "amd-chain.pem", genuineAMDChain(t, "Milan"))
	m48 := strings.Repeat("ab", 48)
	entry := func(extra string) string {
		return `{"verifiers":[{"provider":"gcp-sev-snp","expected_measurement_hex":"` + m48 + `"` + extra + `}]}`
	}

	reg, err := loadVerifierRegistry(writeFile(t, dir, "ok.json", []byte(entry(`,"amd_cert_chain_path":"`+chain+`","min_reported_tcb":7`))), true)
	if err != nil {
		t.Fatalf("loadVerifierRegistry(gcp-sev-snp): %v", err)
	}
	if !reg.Has(tee.ProviderGCPSEVSNP) {
		t.Fatal("registry must hold the gcp-sev-snp entry")
	}
	if _, err := loadVerifierRegistry(writeFile(t, dir, "nochain.json", []byte(entry(""))), true); err == nil || !strings.Contains(err.Error(), "amd_cert_chain_path") {
		t.Fatalf("gcp-sev-snp without an AMD chain: err = %v", err)
	}
	if _, err := loadVerifierRegistry(writeFile(t, dir, "badchain.json", []byte(entry(`,"amd_cert_chain_path":"`+filepath.Join(dir, "absent.pem")+`"`))), true); err == nil {
		t.Fatal("gcp-sev-snp with an unreadable AMD chain was accepted")
	}
	// A chain that parses but does not end in an AMD root the binary pins
	// is refused where the registry is loaded (ADR 0024).
	junk := writeFile(t, dir, "junk-chain.pem", []byte("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n"))
	if _, err := loadVerifierRegistry(writeFile(t, dir, "junkchain.json", []byte(entry(`,"amd_cert_chain_path":"`+junk+`"`))), true); err == nil || !strings.Contains(err.Error(), "AMDRootPEM") {
		t.Fatalf("gcp-sev-snp with a chain that is not AMD's was accepted: %v", err)
	}
}

// A Nitro destination (ADR 0036): PCR0 is the expected measurement, the
// registry's nitro section pins PCRs beyond it, and a pin that cannot mean
// anything is refused where the registry loads.
func TestLoadVerifierRegistry_Nitro(t *testing.T) {
	dir := t.TempDir()
	pcr0, pcr1, pcr2 := strings.Repeat("a0", 48), strings.Repeat("a1", 48), strings.Repeat("a2", 48)
	n := 0
	file := func(body string) string {
		n++
		return writeFile(t, dir, fmt.Sprintf("nitro-%d.json", n), []byte(body))
	}
	entry := func(extra string) string {
		return file(`{"verifiers":[{"provider":"aws-nitro","expected_measurement_hex":"` + pcr0 + `"` + extra + `}]}`)
	}

	specs, err := loadVerifierSpecs(entry(`,"nitro":{"pcrs":{"1":"`+pcr1+`","2":"`+pcr2+`"},"max_clock_skew_seconds":120}`), false)
	require.NoError(t, err)
	require.Len(t, specs, 1)
	require.Equal(t, tee.ProviderAWSNitro, specs[0].Provider)
	require.Len(t, specs[0].Spec.AWSNitro.PCRPins, 2)
	require.Equal(t, strings.Repeat("\xa1", 48), string(specs[0].Spec.AWSNitro.PCRPins[1]))
	require.Equal(t, 120*time.Second, specs[0].Spec.AWSNitro.MaxClockSkew)
	reg, err := loadVerifierRegistry(entry(`,"nitro":{"pcrs":{"1":"`+pcr1+`"}}`), false)
	require.NoError(t, err)
	require.True(t, reg.Has(tee.ProviderAWSNitro))
	reg, err = loadVerifierRegistry(entry(""), false)
	require.NoError(t, err, "PCR0 alone is a policy")
	require.True(t, reg.Has(tee.ProviderAWSNitro))

	for name, tc := range map[string]struct {
		path string
		want string
	}{
		"PCR0 of 32 bytes":       {file(`{"verifiers":[{"provider":"aws-nitro","expected_measurement_hex":"` + strings.Repeat("a0", 32) + `"}]}`), "a SHA-384 of 48 bytes (got 32)"},
		"nitro on another kind":  {file(`{"verifiers":[{"provider":"gcp-tdx","expected_measurement_hex":"` + pcr0 + `","nitro":{}}]}`), "nitro applies to aws-nitro only, not gcp-tdx"},
		"a key that is no index": {entry(`,"nitro":{"pcrs":{"pcr1":"` + pcr1 + `"}}`), `nitro.pcrs["pcr1"]: the key is a PCR's index`},
		"not hex":                {entry(`,"nitro":{"pcrs":{"1":"zz"}}`), `nitro.pcrs["1"]: not hex`},
		"a skew past an hour":    {entry(`,"nitro":{"max_clock_skew_seconds":7200}`), "nitro.max_clock_skew_seconds 7200"},
		"an unknown field":       {entry(`,"nitro":{"pcr":{"1":"` + pcr1 + `"}}`), "unknown field"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadVerifierSpecs(tc.path, false)
			require.ErrorContains(t, err, tc.want)
		})
	}
	// What the pins mean is the verifier's to check, when the registry is built.
	for name, tc := range map[string]struct{ extra, want string }{
		"an undefined PCR": {`,"nitro":{"pcrs":{"5":"` + pcr1 + `"}}`, "PCR5 is not one a Nitro attestation document defines"},
		"PCR0 pinned":      {`,"nitro":{"pcrs":{"0":"` + pcr1 + `"}}`, "PCR0 is the measurement itself"},
		"a short pin":      {`,"nitro":{"pcrs":{"8":"` + strings.Repeat("a8", 32) + `"}}`, "the PCR8 pin is 32 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadVerifierRegistry(entry(tc.extra), false)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// Fail closed: a family this build does not have, and auto, which names no
// one family, are refused when the registry loads, not discovered at release
// time.
func TestLoadVerifierRegistry_RefusesFamiliesWithoutAWorkingVerifier(t *testing.T) {
	dir := t.TempDir()
	pubPath := writeFile(t, dir, "attestor.pem", generateEd25519PubPEM(t))
	for provider, want := range map[string]string{
		"azure-sgx":      `unknown provider "azure-sgx"`,
		"intel-sgx-dcap": `unknown provider "intel-sgx-dcap"`,
		"auto":           "no verifier this build can run end to end",
	} {
		reg := `{"verifiers":[{"provider":"` + provider + `","attestor_pubkey_path":"` + pubPath + `","expected_measurement_hex":"` + makeMeasurementHex(0x42) + `"}]}`
		_, err := loadVerifierRegistry(writeFile(t, dir, provider+".json", []byte(reg)), true)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want a refusal that says %q", provider, err, want)
		}
	}
}

func TestLoadVerifierRegistry_MissingFile(t *testing.T) {
	_, err := loadVerifierRegistry("/nonexistent/path/registry.json", true)
	if err == nil {
		t.Fatal("loadVerifierRegistry: want error on missing file")
	}
}

func TestLoadVerifierRegistry_EmptyVerifiersRejected(t *testing.T) {
	dir := t.TempDir()
	regPath := writeFile(t, dir, "registry.json", []byte(`{"verifiers":[]}`))
	_, err := loadVerifierRegistry(regPath, true)
	if err == nil || !strings.Contains(err.Error(), "at least one verifier") {
		t.Fatalf("loadVerifierRegistry(empty): err = %v", err)
	}
}

func TestLoadVerifierRegistry_BadProviderRejected(t *testing.T) {
	dir := t.TempDir()
	pubPath := writeFile(t, dir, "attestor.pub", generateEd25519PubRaw(t))
	registryJSON := `{
		"verifiers": [
			{
				"provider": "vibes-tee",
				"attestor_pubkey_path": "` + pubPath + `",
				"expected_measurement_hex": "` + makeMeasurementHex(0x42) + `"
			}
		]
	}`
	regPath := writeFile(t, dir, "registry.json", []byte(registryJSON))
	_, err := loadVerifierRegistry(regPath, true)
	if err == nil || !strings.Contains(err.Error(), "vibes-tee") {
		t.Fatalf("loadVerifierRegistry(bad provider): err = %v", err)
	}
}

func TestLoadVerifierRegistry_BadHexRejected(t *testing.T) {
	dir := t.TempDir()
	pubPath := writeFile(t, dir, "attestor.pub", generateEd25519PubRaw(t))
	registryJSON := `{
		"verifiers": [
			{
				"provider": "simulated",
				"attestor_pubkey_path": "` + pubPath + `",
				"expected_measurement_hex": "not-hex"
			}
		]
	}`
	regPath := writeFile(t, dir, "registry.json", []byte(registryJSON))
	_, err := loadVerifierRegistry(regPath, true)
	if err == nil {
		t.Fatal("loadVerifierRegistry(bad hex): want error")
	}
}

func TestLoadVerifierRegistry_WrongMeasurementSizeRejected(t *testing.T) {
	dir := t.TempDir()
	pubPath := writeFile(t, dir, "attestor.pub", generateEd25519PubRaw(t))
	registryJSON := `{
		"verifiers": [
			{
				"provider": "simulated",
				"attestor_pubkey_path": "` + pubPath + `",
				"expected_measurement_hex": "1234"
			}
		]
	}`
	regPath := writeFile(t, dir, "registry.json", []byte(registryJSON))
	_, err := loadVerifierRegistry(regPath, true)
	if err == nil || !strings.Contains(err.Error(), "32-, 48- or 64-byte measurement") {
		t.Fatalf("loadVerifierRegistry(short measurement): err = %v", err)
	}
}

func TestLoadVerifierRegistry_UnknownJSONFieldRejected(t *testing.T) {
	dir := t.TempDir()
	pubPath := writeFile(t, dir, "attestor.pub", generateEd25519PubRaw(t))
	registryJSON := `{
		"verifiers": [
			{
				"provider": "simulated",
				"attestor_pubkey_path": "` + pubPath + `",
				"expected_measurement_hex": "` + makeMeasurementHex(0x42) + `",
				"mystery_field": 1
			}
		]
	}`
	regPath := writeFile(t, dir, "registry.json", []byte(registryJSON))
	_, err := loadVerifierRegistry(regPath, true)
	if err == nil || !strings.Contains(err.Error(), "mystery_field") {
		t.Fatalf("loadVerifierRegistry(unknown field): err = %v", err)
	}
}

// --- loadAllowListPolicy -------------------------------------------

func TestLoadAllowListPolicy_HappyPath(t *testing.T) {
	dir := t.TempDir()
	allowJSON := `{
		"version": "xcc-test-v1",
		"allowed": {
			"aws-nitro": ["` + makeMeasurementHex(0x10) + `", "` + makeMeasurementHex(0x11) + `"],
			"gcp-tdx": ["` + makeMeasurementHex(0x20) + `"]
		}
	}`
	path := writeFile(t, dir, "allow.json", []byte(allowJSON))
	policy, err := loadAllowListPolicy("xcc-test-v1", path)
	if err != nil {
		t.Fatalf("loadAllowListPolicy: %v", err)
	}
	if policy.PolicyVersion() != "xcc-test-v1" {
		t.Errorf("PolicyVersion = %q; want xcc-test-v1", policy.PolicyVersion())
	}
}

func TestLoadAllowListPolicy_VersionMismatchRejected(t *testing.T) {
	dir := t.TempDir()
	allowJSON := `{
		"version": "xcc-test-OLD",
		"allowed": {"aws-nitro": ["` + makeMeasurementHex(0x10) + `"]}
	}`
	path := writeFile(t, dir, "allow.json", []byte(allowJSON))
	_, err := loadAllowListPolicy("xcc-test-NEW", path)
	if err == nil || !strings.Contains(err.Error(), "operator drift") {
		t.Fatalf("loadAllowListPolicy(version mismatch): err = %v", err)
	}
}

func TestLoadAllowListPolicy_BadHexRejected(t *testing.T) {
	dir := t.TempDir()
	allowJSON := `{
		"version": "v1",
		"allowed": {"aws-nitro": ["not-hex"]}
	}`
	path := writeFile(t, dir, "allow.json", []byte(allowJSON))
	_, err := loadAllowListPolicy("v1", path)
	if err == nil {
		t.Fatal("loadAllowListPolicy(bad hex): want error")
	}
}

func TestLoadAllowListPolicy_WrongMeasurementSizeRejected(t *testing.T) {
	dir := t.TempDir()
	allowJSON := `{
		"version": "v1",
		"allowed": {"aws-nitro": ["1234"]}
	}`
	path := writeFile(t, dir, "allow.json", []byte(allowJSON))
	_, err := loadAllowListPolicy("v1", path)
	if err == nil || !strings.Contains(err.Error(), "32-, 48- or 64-byte measurement") {
		t.Fatalf("loadAllowListPolicy(short measurement): err = %v", err)
	}
}

// A real SEV-SNP or Nitro measurement is 48 bytes and must be pinned
// whole, not rejected or truncated.
func TestLoadAllowListPolicy_AcceptsHardwareMeasurement(t *testing.T) {
	dir := t.TempDir()
	m48 := strings.Repeat("ab", 48)
	path := writeFile(t, dir, "allow.json", []byte(`{"version":"v1","allowed":{"gcp-sev-snp":["`+m48+`"]}}`))
	p, err := loadAllowListPolicy("v1", path)
	if err != nil {
		t.Fatalf("loadAllowListPolicy(48-byte measurement): %v", err)
	}
	m, _ := hex.DecodeString(m48)
	v, err := p.AuthorizeKeyRelease(tee.ProviderGCPSEVSNP, m, "dec-1", []ids.KeyID{"k1"})
	if err != nil || !v.Authorized {
		t.Fatalf("48-byte measurement not authorized: %+v, %v", v, err)
	}
}

func TestLoadAllowListPolicy_BadProviderRejected(t *testing.T) {
	dir := t.TempDir()
	allowJSON := `{
		"version": "v1",
		"allowed": {"vibes-tee": ["` + makeMeasurementHex(0x10) + `"]}
	}`
	path := writeFile(t, dir, "allow.json", []byte(allowJSON))
	_, err := loadAllowListPolicy("v1", path)
	if err == nil || !strings.Contains(err.Error(), "vibes-tee") {
		t.Fatalf("loadAllowListPolicy(bad provider): err = %v", err)
	}
}

// --- buildHTTPTransport -------------------------------------------

func TestBuildHTTPTransport_NoTLS(t *testing.T) {
	cfg := CrossCloudConfig{
		Enabled:               true,
		TransportBearerToken:  "secret",
		RequestTimeoutSeconds: 15,
	}
	tx, err := buildHTTPTransport(TEEConfig{}, cfg)
	if err != nil {
		t.Fatalf("buildHTTPTransport: %v", err)
	}
	if tx == nil {
		t.Fatal("buildHTTPTransport returned nil transport")
	}
}

// --- LoadCrossCloudMaterials end-to-end happy path ----------------

func TestLoadCrossCloudMaterials_HappyPath(t *testing.T) {
	dir := t.TempDir()
	pubPath := writeFile(t, dir, "attestor.pub", generateEd25519PubRaw(t))

	measHex := makeMeasurementHex(0x55)
	registryJSON := `{
		"verifiers": [
			{
				"provider": "simulated",
				"attestor_pubkey_path": "` + pubPath + `",
				"expected_measurement_hex": "` + measHex + `"
			}
		]
	}`
	regPath := writeFile(t, dir, "registry.json", []byte(registryJSON))

	allowJSON := `{
		"version": "xcc-2026-05-09",
		"allowed": {"simulated": ["` + measHex + `"]}
	}`
	allowPath := writeFile(t, dir, "allow.json", []byte(allowJSON))

	cfg := Config{
		CrossCloud: CrossCloudConfig{
			Enabled:               true,
			PolicyVersion:         "xcc-2026-05-09",
			PolicyAllowListPath:   allowPath,
			VerifierRegistryPath:  regPath,
			RequestTimeoutSeconds: 30,
			// The test destinations are simulated.
			InsecureSimulatedDestinations: true,
		},
	}
	withAuditLog(t, dir, &cfg)
	materials, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
	if err != nil {
		t.Fatalf("LoadCrossCloudMaterials: %v", err)
	}
	if materials == nil {
		t.Fatal("LoadCrossCloudMaterials returned nil bundle (Enabled=true)")
	}
	defer func() { _ = materials.Close() }()
	if materials.VerifierRegistry == nil || materials.Policy == nil || materials.Transport == nil {
		t.Fatal("LoadCrossCloudMaterials: every field must be populated")
	}
	if !materials.VerifierRegistry.Has(tee.ProviderSimulated) {
		t.Error("registry must hold ProviderSimulated")
	}
	if materials.Policy.PolicyVersion() != "xcc-2026-05-09;revocation=1" {
		t.Errorf("policy version = %q; want the allow-list version and the stop-list serial", materials.Policy.PolicyVersion())
	}
}

// withAuditLog provisions the release controls cross-cloud release needs,
// as `keygen` does: a fresh durable audit log with its signing seed, and
// an operator key with a signed stop list (serial 1, nothing stopped).
// It returns the operator key so tests can issue further lists.
func withAuditLog(t *testing.T, dir string, cfg *Config) *crypto.SigningKey {
	t.Helper()
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	cfg.Keys.AuditSigning = SigningKeyConfig{KeyID: "xcc-audit-test", SeedPath: writeFile(t, dir, "audit_signing_seed", seed)}
	cfg.CrossCloud.AuditLogPath = filepath.Join(dir, "xcc-audit.db")

	opPriv, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CrossCloud.OperatorStop = OperatorStopConfig{
		KeyID:         "operator-test",
		PublicKeyPath: writeFile(t, dir, "operator.pub", opPriv.Public().Bytes),
		ListPath:      filepath.Join(dir, "stop.json"),
	}
	writeStopList(t, cfg.CrossCloud.OperatorStop.ListPath, opPriv, revocation.List{Serial: 1})
	return opPriv
}

func writeStopList(t *testing.T, path string, priv *crypto.SigningKey, l revocation.List) {
	t.Helper()
	l.IssuedAt = time.Date(2026, 9, 14, 21, 0, 0, 0, time.UTC)
	l.SigningKeyID = "operator-test"
	signed, err := revocation.Sign(l, priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// simulatedCrossCloudConfig is a minimal enabled cross-cloud config in dir.
func simulatedCrossCloudConfig(t *testing.T, dir string) Config {
	t.Helper()
	pubPath := writeFile(t, dir, "attestor.pub", generateEd25519PubRaw(t))
	meas := makeMeasurementHex(0x55)
	reg := writeFile(t, dir, "registry.json", []byte(`{"verifiers":[{"provider":"simulated","attestor_pubkey_path":"`+pubPath+`","expected_measurement_hex":"`+meas+`"}]}`))
	allow := writeFile(t, dir, "allow.json", []byte(`{"version":"v1","allowed":{"simulated":["`+meas+`"]}}`))
	cfg := Config{CrossCloud: CrossCloudConfig{Enabled: true, PolicyVersion: "v1", PolicyAllowListPath: allow, VerifierRegistryPath: reg, InsecureSimulatedDestinations: true}}
	withAuditLog(t, dir, &cfg)
	return cfg
}

// A command that releases keys with the configuration of a server whose
// console keeps its stop list takes a list by the names that the console
// takes it by: the one that servers share, and the server's own. Any other
// command takes it by the configured key ID alone, and that may be the
// server's own name.
func TestLoadCrossCloudMaterials_BesideAConsole(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	cfg := simulatedCrossCloudConfig(t, t.TempDir())
	cfg.CrossCloud.OperatorStop, cfg.OperatorStop, cfg.Console = f.stop, f.stop, f.cfg.Console
	opens := func(cfg Config) (uint64, error) {
		m, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
		if err != nil {
			return 0, err
		}
		return m.StopSerial, m.Close()
	}
	for serial, name := range []string{console.StopKeyID, f.own()} {
		owner.puts(t, owner.signStopAs(t, name, revocation.List{Serial: uint64(serial) + 1}))
		went, err := opens(cfg)
		require.NoError(t, err, name)
		require.EqualValues(t, serial+1, went)
	}

	for name, other := range map[string]func(c *Config){
		"with no console":                  func(c *Config) { c.Console = ConsoleConfig{} },
		"whose console is shut":            func(c *Config) { c.Console.ListenAddress = "" },
		"whose console has another list":   func(c *Config) { c.OperatorStop.ListPath += ".another" },
		"whose console has another name":   func(c *Config) { c.OperatorStop.KeyID = "another" },
		"a custodian's, with one of these": func(c *Config) { c.CrossCloud.Custody.KeysDir = t.TempDir() },
	} {
		c := cfg
		other(&c)
		_, err := opens(c)
		require.ErrorContains(t, err, "list is signed by", name)
		c.CrossCloud.OperatorStop.KeyID = f.own()
		went, err := opens(c)
		require.NoError(t, err, name)
		require.EqualValues(t, 2, went, name)
	}

	// The name is of the certificate that is this server's by its key: by any
	// other, and by none, nothing is released.
	cert, key := filepath.Join(f.dir, consoleCertFile), filepath.Join(f.dir, consoleKeyFile)
	others := newConsoleFixture(t)
	for _, tc := range []struct {
		path string
		put  func(path string) error
		why  string
	}{
		{cert, func(p string) error { return os.WriteFile(p, []byte("no certificate"), 0o644) }, "failed to find any PEM data in certificate input"},
		{cert, func(p string) error {
			theirs, err := os.ReadFile(filepath.Join(others.dir, consoleCertFile))
			require.NoError(t, err)
			return os.WriteFile(p, theirs, 0o644)
		}, "private key does not match public key"},
		{cert, func(p string) error { return nil }, "no such file"},
		{cert, func(p string) error { return os.Mkdir(p, 0o700) }, "is a directory"},
		{key, func(p string) error { return nil }, consoleKeyName},
	} {
		was, err := os.ReadFile(tc.path)
		require.NoError(t, err)
		require.NoError(t, os.Remove(tc.path))
		require.NoError(t, tc.put(tc.path))
		_, err = opens(cfg)
		require.ErrorContains(t, err, "this server's stop lists are named by the certificate of its console")
		require.ErrorContains(t, err, tc.why)
		require.NoError(t, os.RemoveAll(tc.path))
		require.NoError(t, os.WriteFile(tc.path, was, 0o600))
		_, err = opens(cfg)
		require.NoError(t, err)
	}
}

// besideConsole is `sagvd crosscloud-restore` run with the configuration of a
// server that has a console: it goes by the stop that a person sets there.
type besideConsole struct {
	*consoleFixture
	owner *consolePerson
	x     *crossCloudFixture
	args  []string
}

func newBesideConsole(t *testing.T) *besideConsole {
	t.Helper()
	b := &besideConsole{consoleFixture: newConsoleFixture(t), x: newCrossCloudFixture(t)}
	b.owner = b.join(t, "Olena", console.RoleOwner)
	cfg := b.x.cfg
	cfg.OperatorStop, cfg.CrossCloud.OperatorStop, cfg.Console, cfg.Audit.LogPath = b.stop, b.stop, b.cfg.Console, b.fx.log.Audit.LogPath
	kid, key, _ := sealedGenomeKey(t, b.x.dir)
	b.args = []string{"-config", b.x.write(t, "beside.json", cfg), "-decision-id", "dec-1", "-destination-kind", "simulated",
		"-destination-endpoint", b.x.dest.srv.URL, "-key-file", kid + ":" + key}
	return b
}

// asked runs the command, and gives how many keys have left the server by
// then.
func (b *besideConsole) asked(t *testing.T) (keys int, err error) {
	t.Helper()
	captureStdout(t, func() { err = runCrossCloudRestoreCmd(b.args) })
	return len(b.x.dest.deliveries()), err
}

// What is on the log of a release command is a stop to it as to the daemon
// beside it: whoever writes files on that server, and signs nothing with its
// holder's key, lifts it for neither. Not with a key and a list of their own
// under the server's own name; not with a list that the holder signed for
// other hosts, whether the certificate that names this server's lists is taken
// away or is another server's.
func TestCrossCloudRestoreCmd_NobodyLiftsTheStopBesideAConsole(t *testing.T) {
	put := func(t *testing.T, path string, raw []byte) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, raw, 0o644))
	}
	for name, tc := range map[string]struct {
		does func(t *testing.T, b *besideConsole)
		why  string
	}{
		"a stranger's key and list": {func(t *testing.T, b *besideConsole) {
			stranger := b.person(t)
			put(t, b.stop.PublicKeyPath, stranger.keyFile(t))
			put(t, b.stop.ListPath, stranger.signStopAs(t, b.own(), revocation.List{Serial: 9}))
		}, "this is not the key that signs the lists under"},
		"the holder's list for other hosts, and no certificate": {func(t *testing.T, b *besideConsole) {
			put(t, b.stop.ListPath, b.owner.signStopAs(t, console.StopKeyID, revocation.List{Serial: 9}))
			require.NoError(t, os.Remove(filepath.Join(b.dir, consoleCertFile)))
		}, "this server's stop lists are named by the certificate of its console"},
		"the holder's list for another server, and its certificate": {func(t *testing.T, b *besideConsole) {
			other := newConsoleFixture(t)
			put(t, b.stop.ListPath, b.owner.signStopAs(t, other.own(), revocation.List{Serial: 9}))
			cert, err := os.ReadFile(filepath.Join(other.dir, consoleCertFile))
			require.NoError(t, err)
			put(t, filepath.Join(b.dir, consoleCertFile), cert)
		}, "private key does not match public key"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBesideConsole(t)
			b.owner.puts(t, b.owner.signStopAs(t, b.own(), revocation.List{Serial: 8, StopAll: true, Reason: "incident"}))
			keys, err := b.asked(t)
			require.ErrorContains(t, err, "incident")
			require.Zero(t, keys)

			tc.does(t, b)
			require.Error(t, b.srv.mayGo(chip{}), "the daemon goes by the stop")
			for range 2 {
				keys, err = b.asked(t)
				require.ErrorContains(t, err, tc.why)
				require.Zero(t, keys)
			}
		})
	}

	// The holder lifts it for both.
	b := newBesideConsole(t)
	b.owner.puts(t, b.owner.signStopAs(t, b.own(), revocation.List{Serial: 8, StopAll: true, Reason: "incident"}))
	_, err := b.asked(t)
	require.ErrorContains(t, err, "incident")
	b.owner.puts(t, b.owner.signStopAs(t, b.own(), revocation.List{Serial: 9}))
	keys, err := b.asked(t)
	require.NoError(t, err)
	require.Equal(t, 1, keys)
}

// The audit log is one chain across runs: a second crosscloud-restore
// sees the first one's events, continues their numbering, and extends
// the same verified chain.
func TestLoadCrossCloudMaterials_AuditLogSpansRuns(t *testing.T) {
	cfg := simulatedCrossCloudConfig(t, t.TempDir())
	emit := func(m *crossCloudMaterials) ids.AuditEventID {
		id, err := m.AuditEmitter.Emit(audit_event.KindCrossCloudHandshakeInitiated, []byte(`{}`), "", "", "req-1")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	first, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
	if err != nil {
		t.Fatal(err)
	}
	emit(first)
	emit(first)
	tip := first.AuditChain.Tip()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
	if err != nil {
		t.Fatalf("reopening a verified log: %v", err)
	}
	defer func() { _ = second.Close() }()
	if second.AuditChain.Len() != 2 || string(second.AuditChain.Tip()) != string(tip) {
		t.Fatalf("second run sees %d events; want the first run's 2 with the same tip", second.AuditChain.Len())
	}
	if id := emit(second); id != "xcc-evt-0000000000000003" {
		t.Fatalf("event ID %q does not continue the log", id)
	}
}

// A log signed under a different audit key does not verify, and a log
// that does not verify stops every release.
func TestLoadCrossCloudMaterials_RefusesLogItCannotVerify(t *testing.T) {
	dir := t.TempDir()
	cfg := simulatedCrossCloudConfig(t, dir)
	m, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AuditEmitter.Emit(audit_event.KindCrossCloudHandshakeInitiated, []byte(`{}`), "", "", "req-1"); err != nil {
		t.Fatal(err)
	}
	_ = m.Close()

	other := make([]byte, 32)
	if _, err := rand.Read(other); err != nil {
		t.Fatal(err)
	}
	cfg.Keys.AuditSigning.SeedPath = writeFile(t, dir, "other_seed", other)
	if m, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock()); err == nil {
		_ = m.Close()
		t.Fatal("a log signed under another audit key was accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("unexpected refusal: %v", err)
	}
}

// The operator's list gates every release: a stop refuses a destination
// the allow-list would admit.
func TestLoadCrossCloudMaterials_OperatorStopGatesReleases(t *testing.T) {
	dir := t.TempDir()
	cfg := simulatedCrossCloudConfig(t, dir)
	opPriv := withAuditLog(t, dir, &cfg)
	writeStopList(t, cfg.CrossCloud.OperatorStop.ListPath, opPriv, revocation.List{Serial: 2, StopAll: true, Reason: "drill"})

	m, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	meas, _ := hex.DecodeString(makeMeasurementHex(0x55))
	v, err := m.Policy.AuthorizeKeyRelease(tee.ProviderSimulated, meas, "dec-1", []ids.KeyID{"k"})
	if err != nil || v.Authorized || !strings.Contains(v.Reason, "operator stop in force") {
		t.Fatalf("verdict under a stop: %+v, %v", v, err)
	}
	if m.StopSerial != 2 {
		t.Fatalf("StopSerial = %d", m.StopSerial)
	}
}

// Without a valid list nothing is released: missing, edited, or signed by
// another key are all refused at load.
func TestLoadCrossCloudMaterials_RequiresAValidStopList(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, cfg *Config){
		"missing": func(t *testing.T, cfg *Config) { _ = os.Remove(cfg.CrossCloud.OperatorStop.ListPath) },
		"edited": func(t *testing.T, cfg *Config) {
			raw, _ := os.ReadFile(cfg.CrossCloud.OperatorStop.ListPath)
			_ = os.WriteFile(cfg.CrossCloud.OperatorStop.ListPath, []byte(strings.Replace(string(raw), `"serial":1`, `"serial":9`, 1)), 0o644)
		},
		"other signer": func(t *testing.T, cfg *Config) { cfg.CrossCloud.OperatorStop.KeyID = "someone-else" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := simulatedCrossCloudConfig(t, t.TempDir())
			spoil(t, &cfg)
			if m, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock()); err == nil {
				_ = m.Close()
				t.Fatal("loaded without a valid operator stop list")
			}
		})
	}
}

// Once a decision has been recorded under a list, an older list cannot
// be put back.
func TestLoadCrossCloudMaterials_RefusesStopListRollback(t *testing.T) {
	dir := t.TempDir()
	cfg := simulatedCrossCloudConfig(t, dir)
	opPriv := withAuditLog(t, dir, &cfg)
	writeStopList(t, cfg.CrossCloud.OperatorStop.ListPath, opPriv, revocation.List{Serial: 5})

	m, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]string{"policy_version": m.Policy.PolicyVersion()})
	if _, err := m.AuditEmitter.Emit(audit_event.KindKeyReleaseDenied, payload, "", "", "req-1"); err != nil {
		t.Fatal(err)
	}
	_ = m.Close()

	writeStopList(t, cfg.CrossCloud.OperatorStop.ListPath, opPriv, revocation.List{Serial: 4})
	if m, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock()); err == nil {
		_ = m.Close()
		t.Fatal("an older stop list was accepted after a newer one had been applied")
	} else if !strings.Contains(err.Error(), "rollback refused") {
		t.Fatalf("unexpected refusal: %v", err)
	}
}

func TestLoadVerifierSpecs_AzureCGPU(t *testing.T) {
	chain, err := os.ReadFile("../../test/captures/azure-cgpu/20260916T133506Z/cert-chain.pem")
	require.NoError(t, err)
	dir := t.TempDir()
	chainPath := filepath.Join(dir, "genoa.pem")
	require.NoError(t, os.WriteFile(chainPath, chain, 0o600))
	meas := strings.Repeat("ab", 48)
	write := func(entry string) string {
		p := filepath.Join(dir, "verifiers.json")
		require.NoError(t, os.WriteFile(p, []byte(`{"verifiers":[`+entry+`]}`), 0o600))
		return p
	}
	specs, err := loadVerifierSpecs(write(`{"provider":"azure-cgpu","expected_measurement_hex":"`+meas+`","amd_cert_chain_path":"`+chainPath+`",
		"vcek_cache_dir":"`+dir+`","nras_cache_dir":"`+dir+`","gpu_policy":{"hw_models":["GH100"]},"pcr_digests":["`+strings.Repeat("00", 32)+`"]}`), false)
	require.NoError(t, err)
	require.Len(t, specs, 1)
	require.Equal(t, tee.ProviderAzureCGPU, specs[0].Provider)
	require.Equal(t, []string{"GH100"}, specs[0].Spec.AzureCGPU.GPU.AcceptableHWModels)
	require.Len(t, specs[0].Spec.AzureCGPU.AcceptablePCRDigests, 1)
	require.NotEmpty(t, specs[0].Spec.AzureCGPU.AMDRootPEM)
	v, err := tee.BuildVerifier(specs[0].Spec)
	require.NoError(t, err)
	require.NotNil(t, v)

	_, err = loadVerifierSpecs(write(`{"provider":"azure-cgpu","expected_measurement_hex":"`+meas+`"}`), false)
	require.ErrorContains(t, err, "amd_cert_chain_path")
	_, err = loadVerifierSpecs(write(`{"provider":"azure-cgpu","expected_measurement_hex":"`+meas+`","amd_cert_chain_path":"`+chainPath+`","pcr_digests":["zz"]}`), false)
	require.ErrorContains(t, err, "pcr_digests")
}
