// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
)

// RegistryFile is the JSON an operator writes for a verifier registry: an
// entry for each kind of TEE whose reports are to be verified. A release
// authority names the file in crosscloud.verifier_registry_path; a
// custodian verifies the standby, the primary and the other custodians'
// words with it (ADR 0042); and the primary's sentinel is given the same
// file to verify the custodians' words (acpctl sentinel watch
// --custodian-verifiers), so that who deals a share and who holds one hold
// a word to the same anchors, floors and boots.
type RegistryFile struct {
	Verifiers []RegistryEntry `json:"verifiers"`
}

// RegistryEntry is one entry of a RegistryFile.
type RegistryEntry struct {
	Provider               string `json:"provider"`
	ExpectedMeasurementHex string `json:"expected_measurement_hex"`

	// AttestorPubKeyPath is the simulated backend's attestation key
	// (raw 32 bytes or PEM, as `acp-bootstrap identity` prints it).
	AttestorPubKeyPath string `json:"attestor_pubkey_path,omitempty"`

	// SEV-SNP (provider "gcp-sev-snp"): the AMD ASK+ARK certificate
	// chain the VCEK must chain to (PEM, as AMD KDS serves it at
	// /vcek/v1/<product>/cert_chain; `acpctl tee fetch-amd-chain`), or the
	// chains of every product line the destinations' chips are of, whose
	// roots must be ones the binary pins (ADR 0024); an optional KDS mirror;
	// and the minimum REPORTED_TCB to accept.
	AMDCertChainPath string `json:"amd_cert_chain_path,omitempty"`
	AMDKDSURL        string `json:"amd_kds_url,omitempty"`
	MinReportedTCB   uint64 `json:"min_reported_tcb,omitempty"`
	// SEVSNP holds the destination's report to the attack record (ADR 0033).
	SEVSNP *SEVSNPPolicyConfig `json:"sev_snp,omitempty"`
	// VCEKCacheDir keeps the VCEK certificates reports have verified under
	// between runs, so each chip's is asked of AMD KDS once (KDS rate-limits).
	VCEKCacheDir string `json:"vcek_cache_dir,omitempty"`
	// CSPIDs (provider "aws-sev-snp") are the providers whose VLEK may sign
	// the destination's report, as the VLEK's CSP_ID spells them; empty
	// accepts any VLEK that chains to AMD's root. amd_cert_chain_path is
	// then the ASVK+ARK chain (ADR 0038).
	CSPIDs []string `json:"csp_ids,omitempty"`

	// TDX (provider "gcp-tdx"): the Intel PCS base URL (a mirror, a
	// PCCS), the directory the TCB info and QE identity documents are
	// kept in between runs, and the Intel TCB statuses accepted (default
	// UpToDate only).
	PCSURL                string   `json:"pcs_url,omitempty"`
	PCSCacheDir           string   `json:"pcs_cache_dir,omitempty"`
	AcceptableTCBStatuses []string `json:"acceptable_tcb_statuses,omitempty"`
	// NRASJWKSURL, NRASCacheDir and GPUPolicy configure an azure-cgpu
	// verifier, with the AMD fields above. PCRDigests are the boots an
	// azure-cgpu, azure-sev-snp or gcp-sev-snp-vtpm destination may run,
	// required for each (ADR 0037).
	NRASJWKSURL  string           `json:"nras_jwks_url,omitempty"`
	NRASCacheDir string           `json:"nras_cache_dir,omitempty"`
	GPUPolicy    *GPUPolicyConfig `json:"gpu_policy,omitempty"`
	PCRDigests   []string         `json:"pcr_digests,omitempty"`

	// gcp-sev-snp-vtpm (ADR 0037), with the AMD fields above: the boots the
	// destination may run, required (pcr_digests); the selection its quote
	// covers (default PCRs 0 to 9); the Compute Engine projects it may be an
	// instance of; roots added to Google's pinned EK/AK root.
	PCRSelection     string   `json:"pcr_selection,omitempty"`
	GCEProjectIDs    []string `json:"gce_project_ids,omitempty"`
	GCEEKAKRootsPath string   `json:"gce_ek_ak_roots_path,omitempty"`

	// Nitro (provider "aws-nitro", ADR 0036): expected_measurement_hex is
	// the image's PCR0; this pins PCRs beyond it and bounds the document's
	// timestamp. The AWS Nitro Enclaves root is the binary's own.
	Nitro *AWSNitroPolicyConfig `json:"nitro,omitempty"`
}

// ErrSimulatedEntry is why LoadRegistrySpecs refuses a file that has a
// simulated entry it was not allowed: the caller says, in its own words,
// what allows one.
var ErrSimulatedEntry = errors.New("a simulated TEE has no hardware isolation, and its entry is not allowed here")

// LoadRegistrySpecs reads the registry file at path into the specs a
// Registry is built from (NewRegistry): the anchors of each TEE kind — the
// AMD chain, the KDS mirror, the VCEK cache, the boots it may run; a
// simulated attestor's key — which a failover executor, a custodian and a
// sentinel also borrow to verify a pinned TEE of the same kind (Anchors).
// A simulated entry is read only with allowSimulated; without it the file
// is refused with ErrSimulatedEntry. A field the schema does not know is
// refused, and so are one the entry's kind does not read — a policy written
// down and held by nobody — and a second entry of a kind, which would leave
// it to the order of the file whose policy holds. The errors name the entry
// and say nothing of who asked: the caller puts its own name before them.
func LoadRegistrySpecs(path string, allowSimulated bool) ([]RegistrySpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read verifier_registry_path %q: %w", path, err)
	}
	var file RegistryFile
	if err := safejson.Strict(raw, &file); err != nil {
		return nil, fmt.Errorf("decode verifier_registry_path %q: %w", path, err)
	}
	if len(file.Verifiers) == 0 {
		return nil, fmt.Errorf("verifier_registry_path %q: at least one verifier entry required", path)
	}
	specs := make([]RegistrySpec, 0, len(file.Verifiers))
	first := map[Provider]int{}
	for i, e := range file.Verifiers {
		provider, err := ParseProvider(e.Provider)
		if err != nil {
			return nil, fmt.Errorf("verifier_registry[%d].provider %q invalid: %w", i, e.Provider, err)
		}
		if was, second := first[provider]; second {
			return nil, fmt.Errorf("verifier_registry[%d]: a second entry for %s, beside verifier_registry[%d]: one entry speaks for a kind of TEE", i, provider, was)
		}
		first[provider] = i
		measurementBytes, err := hex.DecodeString(e.ExpectedMeasurementHex)
		if err != nil {
			return nil, fmt.Errorf("verifier_registry[%d].expected_measurement_hex: %w", i, err)
		}
		measurement, err := MeasurementFromBytes(measurementBytes)
		if err != nil {
			return nil, fmt.Errorf("verifier_registry[%d].expected_measurement_hex must be a 32-, 48- or 64-byte measurement: %w", i, err)
		}
		snpPol, err := e.SEVSNP.Policy()
		if err != nil {
			return nil, fmt.Errorf("verifier_registry[%d].%w", i, err)
		}
		spec := VerifierSpec{Provider: provider, ExpectedMeasurement: measurement}
		switch provider {
		case ProviderSimulated:
			if !allowSimulated {
				return nil, fmt.Errorf("verifier_registry[%d]: %w", i, ErrSimulatedEntry)
			}
			pub, err := LoadAttestorPubKey(e.AttestorPubKeyPath)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].attestor_pubkey_path %q: %w", i, e.AttestorPubKeyPath, err)
			}
			spec.AttestorPubKey = pub
		case ProviderGCPSEVSNP:
			if e.AMDCertChainPath == "" {
				return nil, fmt.Errorf("verifier_registry[%d]: gcp-sev-snp requires amd_cert_chain_path (the AMD ASK+ARK chain the VCEK must chain to)", i)
			}
			chain, err := os.ReadFile(e.AMDCertChainPath)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].amd_cert_chain_path: %w", i, err)
			}
			spec.GCPSEV = GCPSEVVerifierConfig{
				AMDRootPEM:     chain,
				AMDKDSURL:      e.AMDKDSURL,
				MinReportedTCB: e.MinReportedTCB, SEVSNP: snpPol,
				VCEKCacheDir: e.VCEKCacheDir,
			}
		case ProviderAWSSEVSNP:
			if e.AMDCertChainPath == "" {
				return nil, fmt.Errorf("verifier_registry[%d]: aws-sev-snp requires amd_cert_chain_path (the AMD ASVK+ARK chain a VLEK must chain to: acpctl tee fetch-amd-chain --signer vlek)", i)
			}
			chain, err := os.ReadFile(e.AMDCertChainPath)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].amd_cert_chain_path: %w", i, err)
			}
			spec.AWSSEVSNP = AWSSEVSNPVerifierConfig{SEV: GCPSEVVerifierConfig{AMDRootPEM: chain, MinReportedTCB: e.MinReportedTCB, SEVSNP: snpPol}, CSPIDs: e.CSPIDs}
		case ProviderGCPSEVSNPVTPM:
			if e.AMDCertChainPath == "" {
				return nil, fmt.Errorf("verifier_registry[%d]: gcp-sev-snp-vtpm requires amd_cert_chain_path (the AMD ASK+ARK chain the VCEK must chain to)", i)
			}
			if len(e.PCRDigests) == 0 {
				return nil, fmt.Errorf("verifier_registry[%d]: gcp-sev-snp-vtpm requires pcr_digests, the boots the destination may run: its launch measurement is Google's firmware and says nothing of the kernel (ADR 0037)", i)
			}
			chain, err := os.ReadFile(e.AMDCertChainPath)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].amd_cert_chain_path: %w", i, err)
			}
			digests, err := PCRDigests(e.PCRDigests)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].%w", i, err)
			}
			var roots []byte
			if e.GCEEKAKRootsPath != "" {
				if roots, err = os.ReadFile(e.GCEEKAKRootsPath); err != nil {
					return nil, fmt.Errorf("verifier_registry[%d].gce_ek_ak_roots_path: %w", i, err)
				}
			}
			spec.GCPSEVVTPM = GCPSEVVTPMVerifierConfig{
				SEV:                  GCPSEVVerifierConfig{AMDRootPEM: chain, AMDKDSURL: e.AMDKDSURL, MinReportedTCB: e.MinReportedTCB, SEVSNP: snpPol, VCEKCacheDir: e.VCEKCacheDir},
				PCRs:                 e.PCRSelection,
				AcceptablePCRDigests: digests,
				ProjectIDs:           e.GCEProjectIDs,
				ExtraRootsPEM:        roots,
			}
		case ProviderGCPTDX:
			spec.GCPTDX = GCPTDXVerifierConfig{PCSURL: e.PCSURL, PCSCacheDir: e.PCSCacheDir, AcceptableTCBStatuses: e.AcceptableTCBStatuses}
		case ProviderAzureSEVSNP:
			if e.AMDCertChainPath == "" {
				return nil, fmt.Errorf("verifier_registry[%d]: azure-sev-snp requires amd_cert_chain_path (the AMD ASK+ARK chain of the chip's product line; Azure chooses it, Milan or Genoa, so both: acpctl tee fetch-amd-chain --product milan,genoa)", i)
			}
			chain, err := os.ReadFile(e.AMDCertChainPath)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].amd_cert_chain_path: %w", i, err)
			}
			if len(e.PCRDigests) == 0 {
				return nil, fmt.Errorf("verifier_registry[%d]: azure-sev-snp requires pcr_digests, the boots the destination may run: its launch measurement is Azure's paravisor and firmware and says nothing of the OS (ADR 0037)", i)
			}
			digests, err := PCRDigests(e.PCRDigests)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].%w", i, err)
			}
			spec.AzureSEVSNP = AzureSEVSNPVerifierConfig{AMDRootPEM: chain, AMDKDSURL: e.AMDKDSURL, VCEKCacheDir: e.VCEKCacheDir, MinReportedTCB: e.MinReportedTCB, SEVSNP: snpPol, AcceptablePCRDigests: digests}
		case ProviderAzureCGPU:
			if e.AMDCertChainPath == "" {
				return nil, fmt.Errorf("verifier_registry[%d]: azure-cgpu requires amd_cert_chain_path (the AMD ASK+ARK chain of the chip's product, Genoa for NCC H100 v5)", i)
			}
			chain, err := os.ReadFile(e.AMDCertChainPath)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].amd_cert_chain_path: %w", i, err)
			}
			if len(e.PCRDigests) == 0 {
				return nil, fmt.Errorf("verifier_registry[%d]: azure-cgpu requires pcr_digests, the boots the destination may run, OS and driver: its launch measurement is Azure's paravisor and firmware and says nothing of the OS (ADR 0037)", i)
			}
			digests, err := PCRDigests(e.PCRDigests)
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].%w", i, err)
			}
			spec.AzureCGPU = AzureCGPUVerifierConfig{AMDRootPEM: chain, AMDKDSURL: e.AMDKDSURL, VCEKCacheDir: e.VCEKCacheDir, MinReportedTCB: e.MinReportedTCB, SEVSNP: snpPol,
				NRASJWKSURL: e.NRASJWKSURL, NRASCacheDir: e.NRASCacheDir, GPU: e.GPUPolicy.Policy(), AcceptablePCRDigests: digests}
			if err := e.GPUPolicy.Validate(); err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].%w", i, err)
			}
			if err := e.GPUPolicy.Apply(&spec.AzureCGPU); err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].%w", i, err)
			}
		case ProviderAWSNitro:
			if len(measurementBytes) != 48 {
				return nil, fmt.Errorf("verifier_registry[%d]: aws-nitro's expected_measurement_hex is the image's PCR0, a SHA-384 of 48 bytes (got %d)", i, len(measurementBytes))
			}
			nitro, err := e.Nitro.VerifierConfig()
			if err != nil {
				return nil, fmt.Errorf("verifier_registry[%d].%w", i, err)
			}
			spec.AWSNitro = nitro
		default:
			// Only "auto" comes here: a daemon resolves it for its own
			// host, and it names no peer. A family without a case above
			// would be refused as well, not trusted.
			return nil, fmt.Errorf("verifier_registry[%d].provider %q: no verifier this build can run end to end (supported: simulated, gcp-sev-snp, gcp-sev-snp-vtpm, gcp-tdx, azure-cgpu, azure-sev-snp, aws-sev-snp, aws-nitro)", i, provider)
		}
		if err := ReadBy(provider, e.settings()); err != nil {
			return nil, fmt.Errorf("verifier_registry[%d].%w", i, err)
		}
		specs = append(specs, RegistrySpec{Provider: provider, Spec: spec})
	}
	return specs, nil
}

// settings are the fields of e that say what its verifier holds a peer to.
func (e RegistryEntry) settings() []Setting {
	gpu := []Provider{ProviderAzureCGPU}
	return []Setting{
		{"attestor_pubkey_path", e.AttestorPubKeyPath != "", []Provider{ProviderSimulated}},
		{"amd_cert_chain_path", e.AMDCertChainPath != "", KindsOnSEVSNP},
		{"min_reported_tcb", e.MinReportedTCB != 0, KindsOnSEVSNP},
		{"sev_snp", e.SEVSNP != nil, KindsOnSEVSNP},
		{"sev_snp.chip_ids", e.SEVSNP != nil && len(e.SEVSNP.ChipIDs) != 0, KindsWithVCEK},
		{"amd_kds_url", e.AMDKDSURL != "", KindsWithVCEK},
		{"vcek_cache_dir", e.VCEKCacheDir != "", KindsWithVCEK},
		{"csp_ids", len(e.CSPIDs) != 0, []Provider{ProviderAWSSEVSNP}},
		{"pcs_url", e.PCSURL != "", KindsOnTDX},
		{"pcs_cache_dir", e.PCSCacheDir != "", KindsOnTDX},
		{"acceptable_tcb_statuses", len(e.AcceptableTCBStatuses) != 0, KindsOnTDX},
		{"pcr_digests", len(e.PCRDigests) != 0, KindsWithBoot},
		{"pcr_selection", e.PCRSelection != "", KindsOnGCEVTPM},
		{"gce_project_ids", len(e.GCEProjectIDs) != 0, KindsOnGCEVTPM},
		{"gce_ek_ak_roots_path", e.GCEEKAKRootsPath != "", KindsOnGCEVTPM},
		{"nras_jwks_url", e.NRASJWKSURL != "", gpu},
		{"nras_cache_dir", e.NRASCacheDir != "", gpu},
		{"gpu_policy", e.GPUPolicy != nil, gpu},
		{"nitro", e.Nitro != nil, []Provider{ProviderAWSNitro}},
	}
}

// LoadAttestorPubKey reads a simulated TEE's attestation key from disk:
// a raw 32-byte Ed25519 key, or a PEM-encoded SubjectPublicKeyInfo.
func LoadAttestorPubKey(path string) (crypto.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// PEM-encoded SubjectPublicKeyInfo path.
	if strings.Contains(string(data), "-----BEGIN") {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("attestor_pubkey: invalid PEM")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("attestor_pubkey: parse PKIX: %w", err)
		}
		ed, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("attestor_pubkey: PEM key is %T, want ed25519.PublicKey", key)
		}
		return crypto.PublicKey(ed), nil
	}
	// Raw 32-byte path.
	if len(data) != crypto.Ed25519PublicKeySize {
		return nil, fmt.Errorf("attestor_pubkey: file %d bytes, want %d (raw Ed25519) or PEM-encoded", len(data), crypto.Ed25519PublicKeySize)
	}
	return crypto.PublicKey(data), nil
}

// Anchors returns, for a kind of TEE, the entry of specs whose anchors
// verify a report of that kind, and nil for a kind specs has no entry of; a
// file has one entry of a kind at most (LoadRegistrySpecs). Whoever borrows
// an entry to verify a TEE that a policy pins puts the policy's own
// measurements in place of the entry's.
func Anchors(specs []RegistrySpec) func(Provider) *VerifierSpec {
	return func(kind Provider) *VerifierSpec {
		if i := slices.IndexFunc(specs, func(s RegistrySpec) bool { return s.Provider == kind }); i >= 0 {
			return &specs[i].Spec
		}
		return nil
	}
}

// PCRDigests decodes a configuration's pcr_digests, the boots a TEE may
// run; a malformed entry is a configuration error.
func PCRDigests(hexes []string) ([][]byte, error) {
	out := make([][]byte, 0, len(hexes))
	for _, h := range hexes {
		b, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("pcr_digests: %q is not a 32-byte hex digest", h)
		}
		out = append(out, b)
	}
	return out, nil
}

// GPUPolicyConfig is the operator's word on NVIDIA's per-GPU claims.
type GPUPolicyConfig struct {
	AllowSecureBootOff bool     `json:"allow_secure_boot_off,omitempty"`
	AllowDebug         bool     `json:"allow_debug,omitempty"`
	AllowUnsignedRIM   bool     `json:"allow_unsigned_rim,omitempty"`
	HWModels           []string `json:"hw_models,omitempty"`
	DriverVersions     []string `json:"driver_versions,omitempty"`
	VBIOSVersions      []string `json:"vbios_versions,omitempty"`
	// Evaluation says whose evaluation of the GPU's report the verdict
	// rests on: "nras" (default) takes NVIDIA's signed tokens; "both"
	// requires them and the verifier's own evaluation of the attestation
	// report the evidence carries — the chain to NVIDIA's device root,
	// the report's signature and nonce, the firmware id, and the runtime
	// measurements against NVIDIA's reference manifests (ADR 0021).
	// "own" rests the verdict on that evaluation alone. With "both" and
	// "own", RIMServiceURL and RIMCacheDir say where the manifests come from
	// and are kept; the NVIDIA roots are pinned in the binary unless
	// NVIDIADeviceRootPath / NVIDIARIMRootPath name other PEM files. Under
	// "nras" nothing would read any of them, and they are refused.
	Evaluation           string `json:"evaluation,omitempty"`
	RIMServiceURL        string `json:"rim_service_url,omitempty"`
	RIMCacheDir          string `json:"rim_cache_dir,omitempty"`
	NVIDIADeviceRootPath string `json:"nvidia_device_root_path,omitempty"`
	NVIDIARIMRootPath    string `json:"nvidia_rim_root_path,omitempty"`
	// Revocation says whether the verifier's own evaluation asks NVIDIA's
	// OCSP responder about the GPU's certificate chain: "ocsp" (the
	// default under both and own; answers cached a day under
	// rim_cache_dir) or "off" (unchecked, on the record). OCSPURL
	// overrides the responder (default http://ocsp.ndis.nvidia.com).
	Revocation string `json:"revocation,omitempty"`
	OCSPURL    string `json:"ocsp_url,omitempty"`
}

// Policy is the policy on NVIDIA's claims the configuration gives; that of
// no configuration accepts what the verifier accepts by default.
func (g *GPUPolicyConfig) Policy() GPUClaimsPolicy {
	if g == nil {
		return GPUClaimsPolicy{}
	}
	return GPUClaimsPolicy{AllowSecureBootOff: g.AllowSecureBootOff, AllowDebug: g.AllowDebug, AllowUnsignedRIM: g.AllowUnsignedRIM,
		AcceptableHWModels: g.HWModels, AcceptableDriverVersions: g.DriverVersions, AcceptableVBIOSVersions: g.VBIOSVersions}
}

// Validate checks the evaluation and the revocation named, if any, and that
// the evaluation reads what is set for it.
func (g *GPUPolicyConfig) Validate() error {
	if g == nil {
		return nil
	}
	switch g.Evaluation {
	case "", GPUEvaluationNRAS, GPUEvaluationBoth, GPUEvaluationOwn:
	default:
		return fmt.Errorf("gpu_policy.evaluation %q (one of nras, both, own)", g.Evaluation)
	}
	switch g.Revocation {
	case "", GPURevocationOCSP, GPURevocationOff:
	default:
		return fmt.Errorf("gpu_policy.revocation %q (one of ocsp, off)", g.Revocation)
	}
	if g.Evaluation == "" || g.Evaluation == GPUEvaluationNRAS {
		for _, f := range []struct{ name, is string }{
			{"rim_service_url", g.RIMServiceURL}, {"rim_cache_dir", g.RIMCacheDir},
			{"nvidia_device_root_path", g.NVIDIADeviceRootPath}, {"nvidia_rim_root_path", g.NVIDIARIMRootPath},
			{"revocation", g.Revocation}, {"ocsp_url", g.OCSPURL},
		} {
			if f.is != "" {
				return fmt.Errorf("gpu_policy.%s applies to the verifier's own evaluation (gpu_policy.evaluation both or own): under nras NVIDIA's tokens are the whole verdict, and nothing reads it", f.name)
			}
		}
	}
	if g.Revocation == GPURevocationOff && g.OCSPURL != "" {
		return errors.New("gpu_policy.ocsp_url says whom to ask about revocation, and gpu_policy.revocation off asks nobody: one of the two")
	}
	return nil
}

// Apply sets the evaluation fields of a verifier config from the policy,
// reading the root PEM files it names.
func (g *GPUPolicyConfig) Apply(cfg *AzureCGPUVerifierConfig) error {
	if g == nil {
		return nil
	}
	cfg.GPUEvaluation, cfg.RIMServiceURL, cfg.RIMCacheDir = g.Evaluation, g.RIMServiceURL, g.RIMCacheDir
	cfg.GPURevocation, cfg.OCSPURL = g.Revocation, g.OCSPURL
	var err error
	if g.NVIDIADeviceRootPath != "" {
		if cfg.NVIDIADeviceRootPEM, err = os.ReadFile(g.NVIDIADeviceRootPath); err != nil {
			return fmt.Errorf("gpu_policy.nvidia_device_root_path: %w", err)
		}
	}
	if g.NVIDIARIMRootPath != "" {
		if cfg.NVIDIARIMRootPEM, err = os.ReadFile(g.NVIDIARIMRootPath); err != nil {
			return fmt.Errorf("gpu_policy.nvidia_rim_root_path: %w", err)
		}
	}
	return nil
}
