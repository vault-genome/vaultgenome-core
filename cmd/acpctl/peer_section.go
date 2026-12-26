// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// peerSection is tee.peer of a daemon's configuration: how one side of a
// deployment pins the other. sagvd and acp-compute read the same names there,
// and a command that takes something from the section holds it to all of them,
// as the daemon does: a name neither has, one given twice, and a setting that
// the peer's kind does not read are refused, and not passed over.
type peerSection struct {
	Provider              string                  `json:"provider"`
	PublicKeyPath         string                  `json:"public_key_path"`
	MeasurementPath       string                  `json:"measurement_path"`
	AMDCertChainPath      string                  `json:"amd_cert_chain_path"`
	AMDKDSURL             string                  `json:"amd_kds_url"`
	VCEKCacheDir          string                  `json:"vcek_cache_dir"`
	MinReportedTCB        uint64                  `json:"min_reported_tcb"`
	SEVSNP                *tee.SEVSNPPolicyConfig `json:"sev_snp"`
	CSPIDs                []string                `json:"csp_ids"`
	PCSURL                string                  `json:"pcs_url"`
	PCSCacheDir           string                  `json:"pcs_cache_dir"`
	AcceptableTCBStatuses []string                `json:"acceptable_tcb_statuses"`
	NRASJWKSURL           string                  `json:"nras_jwks_url"`
	NRASCacheDir          string                  `json:"nras_cache_dir"`
	GPUPolicy             *tee.GPUPolicyConfig    `json:"gpu_policy"`
	PCRDigests            []string                `json:"pcr_digests"`
	PCRSelection          string                  `json:"pcr_selection"`
	GCEProjectIDs         []string                `json:"gce_project_ids"`
	GCEEKAKRootsPath      string                  `json:"gce_ek_ak_roots_path"`
	Verifier              *peerVerifierSection    `json:"verifier"`
}

// peerVerifierSection is tee.peer.verifier: who appraises the peer (ADR 0025).
type peerVerifierSection struct {
	Mode             string   `json:"mode"`
	URL              string   `json:"url"`
	EARPublicKeyPath string   `json:"ear_public_key_path"`
	CAPath           string   `json:"ca_path"`
	ClientCertPath   string   `json:"client_cert_path"`
	ClientKeyPath    string   `json:"client_key_path"`
	PolicyID         string   `json:"policy_id"`
	Submod           string   `json:"submod"`
	Accept           []string `json:"accept"`
	TimeoutSeconds   int      `json:"timeout_seconds"`
}

// UnmarshalJSON holds the section to the daemons' names, whoever reads the
// file around it.
func (p *peerSection) UnmarshalJSON(raw []byte) error {
	type fields peerSection
	if err := safejson.Strict(raw, (*fields)(p)); err != nil {
		return fmt.Errorf("tee.peer: %w", err)
	}
	return nil
}

// outside says whether the section has a Verifier outside appraise the peer,
// and not the daemon's own: it names a mode that is not the daemon's own, or
// what only such a mode reads.
func (p peerSection) outside() bool {
	v := p.Verifier
	return v != nil && (v.Mode != "" && v.Mode != "builtin" || v.URL != "" || v.EARPublicKeyPath != "" || v.CAPath != "" || v.ClientCertPath != "" ||
		v.ClientKeyPath != "" || v.PolicyID != "" || v.Submod != "" || len(v.Accept) != 0 || v.TimeoutSeconds != 0)
}

// readBy refuses a setting that the daemon's verifier of a peer of kind does
// not read.
func (p peerSection) readBy(kind tee.Provider) error {
	gpu := []tee.Provider{tee.ProviderAzureCGPU}
	err := tee.ReadBy(kind, []tee.Setting{
		{Name: "public_key_path", Set: p.PublicKeyPath != "", Of: []tee.Provider{tee.ProviderSimulated}},
		{Name: "amd_cert_chain_path", Set: p.AMDCertChainPath != "", Of: tee.KindsOnSEVSNP},
		{Name: "min_reported_tcb", Set: p.MinReportedTCB != 0, Of: tee.KindsOnSEVSNP},
		{Name: "sev_snp", Set: p.SEVSNP != nil, Of: tee.KindsOnSEVSNP},
		{Name: "sev_snp.chip_ids", Set: p.SEVSNP != nil && len(p.SEVSNP.ChipIDs) != 0, Of: tee.KindsWithVCEK},
		{Name: "amd_kds_url", Set: p.AMDKDSURL != "", Of: tee.KindsWithVCEK},
		{Name: "vcek_cache_dir", Set: p.VCEKCacheDir != "", Of: tee.KindsWithVCEK},
		{Name: "csp_ids", Set: len(p.CSPIDs) != 0, Of: []tee.Provider{tee.ProviderAWSSEVSNP}},
		{Name: "pcs_url", Set: p.PCSURL != "", Of: tee.KindsOnTDX},
		{Name: "pcs_cache_dir", Set: p.PCSCacheDir != "", Of: tee.KindsOnTDX},
		{Name: "acceptable_tcb_statuses", Set: len(p.AcceptableTCBStatuses) != 0, Of: tee.KindsOnTDX},
		{Name: "nras_jwks_url", Set: p.NRASJWKSURL != "", Of: gpu},
		{Name: "nras_cache_dir", Set: p.NRASCacheDir != "", Of: gpu},
		{Name: "gpu_policy", Set: p.GPUPolicy != nil, Of: gpu},
		{Name: "pcr_digests", Set: len(p.PCRDigests) != 0, Of: tee.KindsWithBoot},
		{Name: "pcr_selection", Set: p.PCRSelection != "", Of: tee.KindsOnGCEVTPM},
		{Name: "gce_project_ids", Set: len(p.GCEProjectIDs) != 0, Of: tee.KindsOnGCEVTPM},
		{Name: "gce_ek_ak_roots_path", Set: p.GCEEKAKRootsPath != "", Of: tee.KindsOnGCEVTPM},
	})
	if err != nil {
		return fmt.Errorf("tee.peer.%w", err)
	}
	return nil
}
