// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The capture from a live Azure NCC H100 v5 Confidential VM
// (test/captures/azure-cgpu/20260916T133506Z): the HCL
// report from the vTPM, a TPM quote by the HCL attestation key with the
// capture's challenge in extraData, NVIDIA's tokens for the same challenge,
// the JWKS they verify under, and the VCEK and Genoa chain Azure served for
// the chip. Everything the verifier needs, offline.
const azureCGPUCapture = "../../../test/captures/azure-cgpu/20260916T133506Z"

// azureCGPUCaptureNonce is what the capture hashed into the challenge:
// extraData = SHA-256(nonce), the binding the producer and verifier use.
const azureCGPUCaptureNonce = "vault-genome cgpu 20260916T133506Z challenge 1"

func azureCGPUCapturedEvidence(t *testing.T) (Evidence, []byte) {
	t.Helper()
	return cgpuEvidence(t, azureCGPUCapture, false)
}

// cgpuEvidence is the evidence of the capture in dir and its AMD chain, with
// the GPU's report and certificates beside NVIDIA's tokens or without them.
func cgpuEvidence(t *testing.T, dir string, withReport bool) (Evidence, []byte) {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return b
	}
	sent := struct {
		Evidence []gpuEvidenceItem `json:"evidence_list"` // the request the capture sent to NRAS
	}{}
	if withReport {
		require.NoError(t, json.Unmarshal(read("gpu-evidence.json"), &sent))
		require.Len(t, sent.Evidence, 1)
	}
	ev, err := json.Marshal(azureCGPUEvidence{Schema: AzureCGPUEvidenceSchema, HCLReport: read("hcl-report.bin"),
		QuoteMessage: read("quote1.msg"), QuoteSignature: read("quote1.sig"), GPUToken: read("nras-response.json"), GPUEvidence: sent.Evidence})
	require.NoError(t, err)
	return Evidence(ev), read("cert-chain.pem")
}

func azureCGPUCapturedVerifier(t *testing.T, chain []byte, mutate func(*AzureCGPUVerifierConfig)) *AzureCGPUVerifier {
	t.Helper()
	return cgpuVerifier(t, azureCGPUCapture, time.Date(2026, 9, 16, 13, 36, 0, 0, time.UTC), chain, mutate)
}

// cgpuVerifier verifies the capture in dir at the time now, offline.
func cgpuVerifier(t *testing.T, dir string, now time.Time, chain []byte, mutate func(*AzureCGPUVerifierConfig)) *AzureCGPUVerifier {
	t.Helper()
	// The VCEK Azure's IMDS served for this chip stands in for AMD KDS;
	// NVIDIA's key set as captured stands in for the network.
	vcekPEM, err := os.ReadFile(filepath.Join(dir, "vcek.pem"))
	require.NoError(t, err)
	block, _ := pem.Decode(vcekPEM)
	require.NotNil(t, block)
	oldFetch, oldGet := amdKDSGetVCEKFor, nrasHTTPGet
	t.Cleanup(func() { amdKDSGetVCEKFor, nrasHTTPGet = oldFetch, oldGet })
	amdKDSGetVCEKFor = func(_ string, report *sevSNPReport) ([]byte, error) {
		require.Equal(t, "Genoa", sevProductName(report), "an NCC H100 v5 is a Genoa chip")
		return block.Bytes, nil
	}
	nrasHTTPGet = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	cache := t.TempDir()
	jwks, err := os.ReadFile(filepath.Join(dir, "nras-jwks.json"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cache, "nras-jwks.json"), jwks, 0o600))
	cfg := AzureCGPUVerifierConfig{AMDRootPEM: chain, NRASCacheDir: cache, VCEKCacheDir: t.TempDir(),
		// Azure's hosts do not show the fixes of these bulletins.
		SEVSNP: SEVSNPPolicy{AcceptWithout: azureIsWithout},
		Now:    func() time.Time { return now },
		// Revocation is checked in its own tests (nvidia_ocsp_test.go), from
		// NVIDIA's stored answers; the captured verifier leaves it off so no
		// test reaches for the responder.
		GPURevocation: GPURevocationOff}
	// The boot the captured quote reports, pinned as a deployment pins it.
	q, err := parseTPMQuote(func() []byte { b, _ := os.ReadFile(filepath.Join(dir, "quote1.msg")); return b }())
	require.NoError(t, err)
	cfg.AcceptablePCRDigests = [][]byte{q.PCRDigest}
	if mutate != nil {
		mutate(&cfg)
	}
	if cfg.GPUEvaluation == GPUEvaluationOwn {
		cfg.NRASCacheDir = "" // no token is read there
	}
	hcl, err := parseHCLReport(func() []byte { b, _ := os.ReadFile(filepath.Join(dir, "hcl-report.bin")); return b }())
	require.NoError(t, err)
	m, err := MeasurementFromBytes(hcl.SNP.Measurement[:])
	require.NoError(t, err)
	v, err := NewAzureCGPUVerifier(nil, m, cfg)
	require.NoError(t, err)
	return v
}

// TestAzureCGPUVerifier_AnH100UnderTheNewerDriver: a capture under NVIDIA's
// driver 595.112.13, whose report has the newer packing of the opaque data and
// whose tokens have the claims of version 4.0, holds under each evaluation.
func TestAzureCGPUVerifier_AnH100UnderTheNewerDriver(t *testing.T) {
	const dir, nonce, driver = "../../../test/captures/azure-cgpu/20261229T175837Z", "vault-genome cgpu 20261229T175837Z challenge 1", "595.112.13"
	ev, chain := cgpuEvidence(t, dir, true)
	srv, _ := rimServer(t)
	for _, evaluation := range []string{GPUEvaluationNRAS, GPUEvaluationBoth, GPUEvaluationOwn} {
		v := cgpuVerifier(t, dir, time.Date(2026, 12, 29, 18, 8, 45, 0, time.UTC), chain, func(c *AzureCGPUVerifierConfig) {
			c.GPUEvaluation, c.GPU.AcceptableDriverVersions = evaluation, []string{driver}
			if evaluation != GPUEvaluationNRAS {
				c.RIMServiceURL, c.RIMCacheDir = srv.URL+"/v1/rim/", t.TempDir()
			}
		})
		verdict, err := v.VerifyEvidence(ev, Nonce(nonce))
		require.NoError(t, err, evaluation)
		require.Len(t, verdict.GPUs, 1, evaluation)
		require.Equal(t, driver, verdict.GPUs[0].DriverVersion, evaluation)
		if evaluation != GPUEvaluationNRAS {
			require.Len(t, verdict.Evaluations, 1, evaluation)
			require.True(t, verdict.Evaluations[0].Complete(), "%s: %+v", evaluation, verdict.Evaluations[0])
		}
		_, err = v.VerifyEvidence(ev, Nonce(nonce+"!"))
		require.Error(t, err, evaluation)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "gpu0-attestation-report.bin"))
	require.NoError(t, err)
	report, err := ParseGPUReport(raw)
	require.NoError(t, err)
	require.Len(t, report.Opaque, 17)
	svn, ok := report.SVN(37) // FSP_UCODE_MIN_SVN in NVIDIA's list of the fields
	require.True(t, ok)
	require.EqualValues(t, 4, svn)
}

func TestAzureCGPUVerifierAcceptsTheCapturedConfidentialGPUVM(t *testing.T) {
	ev, chain := azureCGPUCapturedEvidence(t)
	v := azureCGPUCapturedVerifier(t, chain, nil)
	verdict, err := v.VerifyEvidence(ev, Nonce(azureCGPUCaptureNonce))
	require.NoError(t, err)
	require.Equal(t, "Genoa", verdict.Product)
	require.Len(t, verdict.GPUs, 1)
	require.Equal(t, "GH100", verdict.GPUs[0].HWModel)
	require.Equal(t, "595.71.05", verdict.GPUs[0].DriverVersion)
	require.Equal(t, "96.00.9F.00.04", verdict.GPUs[0].VBIOSVersion)
	require.Equal(t, "https://nras.attestation.nvidia.com", verdict.GPUs[0].Issuer)
	require.Equal(t, uint16(tpmAlgSHA256), verdict.PCRSelections[0].HashAlg)
	require.Equal(t, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}, verdict.PCRSelections[0].PCRs)

	// Under a policy that accepts it without none of them, the chip is refused
	// for each.
	for _, id := range azureIsWithout {
		one := azureCGPUCapturedVerifier(t, chain, func(c *AzureCGPUVerifierConfig) {
			c.SEVSNP.AcceptWithout = slices.DeleteFunc(slices.Clone(azureIsWithout), func(other string) bool { return other == id })
		})
		_, err = one.Verify(ev, Nonce(azureCGPUCaptureNonce))
		requireIntegrityErr(t, err, id)
	}

	// Pinned to what it is.
	strict := azureCGPUCapturedVerifier(t, chain, func(c *AzureCGPUVerifierConfig) {
		c.GPU = GPUClaimsPolicy{AcceptableHWModels: []string{"GH100"}, AcceptableDriverVersions: []string{"595.71.05"}, AcceptableVBIOSVersions: []string{"96.00.9F.00.04"}}
		c.MinReportedTCB = 0x0A
	})
	_, err = strict.Verify(ev, Nonce(azureCGPUCaptureNonce))
	require.NoError(t, err)

	// The boot measured into the vTPM, pinned by its PCR digest.
	pcrPinned := azureCGPUCapturedVerifier(t, chain, func(c *AzureCGPUVerifierConfig) { c.AcceptablePCRDigests = [][]byte{verdict.PCRDigest} })
	_, err = pcrPinned.Verify(ev, Nonce(azureCGPUCaptureNonce))
	require.NoError(t, err)
	otherBoot := azureCGPUCapturedVerifier(t, chain, func(c *AzureCGPUVerifierConfig) { c.AcceptablePCRDigests = [][]byte{make([]byte, 32)} })
	_, err = otherBoot.Verify(ev, Nonce(azureCGPUCaptureNonce))
	require.ErrorContains(t, err, "PCR digest")

	// Refusals on the genuine evidence.
	_, err = v.Verify(ev, Nonce("vault-genome cgpu 20260916T133506Z challenge 2"))
	require.ErrorContains(t, err, "TPM quote does not bind challenger nonce")
	other := azureCGPUCapturedVerifier(t, chain, func(c *AzureCGPUVerifierConfig) { c.GPU.AcceptableDriverVersions = []string{"550.90.07"} })
	_, err = other.Verify(ev, Nonce(azureCGPUCaptureNonce))
	require.ErrorContains(t, err, "driver")
	later := azureCGPUCapturedVerifier(t, chain, func(c *AzureCGPUVerifierConfig) {
		c.Now = func() time.Time { return time.Date(2026, 9, 17, 0, 0, 0, 0, time.UTC) }
	})
	_, err = later.Verify(ev, Nonce(azureCGPUCaptureNonce))
	require.ErrorContains(t, err, "expired")
	milan, err := os.ReadFile("../../../test/captures/azure-sev-snp/live/cert_chain.pem")
	if err == nil {
		wrongRoot := azureCGPUCapturedVerifier(t, milan, nil)
		_, err = wrongRoot.Verify(ev, Nonce(azureCGPUCaptureNonce))
		require.ErrorContains(t, err, "AMD chain", "a Genoa VCEK does not chain to the Milan ASK")
	}
}
