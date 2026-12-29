// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

// The SEV-SNP verifier on a report made by a chip in Azure. The files under
// test/captures/azure-sev-snp/live/ come from a Confidential VM
// (Standard_DC4as_v5, production mode, signed by the VCEK, mask_chip_key 0).
// Azure keeps the report in the vTPM, at NV index 0x1400001, inside the HCL
// report; report.bin is AMD's 1184 bytes taken out of it. Its REPORT_DATA
// binds Azure's runtime data (runtime-data.bin); a challenger's nonce is bound
// by the vTPM's quote (azure_vtpm.go), which this test does not touch.
//
// The VCEK and AMD's certificate chain lie beside the report, so the test
// needs no network.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRealSEVSNP_VerifiesGenuineAzureReport(t *testing.T) {
	dir := "../../../test/captures/azure-sev-snp/live"
	raw, err := os.ReadFile(filepath.Join(dir, "report.bin"))
	require.NoError(t, err)

	// 1. Parse at fixed offsets; measurement + chip_id must be real.
	report, err := realParseSEVSNPReport(raw)
	require.NoError(t, err)
	require.Len(t, report.Measurement[:], 48, "SEV-SNP MEASUREMENT is 48 bytes (SHA-384)")
	require.False(t, isAllZero(report.Measurement[:]), "measurement must be non-zero")
	require.False(t, isAllZero(report.ChipID[:]), "CHIP_ID must be real (mask_chip_key=0, production)")

	// 2. VCEK + chain, as AMD KDS gave them for this chip.
	vcek, err := os.ReadFile(filepath.Join(dir, "vcek.bin"))
	require.NoError(t, err)
	chain, err := os.ReadFile(filepath.Join(dir, "cert_chain.pem"))
	require.NoError(t, err)

	// 3. ECDSA-P384 signature under the VCEK.
	require.NoError(t, realVerifySEVReportSignature(report, vcek),
		"Azure report must verify under its genuine VCEK")

	// 4. VCEK -> ASK -> ARK-Milan chain.
	require.NoError(t, realVerifyAMDChain(vcek, chain),
		"Azure VCEK must chain to AMD ARK-Milan")
}
