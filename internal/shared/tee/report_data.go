// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import shared_crypto "github.com/vault-genome/vaultgenome-core/internal/shared/crypto"

// REPORT_DATA is the 64-byte field of an SEV-SNP report or a TDX quote that
// the guest fills in and the hardware signs. The families that quote through
// configfs-tsm put the SHA-256 of the caller's nonce into its first half, so
// a report made for one challenge does not answer another.

// computeReportDataPrefix is the first half of REPORT_DATA for a nonce.
func computeReportDataPrefix(nonce []byte) [32]byte {
	return shared_crypto.SHA256(nonce)
}

// nonceMatchesReportData reports whether the first half of REPORT_DATA is
// the one made from nonce. It says nothing of the second half.
func nonceMatchesReportData(reportData [64]byte, nonce []byte) bool {
	expected := computeReportDataPrefix(nonce)
	for i := 0; i < 32; i++ {
		if reportData[i] != expected[i] {
			return false
		}
	}
	return true
}
