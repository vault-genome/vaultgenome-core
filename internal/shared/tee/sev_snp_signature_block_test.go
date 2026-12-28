// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The signature block beyond the 48-byte r and s is reserved and zero; a
// report with anything else there is not what the firmware emitted and is
// refused at the parse (ADR 0034: found by the differential test, which
// saw the product verify 416 single-byte mutants of every genuine report
// while go-sev-guest refused them all).
func TestSEVSNPParse_RefusesANonZeroSignatureReserve(t *testing.T) {
	matches, err := filepath.Glob("../../../scripts/hardware-test/gcp-sev-snp/keybind-evidence/*/report-vaultgenome.bin")
	require.NoError(t, err)
	require.NotEmpty(t, matches, "the genuine reports are in the repository")
	raw, err := os.ReadFile(matches[len(matches)-1])
	require.NoError(t, err)
	vcek, err := os.ReadFile(filepath.Join(filepath.Dir(matches[len(matches)-1]), "cert-VCEK.bin"))
	require.NoError(t, err)

	rep, err := parseSEVSNPReport(raw)
	require.NoError(t, err)
	require.NoError(t, verifySEVReportSignature(rep, vcek), "the genuine report verifies")

	for _, off := range []int{
		0x2D0, // the byte above r's 48
		0x2E7, // the last byte of r's slot
		0x318, // the byte above s's 48
		0x32F, // the last byte of s's slot
		0x330, // the first reserved byte after s
		0x49F, // the last byte of the report
	} {
		m := append([]byte(nil), raw...)
		m[off] ^= 0x01
		_, err := parseSEVSNPReport(m)
		require.Error(t, err, "offset %#x", off)
		require.Contains(t, err.Error(), "reserved byte", "offset %#x", off)
	}
	// A flip inside r or s, at its first byte or its last, still fails, at the
	// signature.
	for _, off := range []int{0x2A0, 0x2CF, 0x2E8, 0x317} {
		m := append([]byte(nil), raw...)
		m[off] ^= 0x01
		flipped, err := parseSEVSNPReport(m)
		require.NoError(t, err, "offset %#x", off)
		require.ErrorContains(t, verifySEVReportSignature(flipped, vcek), "signature verification failed", "offset %#x", off)
	}
}

// Each field is read from the place that AMD's table gives it (56860,
// "ATTESTATION_REPORT Structure"): no two bytes side by side are alike here,
// so one read a byte before or after its place is another.
func TestSEVSNPParse_FieldsStandWhereAMDsTableHasThem(t *testing.T) {
	t.Parallel()
	raw := make([]byte, 0x4A0)
	for i := range 0x2A0 {
		raw[i] = byte(i) ^ byte(i>>3)
	}
	rep, err := realParseSEVSNPReport(raw)
	require.NoError(t, err)
	require.Equal(t, binary.LittleEndian.Uint64(raw[0x008:]), rep.Policy)
	require.Equal(t, binary.LittleEndian.Uint32(raw[0x030:]), rep.VMPL)
	require.Equal(t, binary.LittleEndian.Uint32(raw[0x034:]), rep.SignatureAlgo)
	require.Equal(t, raw[0x048]>>2&7, rep.SigningKey)
	require.Equal(t, raw[0x050:0x090], rep.ReportData[:])
	require.Equal(t, raw[0x090:0x0C0], rep.Measurement[:])
	require.Equal(t, raw[0x0C0:0x0E0], rep.HostData[:])
	require.Equal(t, binary.LittleEndian.Uint64(raw[0x180:]), rep.ReportedTCB)
	require.Equal(t, raw[0x1A0:0x1E0], rep.ChipID[:])
}
