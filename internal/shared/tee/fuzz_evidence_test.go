// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// What a machine's evidence is made of is read byte by byte before a
// signature over it is looked at. Each reader here is given whatever bytes
// there are, beginning with those of real machines: it never panics, what it
// takes it reads the same again, and what the rule after it lets through is
// what that rule says.

// captured is a file recorded on a real machine.
func captured(f *testing.F, dir, name string) []byte {
	f.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(f, err)
	return raw
}

// cut adds raw to the corpus, whole and cut short, and with a byte more.
func cut(f *testing.F, raw []byte) {
	f.Helper()
	f.Add(raw)
	f.Add(raw[:len(raw)-1])
	f.Add(raw[:len(raw)/2])
	f.Add(append(slices.Clone(raw), 0x01))
	f.Add([]byte{})
}

// FuzzSEVSNPReport: AMD's report, and the policy a chip is held to.
func FuzzSEVSNPReport(f *testing.F) {
	amazon := captured(f, awsCaptureDir, "host-a/configfs/report1.bin")
	azure := captured(f, azureCGPUCapture, "snp-report.bin")
	cut(f, amazon)
	f.Add(azure)

	yes := true
	policies := map[string]SEVSNPPolicy{
		"the bulletins'":     {},
		"without four fixes": {AcceptWithout: strings.Split(strings.TrimSpace(string(captured(f, "../../../deploy/azure", "accept-without.txt"))), ",")},
		"the operator's own": {TCBFloor: &SEVTCBFloor{SNP: 0x1c, Microcode: 0x58}, AcceptBelowBulletin: true, RequireAliasCheckComplete: &yes},
		"all that there is":  {RequireIOMMUWriteSafe: true, RequireSMTDisallowed: true, RequirePageSwapDisable: true, AlsoAbove: &SEVTCBFloor{BootLoader: 1}},
	}
	passes := func(raw []byte, name string) bool {
		r, err := realParseSEVSNPReport(raw)
		require.NoError(f, err)
		_, err = checkSEVSNPPolicy(r, policies[name], "seed")
		return err == nil
	}
	require.True(f, passes(amazon, "the bulletins'"), "Amazon's machine shows every fix")
	require.True(f, passes(azure, "without four fixes"), "Azure's shows all but the four")
	require.False(f, passes(azure, "the bulletins'"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := realParseSEVSNPReport(raw)
		if err != nil {
			return
		}
		require.Equal(t, raw[:sevReportLen], r.Raw)
		again, err := realParseSEVSNPReport(r.Raw)
		require.NoError(t, err)
		require.Equal(t, r, again)
		for name, policy := range policies {
			d, err := checkSEVSNPPolicy(r, policy, "fuzz")
			require.NotNil(t, d, name)
			if err != nil {
				continue
			}
			require.GreaterOrEqual(t, d.Version, uint32(sevReportNamesChip), name)
			require.False(t, d.GuestPolicy.MigrateMA, name)
			for _, tcb := range []SEVTCB{d.TCB.Reported, d.TCB.Current, d.TCB.Committed, d.TCB.Launch} {
				_, below := d.Floor.below(tcb)
				require.Empty(t, below, "%s: the floor on the record was held", name)
			}
			if policy.TCBFloor != nil {
				continue // a chip the table does not list is held to it alone
			}
			require.NotNil(t, d.Bulletins, name)
			for _, missing := range d.Bulletins.NotShown {
				if missing != sevIOMMUBulletin {
					require.Contains(t, policy.AcceptWithout, missing, name)
				}
			}
		}
	})
}

// FuzzSEVCertTable: the certificates a host writes beside a report.
func FuzzSEVCertTable(f *testing.F) {
	table := captured(f, awsCaptureDir, "host-a/configfs/auxblob1.bin")
	cut(f, table)
	vlek, err := vlekFromCertTable(table)
	require.NoError(f, err)
	require.NotEmpty(f, vlek)

	f.Fuzz(func(t *testing.T, table []byte) {
		entries, err := parseSEVCertTable(table)
		if err != nil {
			return
		}
		for _, e := range entries {
			require.NotEmpty(t, e.Data)
			require.True(t, bytes.Contains(table, e.Data))
		}
		_, _ = vlekFromCertTable(table)
	})
}

// FuzzTDXQuote: Intel's quote, up to the signatures.
func FuzzTDXQuote(f *testing.F) {
	quotes := [][]byte{captured(f, tdxCapture, "q1.quote.bin"), captured(f, tdxCapture, "q2.quote.bin")}
	cut(f, quotes[0])
	f.Add(quotes[1])
	var said [][]byte
	leaf, err := parsePEMCertificates(captured(f, tdxCapture, "pck-leaf.pem"))
	require.NoError(f, err)
	for _, raw := range quotes {
		q, err := parseTDXQuote(raw)
		require.NoError(f, err)
		require.NoError(f, verifyQuoteSignatures(q, leaf[0]))
		said = append(said, q.signedBytes())
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		q, err := parseTDXQuote(raw)
		if err != nil {
			return
		}
		require.Equal(t, raw, q.Raw)
		if verifyQuoteSignatures(q, leaf[0]) == nil {
			require.True(t, slices.ContainsFunc(said, func(s []byte) bool { return bytes.Equal(s, q.signedBytes()) }),
				"the signatures hold over what this machine never said")
		}
	})
}

// FuzzTPMQuote: what a vTPM signs.
func FuzzTPMQuote(f *testing.F) {
	cut(f, captured(f, azureCGPUCapture, "quote1.msg"))
	f.Add(captured(f, azureCGPUCapture, "quote2.msg"))

	f.Fuzz(func(t *testing.T, msg []byte) {
		q, err := parseTPMQuote(msg)
		if err != nil {
			return
		}
		require.Equal(t, msg, q.Raw)
		require.NotEmpty(t, q.PCRDigest)
		require.NotEmpty(t, q.PCRSelections)
		require.True(t, bytes.HasSuffix(msg, q.PCRDigest), "the digest is the last of it")
	})
}

// FuzzHCLReport: the report Azure's host leaves in the vTPM, and the keys it
// vouches for.
func FuzzHCLReport(f *testing.F) {
	raw := captured(f, azureCGPUCapture, "hcl-report.bin")
	cut(f, raw)
	h, err := parseHCLReport(raw)
	require.NoError(f, err)
	_, err = h.attestationKey()
	require.NoError(f, err)

	f.Fuzz(func(t *testing.T, raw []byte) {
		h, err := parseHCLReport(raw)
		if err != nil {
			return
		}
		sum := sha256.Sum256(h.RuntimeData)
		require.Equal(t, sum[:], h.SNP.ReportData[:len(sum)])
		require.True(t, bytes.Contains(raw, h.RuntimeData))
		_, _ = h.attestationKey()
	})
}

// FuzzGCEAKTemplate: the template of the key a Google vTPM quotes with.
func FuzzGCEAKTemplate(f *testing.F) {
	cut(f, captured(f, "testdata/gce-vtpm", "ak-template-rsa.bin"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if template, err := parseGCEAKTemplate(raw); err == nil {
			again, err := parseGCEAKTemplate(append(slices.Clone(raw), 0))
			require.NoError(t, err)
			require.Equal(t, template, again)
		}
	})
}

// FuzzGPUReport: NVIDIA's report, as its driver hands it out.
func FuzzGPUReport(f *testing.F) {
	raw := captured(f, azureCGPUCapture, "gpu0-attestation-report.bin")
	cut(f, raw)
	r, err := ParseGPUReport(raw)
	require.NoError(f, err)
	require.Equal(f, capturedDriverRIM, r.DriverRIMID())
	newer := withOpaque(raw, headerOf595112+fieldOf(opaqueDriverVersion, 0x86, "595.112.13\x00")+fieldOf(37, opaqueKindSVN, "\x04\x00"))
	cut(f, newer)
	r, err = ParseGPUReport(newer)
	require.NoError(f, err)
	require.Equal(f, "595.112.13", r.DriverVersion())

	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := ParseGPUReport(raw)
		if err != nil {
			return
		}
		require.Equal(t, raw, append(slices.Clone(r.signed), r.Signature...))
		require.NotContains(t, r.Blocks, 0)
		_, _ = r.VBIOSRIMID()
		_, _ = r.SVN(37)
		_, _, _ = r.DriverRIMID(), r.FWID(), r.NVDEC0Disabled()
	})
}
