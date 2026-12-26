// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// amdLeaf is a certificate shaped as AMD's for a chip's key: the chip and the
// parts of the TCB it is issued for, each in the extension AMD gives it. The key
// it is of signs it too, for AMD's is not ours.
type amdLeaf struct {
	hwid     []byte
	spl      map[string]int // by the name of the part in AMD's service
	from, to time.Time
}

var splOID = map[string]asn1.ObjectIdentifier{"fmcSPL": oidAMDFmcSPL, "blSPL": oidAMDBlSPL, "teeSPL": oidAMDTeeSPL, "snpSPL": oidAMDSnpSPL, "ucodeSPL": oidAMDUcodeSPL}

// leafOf is the certificate of the chip a report names, at the TCB it says.
func leafOf(report *sevSNPReport) amdLeaf {
	l := amdLeaf{from: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), to: time.Now().Add(time.Hour)}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], report.ReportedTCB)
	if sevProductName(report) == "Turin" {
		l.hwid = bytes.Clone(report.ChipID[:8])
		l.spl = map[string]int{"fmcSPL": int(b[0]), "blSPL": int(b[1]), "teeSPL": int(b[2]), "snpSPL": int(b[3]), "ucodeSPL": int(b[7])}
		return l
	}
	l.hwid = bytes.Clone(report.ChipID[:])
	l.spl = map[string]int{"blSPL": int(b[0]), "teeSPL": int(b[1]), "snpSPL": int(b[6]), "ucodeSPL": int(b[7])}
	return l
}

func (l amdLeaf) issue(t testing.TB, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SEV-VCEK"}, NotBefore: l.from, NotAfter: l.to}
	if l.hwid != nil {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: oidAMDHWID, Value: l.hwid})
	}
	for part, v := range l.spl {
		der, err := asn1.Marshal(v)
		require.NoError(t, err)
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: splOID[part], Value: der})
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func chipKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return key
}

// vcekOf is a certificate of the chip a report names, for tests that do not
// check the report's signature.
func vcekOf(t testing.TB, report *sevSNPReport) []byte {
	t.Helper()
	return leafOf(report).issue(t, chipKey(t))
}

// signReport signs a report as a chip does: ECDSA P-384 over what stands before
// the signature, r and s little-endian in their slots.
func signReport(t testing.TB, raw []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	digest := sha512.Sum384(raw[:sevOffSignature])
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)
	for i, n := range []*big.Int{r, s} {
		le := n.FillBytes(make([]byte, sevSigComponent))
		slices.Reverse(le)
		copy(raw[sevOffSignature+i*sevSigSlot:], le)
	}
}

// amdStandIn stands in for AMD: its service, and the signature of its
// intermediate on a chip's certificate, which only AMD can make. Everything else
// is as it is.
type amdStandIn struct {
	key   *ecdsa.PrivateKey // of the chip, whichever is asked about
	leaf  func(*sevSNPReport) amdLeaf
	fails error
	asked []string // the lines a certificate was asked for under, in order
	held  []string // the lines whose chain a certificate was held to, in order
}

func standInForAMD(t *testing.T) *amdStandIn {
	t.Helper()
	teeFakeMu.Lock()
	t.Cleanup(teeFakeMu.Unlock)
	fetch, chain := amdKDSGetVCEKFor, verifyAMDChain
	t.Cleanup(func() { amdKDSGetVCEKFor, verifyAMDChain = fetch, chain })
	amd := &amdStandIn{key: chipKey(t), leaf: leafOf}
	amdKDSGetVCEKFor = func(_ string, report *sevSNPReport) ([]byte, error) {
		amd.asked = append(amd.asked, sevProductName(report))
		if amd.fails != nil {
			return nil, amd.fails
		}
		return amd.leaf(report).issue(t, amd.key), nil
	}
	verifyAMDChain = func(_ []byte, chainPEM []byte) error {
		infos, err := VerifyAMDCertChains(chainPEM)
		require.NoError(t, err)
		require.Len(t, infos, 1, "a chip is held to one chain")
		amd.held = append(amd.held, infos[0].Product)
		return nil
	}
	return amd
}

// amdChains is a file of amd_cert_chain_path with the chains AMD serves for
// those lines.
func amdChains(t *testing.T, products ...string) []byte {
	t.Helper()
	var file []byte
	for _, p := range products {
		file = append(file, amdFixtureChain(t, p)...)
	}
	return file
}

// amdChips are chips of every kind this build has floors for.
var amdChips = []struct {
	name             string
	fam, model, step byte
	line             string
}{
	{"Milan", 0x19, 0x01, 0x01, "Milan"},
	{"Milan-X", 0x19, 0x01, 0x02, "Milan"},
	{"Genoa", 0x19, 0x11, 0x01, "Genoa"},
	{"Genoa-X", 0x19, 0x11, 0x02, "Genoa"},
	{"Bergamo/Siena", 0x19, 0xA0, 0x02, "Genoa"},
	{"Turin", 0x1A, 0x02, 0x01, "Turin"},
	{"Turin Dense", 0x1A, 0x11, 0x00, "Turin"},
}

// One verifier whose file holds the chains of several product lines verifies the
// chips of each, and each by its own: its certificate is asked for under its
// line, and held to the chain of its line. A cloud gives one machine size on
// hosts of several generations, and a machine started again may come up on
// another.
func TestVerifiers_EachChipIsHeldToItsOwnLine(t *testing.T) {
	nonce := Nonce("a thirty-two byte challenger nonce!")
	file := amdChains(t, "Turin", "Milan", "Genoa")

	t.Run("gcp-sev-snp", func(t *testing.T) {
		amd := standInForAMD(t)
		measurement := bytes.Repeat([]byte{0xA5}, 48)
		v, err := NewGCPSEVVerifier(nil, Measurement(measurement), GCPSEVVerifierConfig{AMDRootPEM: file})
		require.NoError(t, err)
		for i, chip := range amdChips {
			amd.asked, amd.held = nil, nil
			raw := sevReport(nonce, measurement)
			stampSEVReportAtFloors(raw, chip.fam, chip.model, chip.step)
			raw[sevOffChipID] = byte(i) // a chip of its own, whose certificate no other's is
			signReport(t, raw, amd.key)
			_, detail, err := v.VerifyDetailed(raw, nonce)
			require.NoError(t, err, chip.name)
			require.Equal(t, chip.line, detail.Product)
			require.Equal(t, chip.name, detail.SEVSNP.Variant)
			require.Equal(t, []string{chip.line}, amd.asked, chip.name)
			require.Equal(t, []string{chip.line}, amd.held, chip.name)
		}
	})
	t.Run("azure-sev-snp", func(t *testing.T) {
		amd := standInForAMD(t)
		f := newAzureCGPUFixture(t)
		f.chain = file
		v := azureSEVSNPVerifier(t, f, nil)
		for i, chip := range amdChips {
			amd.asked, amd.held = nil, nil
			raw := f.hcl[hclHeaderLen : hclHeaderLen+sevReportLen]
			stampSEVReportAtFloors(raw, chip.fam, chip.model, chip.step)
			raw[sevOffChipID] = byte(i)
			signReport(t, raw, amd.key)
			_, detail, err := v.VerifyDetailed(f.sevsnpEvidence(t, nonce), nonce)
			require.NoError(t, err, chip.name)
			require.Equal(t, chip.line, detail.Product)
			require.Equal(t, chip.name, detail.SEVSNP.Variant)
			require.Equal(t, []string{chip.line}, amd.asked, chip.name)
			require.Equal(t, []string{chip.line}, amd.held, chip.name)
		}
	})
}

// A chip of a line the file does not name is refused before AMD is asked, and
// the refusal says which chain to add.
func TestVerifiers_AChipOfALineTheFileDoesNotNameIsRefused(t *testing.T) {
	amd := standInForAMD(t)
	nonce := Nonce("a thirty-two byte challenger nonce!")
	measurement := bytes.Repeat([]byte{0xA5}, 48)
	v, err := NewGCPSEVVerifier(nil, Measurement(measurement), GCPSEVVerifierConfig{AMDRootPEM: amdChains(t, "Milan", "Turin")})
	require.NoError(t, err)
	raw := sevReport(nonce, measurement)
	stampSEVReportAtFloors(raw, 0x19, 0xA0, 0x02)
	signReport(t, raw, amd.key)
	_, err = v.Verify(raw, nonce)
	requireIntegrityErr(t, err, "gcp-sev: AMD chain: the chip is of AMD's product line Genoa, and amd_cert_chain_path holds the chain of Milan and Turin")
	require.Empty(t, amd.asked)
}

// Genuine evidence of three machines, each verified by a file that holds the
// chains of every line AMD has: the bytes AMD's service gave, in the order in
// which the chip's own is met last.
func TestVerifiers_GenuineEvidenceUnderAFileOfEveryLine(t *testing.T) {
	t.Run("a Milan of Compute Engine", func(t *testing.T) {
		f := loadGCEBootB(t)
		f.chain = amdChains(t, "Turin", "Genoa", "Milan")
		verdict, err := f.verifier(t, nil).VerifyEvidence(f.evidence, f.nonce)
		require.NoError(t, err)
		require.Equal(t, "Milan", verdict.Detail().Product)
	})
	t.Run("a Genoa of Azure", func(t *testing.T) {
		ev, _ := azureCGPUCapturedEvidence(t)
		verdict, err := azureCGPUCapturedVerifier(t, amdChains(t, "Turin", "Milan", "Genoa"), nil).VerifyEvidence(ev, Nonce(azureCGPUCaptureNonce))
		require.NoError(t, err)
		require.Equal(t, "Genoa", verdict.Product)
	})
	t.Run("a Milan of EC2", func(t *testing.T) {
		raw := awsCapture(t, "host-a", "configfs/report1.bin")
		report, err := realParseSEVSNPReport(raw)
		require.NoError(t, err)
		vlek, err := vlekFromCertTable(awsCapture(t, "host-a", "configfs/auxblob1.bin"))
		require.NoError(t, err)
		file := append(amdChains(t, "vlek-Turin", "vlek-Genoa"), awsCapture(t, "host-a", "kds/vlek-Milan-cert_chain.pem")...)
		chain, err := amdChainOf(file, sevProductName(report))
		require.NoError(t, err)
		require.NoError(t, realVerifyAMDChainVLEK(vlek, chain))
		require.NoError(t, realVerifySEVReportSignature(report, vlek))
	})
}

// A certificate is held to the report: AMD issued it for the chip the report
// names, at the TCB the report says, and it is in its validity.
func TestCheckVCEK(t *testing.T) {
	key := chipKey(t)
	reportOf := func(fam, model, step byte) *sevSNPReport {
		raw := sevReport(Nonce("a thirty-two byte challenger nonce!"), make([]byte, 48))
		stampSEVReportAtFloors(raw, fam, model, step)
		report, err := realParseSEVSNPReport(raw)
		require.NoError(t, err)
		return report
	}
	genoa, turin := reportOf(0x19, 0x11, 0x01), reportOf(0x1A, 0x02, 0x01)
	day := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		report *sevSNPReport
		edit   func(*amdLeaf)
		want   string // "" holds
	}{
		{"a Genoa's own", genoa, func(*amdLeaf) {}, ""},
		{"a Turin's own", turin, func(*amdLeaf) {}, ""},
		{"another chip's", genoa, func(l *amdLeaf) { l.hwid[63] ^= 1 }, "the VCEK is of the chip 0001"},
		{"another Turin's", turin, func(l *amdLeaf) { l.hwid[7] ^= 1 }, "the VCEK is of the chip 0001020304050606, the report names 0001020304050607"},
		{"of no chip", genoa, func(l *amdLeaf) { l.hwid = nil }, "the VCEK is of the chip , the report names 0001"},
		{"of older firmware", genoa, func(l *amdLeaf) { l.spl["snpSPL"]-- }, "the VCEK is for snp SPL 0x1d, the report says REPORTED_TCB snp 0x1e"},
		{"of older microcode", genoa, func(l *amdLeaf) { l.spl["ucodeSPL"]-- }, "the VCEK is for microcode SPL 0x5a"},
		{"of another boot loader", genoa, func(l *amdLeaf) { l.spl["blSPL"]++ }, "the VCEK is for bootloader SPL 0x5"},
		{"of another TEE part", genoa, func(l *amdLeaf) { l.spl["teeSPL"]++ }, "the VCEK is for tee SPL 0x1"},
		{"of another Turin firmware", turin, func(l *amdLeaf) { l.spl["fmcSPL"]++ }, "the VCEK is for fmc SPL 0x2, the report says REPORTED_TCB fmc 0x1"},
		{"of a Turin, with no firmware part", turin, func(l *amdLeaf) { delete(l.spl, "fmcSPL") }, "the VCEK's fmc SPL: no 1.3.6.1.4.1.3704.1.3.9 extension"},
		{"with a part no byte can hold", genoa, func(l *amdLeaf) { l.spl["snpSPL"] = 0x11B }, "the VCEK's snp SPL is 283"},
		{"from tomorrow", genoa, func(l *amdLeaf) { l.from = day.Add(time.Second) }, "the VCEK is valid from 2026-12-25T12:00:01Z to "},
		{"to yesterday", genoa, func(l *amdLeaf) { l.to = day.Add(-time.Second) }, "to 2026-12-25T11:59:59Z; now is 2026-12-25T12:00:00Z"},
	} {
		leaf := leafOf(tc.report)
		leaf.to = day.AddDate(7, 0, 0)
		tc.edit(&leaf)
		der := leaf.issue(t, key)
		cert, err := checkVCEK(der, tc.report, day)
		if tc.want == "" {
			require.NoError(t, err, tc.name)
			require.Equal(t, der, cert.Raw)
			continue
		}
		require.ErrorContains(t, err, tc.want, tc.name)
	}
	_, err := checkVCEK([]byte("a page that asks to sign in"), genoa, day)
	require.ErrorContains(t, err, "the VCEK does not parse")
}

// A forged report leaves nothing at a verifier: AMD gives the certificate of the
// chip it names, which did not sign it. A report the chip signed has its
// certificate kept, and AMD is not asked again.
func TestVerifier_KeepsTheCertificateAReportHasVerifiedUnder(t *testing.T) {
	amd := standInForAMD(t)
	nonce := Nonce("a thirty-two byte challenger nonce!")
	measurement, dir := bytes.Repeat([]byte{0xA5}, 48), t.TempDir()
	verifier := func() *GCPSEVVerifier {
		v, err := NewGCPSEVVerifier(nil, Measurement(measurement), GCPSEVVerifierConfig{AMDRootPEM: amdChains(t, "Milan"), VCEKCacheDir: dir})
		require.NoError(t, err)
		return v
	}
	kept := func() []string {
		names, err := filepath.Glob(filepath.Join(dir, "*"))
		require.NoError(t, err)
		return names
	}
	v := verifier()
	raw := sevReport(nonce, measurement)
	for range 2 {
		signReport(t, raw, chipKey(t))
		_, err := v.Verify(raw, nonce)
		requireIntegrityErr(t, err, "gcp-sev: report signature")
	}
	require.Len(t, amd.asked, 2, "nothing was kept for the first")
	require.Empty(t, kept())

	signReport(t, raw, amd.key)
	for range 2 {
		_, err := v.Verify(raw, nonce)
		require.NoError(t, err)
	}
	require.Len(t, amd.asked, 3)
	require.Len(t, kept(), 1)
	_, err := verifier().Verify(raw, nonce)
	require.NoError(t, err)
	require.Len(t, amd.asked, 3, "the next run has it from the directory")

	// The directory's is of another chip, by a mistake of whoever filled it:
	// AMD is asked, and the chip's own takes its place.
	report, err := realParseSEVSNPReport(raw)
	require.NoError(t, err)
	own, err := os.ReadFile(kept()[0])
	require.NoError(t, err)
	other := leafOf(report)
	other.hwid[0] ^= 1
	require.NoError(t, os.WriteFile(kept()[0], other.issue(t, chipKey(t)), 0o600))
	_, err = verifier().Verify(raw, nonce)
	require.NoError(t, err)
	require.Len(t, amd.asked, 4)
	now, err := os.ReadFile(kept()[0])
	require.NoError(t, err)
	require.NotEqual(t, own, now)
	_, err = verifier().Verify(raw, nonce)
	require.NoError(t, err)
	require.Len(t, amd.asked, 4)
}

// A forged report may name a genuine chip and say another product line than its
// own. The reports of the chip itself do not wait for what AMD answers about it.
func TestVerifier_AForgedReportOfAnotherLineHoldsUpNothing(t *testing.T) {
	amd := standInForAMD(t)
	nonce := Nonce("a thirty-two byte challenger nonce!")
	measurement, day := bytes.Repeat([]byte{0xA5}, 48), time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	amd.leaf = func(report *sevSNPReport) amdLeaf {
		l := leafOf(report)
		l.to = day.AddDate(7, 0, 0)
		return l
	}
	genuine := sevReport(nonce, measurement)
	signReport(t, genuine, amd.key)
	forged := bytes.Clone(genuine)
	forged[sevOffCPUIDFam+1] = 0x11 // a Genoa, it says
	synctest.Test(t, func(t *testing.T) {
		v, err := NewGCPSEVVerifier(nil, Measurement(measurement), GCPSEVVerifierConfig{AMDRootPEM: amdChains(t, "Milan", "Genoa"), Now: func() time.Time { return day }})
		require.NoError(t, err)
		give, answered := amdKDSGetVCEKFor, make(chan struct{})
		amdKDSGetVCEKFor = func(url string, report *sevSNPReport) ([]byte, error) {
			if sevProductName(report) == "Genoa" {
				<-answered
				return nil, errors.New("AMD has no such chip")
			}
			return give(url, report)
		}
		verified := func(raw []byte) chan error {
			done := make(chan error, 1)
			go func() {
				_, err := v.Verify(raw, nonce)
				done <- err
			}()
			synctest.Wait() // it is done, or waits for the answer
			return done
		}
		of := verified(forged)
		require.Empty(t, of)
		own := verified(genuine)
		require.Len(t, own, 1, "it waits for the answer about the forged one")
		require.NoError(t, <-own)
		close(answered)
		requireIntegrityErr(t, <-of, "AMD has no such chip")
	})
}

// Every family that asks for a chip's certificate holds it to its dates, by the
// clock it is given: here to the day after the certificate's last.
func TestVerifiers_ACertificateWhoseTimeHasRunOutIsRefused(t *testing.T) {
	amd := standInForAMD(t)
	nonce := Nonce("a thirty-two byte challenger nonce!")
	end := time.Date(2033, 10, 23, 16, 9, 43, 0, time.UTC)
	amd.leaf = func(report *sevSNPReport) amdLeaf {
		l := leafOf(report)
		l.to = end
		return l
	}
	at := func(day time.Time) func() time.Time { return func() time.Time { return day } }
	const refusal = "to 2033-10-23T16:09:43Z; now is 2033-10-24T16:09:43Z"

	measurement := bytes.Repeat([]byte{0xA5}, 48)
	raw := sevReport(nonce, measurement)
	signReport(t, raw, amd.key)
	f := newAzureCGPUFixture(t)
	signReport(t, f.hcl[hclHeaderLen:hclHeaderLen+sevReportLen], amd.key)
	for _, tc := range []struct {
		family string
		verify func(now func() time.Time) error
	}{
		{"gcp-sev-snp", func(now func() time.Time) error {
			v, err := NewGCPSEVVerifier(nil, Measurement(measurement), GCPSEVVerifierConfig{AMDRootPEM: amdChains(t, "Milan"), Now: now})
			require.NoError(t, err)
			_, err = v.Verify(raw, nonce)
			return err
		}},
		{"azure-sev-snp", func(now func() time.Time) error {
			_, err := azureSEVSNPVerifier(t, f, func(c *AzureSEVSNPVerifierConfig) { c.Now = now }).Verify(f.sevsnpEvidence(t, nonce), nonce)
			return err
		}},
		{"azure-cgpu", func(now func() time.Time) error {
			f.now = now()
			_, err := azureCGPUVerifier(t, f, nil).Verify(f.evidence(t, nonce), nonce)
			return err
		}},
	} {
		require.NoError(t, tc.verify(at(end)), tc.family)
		requireIntegrityErr(t, tc.verify(at(end.AddDate(0, 0, 1))), refusal)
	}

	// The captured boot of Compute Engine, whose certificate AMD issued to
	// that same second: its verifier gives the chip's check its own clock.
	boot := loadGCEBootB(t)
	amd.fails = os.ErrDeadlineExceeded
	_, err := boot.verifier(t, func(c *GCPSEVVTPMVerifierConfig) { c.Now = at(end.AddDate(0, 0, 1)) }).Verify(boot.evidence, boot.nonce)
	requireIntegrityErr(t, err, refusal)
}
