// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// What a report claims of its machine is read with nothing that turns on
// the moment it is read (Claimer; ADR 0042, "What a later reader cannot
// check"), for the simulated TEE and for every chip family a policy pins a
// machine on (PinnableProviders). On the same report the measurement
// Claimed reads is the one Verify gives; Claimed reads it where Verify
// cannot any more — the certificate of the chip's key not at hand and
// AMD's service silent, a key past its validity, a chain refused —; and a
// report over another nonce, or what is no report of the family, claims
// nothing.

// claimedAsVerified holds that what c claims of ev over nonce is m.
func claimedAsVerified(t *testing.T, c Claimer, ev Evidence, nonce Nonce, m Measurement) {
	t.Helper()
	claimed, err := c.Claimed(ev, nonce)
	require.NoError(t, err)
	require.True(t, claimed.Equal(m), "claimed %x, verified %x", claimed, m)
}

func TestClaimed_Simulated(t *testing.T) {
	chip, err := NewSimulated([]byte("a custodian's workload"), bytes.Repeat([]byte{0x31}, 32))
	require.NoError(t, err)
	nonce := Nonce("a statement in its canonical form, of many bytes")
	ev, err := chip.Quote(nonce)
	require.NoError(t, err)
	v := NewSimulatedVerifier(chip.PublicKey(), chip.Measurement())
	m, err := v.Verify(ev, nonce)
	require.NoError(t, err)
	claimedAsVerified(t, v, ev, nonce, m)

	// A verifier that expects another measurement refuses the report and
	// reads what it claims: whoever reads a claim holds it to its pins.
	elsewhere := NewSimulatedVerifier(chip.PublicKey(), Measurement(bytes.Repeat([]byte{0x5a}, 32)))
	_, err = elsewhere.Verify(ev, nonce)
	require.ErrorContains(t, err, "differs from expected")
	claimedAsVerified(t, elsewhere, ev, nonce, m)

	// Over another nonce, by another attestor than the one held — a policy
	// pins it with the machine —, cut short: nothing is claimed.
	_, err = v.Claimed(ev, Nonce("another statement in its canonical form"))
	require.ErrorContains(t, err, "nonce mismatch")
	other, err := NewSimulated([]byte("a custodian's workload"), bytes.Repeat([]byte{0x32}, 32))
	require.NoError(t, err)
	require.True(t, other.Measurement().Equal(chip.Measurement()), "the same workload, another attestor")
	_, err = NewSimulatedVerifier(other.PublicKey(), chip.Measurement()).Claimed(ev, nonce)
	require.Error(t, err, "a report is held to the attestor the policy pins")
	_, err = v.Claimed(ev[:len(ev)-1], nonce)
	require.ErrorContains(t, err, "truncated")
}

// The chip's report of the captured GCE boot, which gcp-sev-snp verifies as
// it is — the VCEK the guest fetched beside it, AMD's chain, the
// signature.
func TestClaimed_GCPSEVSNP(t *testing.T) {
	f := loadGCEBootB(t)
	var env gcpSEVVTPMEvidence
	require.NoError(t, json.Unmarshal(f.evidence, &env))
	report := Evidence(env.Report)
	with := func(cacheDir string) *GCPSEVVerifier {
		v, err := NewGCPSEVVerifier(nil, f.measure, GCPSEVVerifierConfig{AMDRootPEM: f.chain, VCEKCacheDir: cacheDir, AMDKDSURL: "http://127.0.0.1:1", Now: gceBootBDay, SEVSNP: SEVSNPPolicy{AcceptWithout: gceBootBIsWithout}})
		require.NoError(t, err)
		return v
	}
	v := with(f.cacheDir)
	m, err := v.Verify(report, f.nonce)
	require.NoError(t, err)
	require.True(t, m.Equal(f.measure))
	claimedAsVerified(t, v, report, f.nonce, m)

	// The VCEK not at hand, and AMD's service does not answer.
	silent := with(t.TempDir())
	_, err = silent.Verify(report, f.nonce)
	requireIntegrityErr(t, err, "fetch VCEK")
	claimedAsVerified(t, silent, report, f.nonce, m)

	other := append(Nonce(nil), f.nonce...)
	other[0] ^= 1
	_, err = v.Claimed(report, other)
	requireIntegrityErr(t, err, "REPORT_DATA does not bind")
	_, err = v.Claimed(report[:sevReportLen-1], f.nonce)
	requireIntegrityErr(t, err, "parse report")
}

func TestClaimed_GCPSEVSNPVTPM(t *testing.T) {
	f := loadGCEBootB(t)
	v := f.verifier(t, nil)
	m, err := v.Verify(f.evidence, f.nonce)
	require.NoError(t, err)
	claimedAsVerified(t, v, f.evidence, f.nonce, m)

	// The VCEK not at hand and AMD's service silent; hours before the validity
	// of the certificate Google gave the vTPM's key; seven years on, the one
	// AMD gave the chip's key past its own.
	silent := f.verifier(t, func(c *GCPSEVVTPMVerifierConfig) { c.SEV.VCEKCacheDir = t.TempDir() })
	_, err = silent.Verify(f.evidence, f.nonce)
	requireIntegrityErr(t, err, "fetch VCEK")
	claimedAsVerified(t, silent, f.evidence, f.nonce, m)
	for _, at := range []struct {
		now  time.Time
		want string
	}{
		{time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC), "AK"},
		{time.Date(2033, 11, 1, 0, 0, 0, 0, time.UTC), "the VCEK is valid from 2026-10-23T16:09:43Z to 2033-10-23T16:09:43Z; now is 2033-11-01T00:00:00Z"},
	} {
		v := f.verifier(t, func(c *GCPSEVVTPMVerifierConfig) { c.Now = func() time.Time { return at.now } })
		_, err = v.Verify(f.evidence, f.nonce)
		requireIntegrityErr(t, err, at.want)
		claimedAsVerified(t, v, f.evidence, f.nonce, m)
	}

	other := append(Nonce(nil), f.nonce...)
	other[0] ^= 1
	_, err = v.Claimed(f.evidence, other)
	requireIntegrityErr(t, err, "REPORT_DATA does not bind")
	var env gcpSEVVTPMEvidence
	require.NoError(t, json.Unmarshal(f.evidence, &env))
	_, err = v.Claimed(Evidence(env.Report), f.nonce)
	requireIntegrityErr(t, err, "envelope")
	// The same report in the other family's envelope, whose report field
	// has the same name.
	aws, err := json.Marshal(awsSEVSNPEvidence{Schema: AWSSEVSNPEvidenceSchema, Report: env.Report})
	require.NoError(t, err)
	_, err = v.Claimed(Evidence(aws), f.nonce)
	requireIntegrityErr(t, err, "envelope")
}

// The first EC2 capture's report, REPORT_DATA written for the nonce, with
// the VLEK the host gave beside it: its validity is checked as it is, the
// signature and the chain stubbed (awsEnvelope).
func TestClaimed_AWSSEVSNP(t *testing.T) {
	stubAWSCrypto(t)
	chain := awsCapture(t, "host-a", "kds/vlek-Milan-cert_chain.pem")
	nonce := Nonce("a statement in its canonical form, of many bytes")
	ev, _, measurement := awsEnvelope(t, nonce, nil)
	at := func(day time.Time) *AWSSEVSNPVerifier {
		v, err := NewAWSSEVSNPVerifier(nil, measurement, AWSSEVSNPVerifierConfig{SEV: GCPSEVVerifierConfig{AMDRootPEM: chain}, Now: func() time.Time { return day }})
		require.NoError(t, err)
		return v
	}
	v := at(awsCaptureDay())
	m, err := v.Verify(ev, nonce)
	require.NoError(t, err)
	claimedAsVerified(t, v, ev, nonce, m)

	// Two years on the VLEK is past its validity; and a chain AMD's root
	// does not vouch for.
	stale := at(awsCaptureDay().AddDate(2, 0, 0))
	_, err = stale.Verify(ev, nonce)
	requireIntegrityErr(t, err, "valid from")
	claimedAsVerified(t, stale, ev, nonce, m)
	verifyAMDChainVLEK = func([]byte, []byte) error { return errors.New("not AMD's") }
	_, err = v.Verify(ev, nonce)
	requireIntegrityErr(t, err, "AMD chain")
	claimedAsVerified(t, v, ev, nonce, m)

	_, err = v.Claimed(ev, Nonce("another statement in its canonical form"))
	requireIntegrityErr(t, err, "REPORT_DATA does not bind")
	var env awsSEVSNPEvidence
	require.NoError(t, json.Unmarshal(ev, &env))
	_, err = v.Claimed(Evidence(env.Report), nonce)
	requireIntegrityErr(t, err, "envelope")
	vtpm, err := json.Marshal(gcpSEVVTPMEvidence{Schema: GCPSEVVTPMEvidenceSchema, Report: env.Report})
	require.NoError(t, err)
	_, err = v.Claimed(Evidence(vtpm), nonce)
	requireIntegrityErr(t, err, "envelope")
}

// The azure-sev-snp fixture: a synthetic HCL report whose REPORT_DATA names
// a test attestation key, and the vTPM's quotes by that key. The chip's
// report does not bind the nonce: the quote does, by the key the report
// vouches for.
func TestClaimed_AzureSEVSNP(t *testing.T) {
	f := newAzureCGPUFixture(t)
	nonce := Nonce("a return-path challenge, thirty-two bytes")
	stubAMD(t, true)
	v := azureSEVSNPVerifier(t, f, nil)
	ev := f.sevsnpEvidence(t, nonce)
	m, err := v.Verify(ev, nonce)
	require.NoError(t, err)
	require.True(t, m.Equal(f.measurement))
	claimedAsVerified(t, v, ev, nonce, m)

	// A report the chip's key does not verify, as AMD's chain gives it.
	stubAMD(t, false)
	_, err = v.Verify(ev, nonce)
	requireIntegrityErr(t, err, "report signature")
	claimedAsVerified(t, v, ev, nonce, m)

	_, err = v.Claimed(ev, Nonce("some other challenge of enough bytes"))
	requireIntegrityErr(t, err, "TPM quote does not bind challenger nonce")
	challenge := tpmQuoteExtraDataFor(nonce)
	msg, sig := f.quote(t, challenge[:])
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sum := sha256.Sum256(msg)
	forged, err := rsa.SignPKCS1v15(rand.Reader, other, crypto.SHA256, sum[:])
	require.NoError(t, err)
	byAnother, err := json.Marshal(azureSEVSNPEvidence{Schema: AzureSEVSNPEvidenceSchema, HCLReport: f.hcl, QuoteMessage: msg, QuoteSignature: forged})
	require.NoError(t, err)
	_, err = v.Claimed(Evidence(byAnother), nonce)
	requireIntegrityErr(t, err, "does not verify under the attestation key")
	hcl := append([]byte(nil), f.hcl...)
	hcl[len(hcl)-5] ^= 0x01
	unvouched, err := json.Marshal(azureSEVSNPEvidence{Schema: AzureSEVSNPEvidenceSchema, HCLReport: hcl, QuoteMessage: msg, QuoteSignature: sig})
	require.NoError(t, err)
	_, err = v.Claimed(Evidence(unvouched), nonce)
	requireIntegrityErr(t, err, "not the SHA-256 of the runtime data")
	_, err = v.Claimed(Evidence(f.hcl), nonce)
	requireIntegrityErr(t, err, "envelope")
	// azure-cgpu's envelope names its parts as this family's does.
	_, err = v.Claimed(f.evidence(t, nonce), nonce)
	requireIntegrityErr(t, err, "envelope")
}

// wrapping is a verifier around another, as the metrics recorder is.
type wrapping struct{ Verifier }

func (w wrapping) Unwrap() Verifier { return w.Verifier }

// claimless verifies, and reads no claims.
type claimless struct{}

func (claimless) Verify(Evidence, Nonce) (Measurement, error) {
	return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "claimless", nil)
}

// ClaimerOf finds the Claimer under the wrappers around a verifier, and
// none where there is none.
func TestClaimerOf_LooksThroughWrappers(t *testing.T) {
	chip, err := NewSimulated([]byte("a custodian's workload"), bytes.Repeat([]byte{0x31}, 32))
	require.NoError(t, err)
	nonce := Nonce("a statement in its canonical form, of many bytes")
	ev, err := chip.Quote(nonce)
	require.NoError(t, err)
	v := NewSimulatedVerifier(chip.PublicKey(), chip.Measurement())
	require.Equal(t, Claimer(v), ClaimerOf(v))
	c := ClaimerOf(wrapping{wrapping{v}})
	require.NotNil(t, c, "two wrappers around a verifier that reads claims")
	claimedAsVerified(t, c, ev, nonce, chip.Measurement())
	require.Nil(t, ClaimerOf(claimless{}))
	require.Nil(t, ClaimerOf(wrapping{claimless{}}))
	require.Nil(t, ClaimerOf(nil))
}
