// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

// A registry entry pinned to a policy's measurements (VerifierSpec.Pinned):
// the family's verifier, with the entry's anchors, accepts a report at one
// of the measurements the policy names and at no other — whatever the entry
// itself expected. On the bytes each family's own tests stand on: the boot
// captured on Compute Engine for gcp-sev-snp-vtpm, the first capture on EC2
// for aws-sev-snp, the chip-and-vTPM fixture for azure-sev-snp.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// anotherMeasurement is m with one bit turned: a launch the policy does not
// name.
func anotherMeasurement(m Measurement) Measurement {
	o := append(Measurement(nil), m...)
	o[0] ^= 1
	return o
}

// pinnedVerify builds the verifier of anchor pinned to measurements and
// verifies ev with it.
func pinnedVerify(t *testing.T, anchor VerifierSpec, ev Evidence, nonce Nonce, measurements ...Measurement) (Measurement, error) {
	t.Helper()
	pinned, err := anchor.Pinned(measurements)
	require.NoError(t, err)
	v, err := BuildVerifier(pinned)
	require.NoError(t, err)
	return v.Verify(ev, nonce)
}

func TestVerifierSpecPinned_GCPSEVSNPVTPM_OnTheCapturedBoot(t *testing.T) {
	f := loadGCEBootB(t)
	other := anotherMeasurement(f.measure)
	// The entry expects a launch of its own, and lists it: neither counts
	// beside what the policy pins.
	anchor := VerifierSpec{Provider: ProviderGCPSEVSNPVTPM, ExpectedMeasurement: other, GCPSEVVTPM: GCPSEVVTPMVerifierConfig{
		SEV:                  GCPSEVVerifierConfig{AMDRootPEM: f.chain, VCEKCacheDir: f.cacheDir, AMDKDSURL: "http://127.0.0.1:1", AcceptableMeasurements: []Measurement{other}},
		AcceptablePCRDigests: [][]byte{f.digest},
		Now:                  func() time.Time { return time.Date(2026, 10, 24, 17, 0, 0, 0, time.UTC) },
	}}

	m, err := pinnedVerify(t, anchor, f.evidence, f.nonce, other, f.measure)
	require.NoError(t, err, "the captured boot at a measurement the policy pins")
	require.True(t, m.Equal(f.measure))

	_, err = pinnedVerify(t, anchor, f.evidence, f.nonce, other)
	require.ErrorContains(t, err, "not in acceptable set", "a measurement the policy does not pin")

	// The entry's own pin does not let a report through.
	anchor.ExpectedMeasurement = f.measure
	anchor.GCPSEVVTPM.SEV.AcceptableMeasurements = []Measurement{f.measure}
	_, err = pinnedVerify(t, anchor, f.evidence, f.nonce, other)
	require.ErrorContains(t, err, "not in acceptable set", "the entry's own measurement is not the policy's")
	require.Equal(t, []Measurement{f.measure}, anchor.GCPSEVVTPM.SEV.AcceptableMeasurements, "pinning leaves the entry as it was")

	// What verifies a report whatever it measures stays the entry's: the
	// boot the vTPM measured.
	boot := append([]byte(nil), f.digest...)
	boot[0] ^= 1
	anchor.GCPSEVVTPM.AcceptablePCRDigests = [][]byte{boot}
	_, err = pinnedVerify(t, anchor, f.evidence, f.nonce, f.measure)
	require.ErrorContains(t, err, "is not in the acceptable set", "another boot than the entry names")
}

func TestVerifierSpecPinned_AWSSEVSNP_OnTheFirstCapture(t *testing.T) {
	stubAWSCrypto(t)
	chain := awsCapture(t, "host-a", "kds/vlek-Milan-cert_chain.pem")
	nonce := Nonce("a thirty-two byte challenger nonce!")
	env, _, measurement := awsEnvelope(t, nonce, nil)
	other := anotherMeasurement(measurement)
	anchor := VerifierSpec{Provider: ProviderAWSSEVSNP, ExpectedMeasurement: other, AWSSEVSNP: AWSSEVSNPVerifierConfig{
		SEV: GCPSEVVerifierConfig{AMDRootPEM: chain, AcceptableMeasurements: []Measurement{other}}, CSPIDs: []string{awsCaptureCSPID}, Now: awsCaptureDay,
	}}

	m, err := pinnedVerify(t, anchor, env, nonce, other, measurement)
	require.NoError(t, err, "the captured report at a measurement the policy pins")
	require.True(t, m.Equal(measurement))

	_, err = pinnedVerify(t, anchor, env, nonce, other)
	require.ErrorContains(t, err, "not in acceptable set", "a measurement the policy does not pin")

	anchor.ExpectedMeasurement = measurement
	anchor.AWSSEVSNP.SEV.AcceptableMeasurements = []Measurement{measurement}
	_, err = pinnedVerify(t, anchor, env, nonce, other)
	require.ErrorContains(t, err, "not in acceptable set", "the entry's own measurement is not the policy's")

	// The provider whose VLEK it must be stays the entry's.
	anchor.AWSSEVSNP.CSPIDs = []string{"CN=cc-eu-west-1.amazonaws.com"}
	_, err = pinnedVerify(t, anchor, env, nonce, measurement)
	require.ErrorContains(t, err, "which the policy's csp_ids does not name")
}

func TestVerifierSpecPinned_AzureSEVSNP_OnTheChipAndVTPMFixture(t *testing.T) {
	f := newAzureCGPUFixture(t)
	stubAMD(t, true)
	nonce := Nonce("a custodian's word, thirty-two bytes long")
	other := anotherMeasurement(f.measurement)
	anchor := VerifierSpec{Provider: ProviderAzureSEVSNP, ExpectedMeasurement: other, AzureSEVSNP: AzureSEVSNPVerifierConfig{
		AMDRootPEM: f.chain, VCEKCacheDir: t.TempDir(), AcceptablePCRDigests: azureFixtureBoot(), AcceptableMeasurements: []Measurement{other},
	}}

	m, err := pinnedVerify(t, anchor, f.sevsnpEvidence(t, nonce), nonce, other, f.measurement)
	require.NoError(t, err, "the fixture's report at a measurement the policy pins")
	require.True(t, m.Equal(f.measurement))

	_, err = pinnedVerify(t, anchor, f.sevsnpEvidence(t, nonce), nonce, other)
	require.ErrorContains(t, err, "not in acceptable set", "a measurement the policy does not pin")

	anchor.ExpectedMeasurement = f.measurement
	anchor.AzureSEVSNP.AcceptableMeasurements = []Measurement{f.measurement}
	_, err = pinnedVerify(t, anchor, f.sevsnpEvidence(t, nonce), nonce, other)
	require.ErrorContains(t, err, "not in acceptable set", "the entry's own measurement is not the policy's")

	// The boot stays the entry's: on Azure the launch measurement is the
	// paravisor's, and only the vTPM measures the system (ADR 0037).
	anchor.AzureSEVSNP.AcceptablePCRDigests = [][]byte{make([]byte, 32)}
	_, err = pinnedVerify(t, anchor, f.sevsnpEvidence(t, nonce), nonce, f.measurement)
	require.Error(t, err, "another boot than the entry names")
}

// Every family that can be pinned puts the policy's measurements where its
// verifier reads them, and the others are refused by name.
func TestVerifierSpecPinned_WhereTheMeasurementsGo(t *testing.T) {
	a, b := make(Measurement, 48), make(Measurement, 48)
	a[0], b[0] = 0xa1, 0xb2
	pins := []Measurement{a, b}
	for _, tc := range []struct {
		kind Provider
		got  func(VerifierSpec) []Measurement
	}{
		{ProviderGCPSEVSNP, func(s VerifierSpec) []Measurement { return s.GCPSEV.AcceptableMeasurements }},
		{ProviderGCPSEVSNPVTPM, func(s VerifierSpec) []Measurement { return s.GCPSEVVTPM.SEV.AcceptableMeasurements }},
		{ProviderAWSSEVSNP, func(s VerifierSpec) []Measurement { return s.AWSSEVSNP.SEV.AcceptableMeasurements }},
		{ProviderAzureSEVSNP, func(s VerifierSpec) []Measurement { return s.AzureSEVSNP.AcceptableMeasurements }},
	} {
		pinned, err := VerifierSpec{Provider: tc.kind}.Pinned(pins)
		require.NoError(t, err, tc.kind)
		require.Equal(t, tc.kind, pinned.Provider)
		require.True(t, pinned.ExpectedMeasurement.Equal(a), "%s: the first pin is the one a single-measurement reader sees", tc.kind)
		require.Equal(t, pins, tc.got(pinned), tc.kind)
	}
	require.Equal(t, []Provider{ProviderGCPSEVSNP, ProviderGCPSEVSNPVTPM, ProviderAWSSEVSNP, ProviderAzureSEVSNP}, PinnableProviders())

	// The list the caller gave is not the list the verifier keeps.
	pinned, err := VerifierSpec{Provider: ProviderGCPSEVSNP}.Pinned(pins)
	require.NoError(t, err)
	pins[1] = a
	require.True(t, pinned.GCPSEV.AcceptableMeasurements[1].Equal(b))

	for _, kind := range []Provider{ProviderSimulated, ProviderGCPTDX, ProviderAzureCGPU, ProviderAWSNitro, ProviderAzureSGX, ProviderIntelSGXDCAP, Provider("abacus")} {
		_, err := VerifierSpec{Provider: kind}.Pinned([]Measurement{a})
		require.ErrorContains(t, err, "is not pinned to a policy's measurements by this build", kind)
		require.ErrorContains(t, err, "gcp-sev-snp, gcp-sev-snp-vtpm, aws-sev-snp, azure-sev-snp", kind)
	}
	_, err = VerifierSpec{Provider: ProviderGCPSEVSNP}.Pinned(nil)
	require.ErrorContains(t, err, "at least one measurement")
	_, err = VerifierSpec{Provider: ProviderGCPSEVSNP}.Pinned([]Measurement{a, nil})
	require.ErrorContains(t, err, "an empty measurement")
	// An SEV-SNP launch measurement is 48 bytes: a pin of another length
	// can match no report, and is said before anything runs.
	for _, kind := range PinnableProviders() {
		_, err = VerifierSpec{Provider: kind}.Pinned([]Measurement{a, make(Measurement, 32)})
		require.ErrorContains(t, err, "launch measurement is 48 bytes; a pin of 32 can match no report", kind)
	}
}
