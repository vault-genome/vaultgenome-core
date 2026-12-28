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
	"encoding/hex"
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
		SEV:                  GCPSEVVerifierConfig{AMDRootPEM: f.chain, VCEKCacheDir: f.cacheDir, AMDKDSURL: "http://127.0.0.1:1", AcceptableMeasurements: []Measurement{other}, SEVSNP: SEVSNPPolicy{AcceptWithout: gceBootBIsWithout}},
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
		require.ErrorContains(t, err, "(pinned: gcp-sev-snp, gcp-sev-snp-vtpm, aws-sev-snp, azure-sev-snp)", kind)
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

// pinnedToVerify builds the verifier of anchor pinned to a measurement and
// to one machine, and verifies ev with it.
func pinnedToVerify(t *testing.T, anchor VerifierSpec, ev Evidence, nonce Nonce, measurement Measurement, pin MachinePin) error {
	t.Helper()
	pinned, err := anchor.PinnedTo([]Measurement{measurement}, pin)
	require.NoError(t, err)
	v, err := BuildVerifier(pinned)
	require.NoError(t, err)
	_, err = v.Verify(ev, nonce)
	return err
}

// chipOf is the chip a report named, as the verifier's record of it says.
func chipOf(t *testing.T, d *AttestationDetail) *[64]byte {
	t.Helper()
	raw, err := hex.DecodeString(d.ChipIDHex)
	require.NoError(t, err)
	require.Len(t, raw, 64)
	var id [64]byte
	copy(id[:], raw)
	return &id
}

// A registry entry pinned to one machine (VerifierSpec.PinnedTo): a report
// of the chip the policy names passes, and the same image on another chip
// does not — an image is not a machine. On the boot captured on Compute
// Engine.
func TestVerifierSpecPinnedTo_TheChip_OnTheCapturedBoot(t *testing.T) {
	f := loadGCEBootB(t)
	anchor := VerifierSpec{Provider: ProviderGCPSEVSNPVTPM, GCPSEVVTPM: GCPSEVVTPMVerifierConfig{
		SEV:                  GCPSEVVerifierConfig{AMDRootPEM: f.chain, VCEKCacheDir: f.cacheDir, AMDKDSURL: "http://127.0.0.1:1", SEVSNP: SEVSNPPolicy{AcceptWithout: gceBootBIsWithout}},
		AcceptablePCRDigests: [][]byte{f.digest},
		Now:                  func() time.Time { return time.Date(2026, 10, 24, 17, 0, 0, 0, time.UTC) },
	}}
	unpinned, err := anchor.Pinned([]Measurement{f.measure})
	require.NoError(t, err)
	v, err := BuildVerifier(unpinned)
	require.NoError(t, err)
	_, detail, err := v.(interface {
		VerifyDetailed(Evidence, Nonce) (Measurement, *AttestationDetail, error)
	}).VerifyDetailed(f.evidence, f.nonce)
	require.NoError(t, err)
	chip := chipOf(t, detail)
	reported := detail.SEVSNP.TCB.Reported

	require.NoError(t, pinnedToVerify(t, anchor, f.evidence, f.nonce, f.measure, MachinePin{ChipID: chip}), "the chip the policy names")
	other := *chip
	other[0] ^= 1
	err = pinnedToVerify(t, anchor, f.evidence, f.nonce, f.measure, MachinePin{ChipID: &other})
	require.ErrorContains(t, err, "is not one the policy names", "the same image on another chip")

	// The firmware floor pinned for the machine: at what the chip reports,
	// and above it.
	at := SEVTCBFloor{BootLoader: reported.BootLoader, SNP: reported.SNP, Microcode: reported.Microcode}
	require.NoError(t, pinnedToVerify(t, anchor, f.evidence, f.nonce, f.measure, MachinePin{ChipID: chip, TCBFloor: &at}))
	above := at
	above.SNP++
	err = pinnedToVerify(t, anchor, f.evidence, f.nonce, f.measure, MachinePin{ChipID: chip, TCBFloor: &above})
	require.ErrorContains(t, err, "TCB floor pinned for this machine")

	// The entry's own list of chips is not widened by the pin, and the entry
	// is left as it was.
	anchor.GCPSEVVTPM.SEV.SEVSNP.ChipIDs = [][64]byte{other}
	_, err = anchor.PinnedTo([]Measurement{f.measure}, MachinePin{ChipID: chip})
	require.ErrorContains(t, err, "a chip this verifier's own entry does not accept")
	pinned, err := anchor.PinnedTo([]Measurement{f.measure}, MachinePin{ChipID: &other})
	require.NoError(t, err)
	require.Equal(t, [][64]byte{other}, pinned.GCPSEVVTPM.SEV.SEVSNP.ChipIDs)
	require.Nil(t, anchor.GCPSEVVTPM.SEV.SEVSNP.AlsoAbove)
}

// On EC2 the report names no chip, and the machine is held to the providers
// whose key may sign it. On the first capture.
func TestVerifierSpecPinnedTo_TheProvider_OnTheFirstCapture(t *testing.T) {
	stubAWSCrypto(t)
	chain := awsCapture(t, "host-a", "kds/vlek-Milan-cert_chain.pem")
	nonce := Nonce("a thirty-two byte challenger nonce!")
	env, _, measurement := awsEnvelope(t, nonce, nil)
	anchor := VerifierSpec{Provider: ProviderAWSSEVSNP, AWSSEVSNP: AWSSEVSNPVerifierConfig{SEV: GCPSEVVerifierConfig{AMDRootPEM: chain}, Now: awsCaptureDay}}

	require.NoError(t, pinnedToVerify(t, anchor, env, nonce, measurement, MachinePin{CSPIDs: []string{awsCaptureCSPID}}), "the provider the policy names")
	require.NoError(t, pinnedToVerify(t, anchor, env, nonce, measurement, MachinePin{CSPIDs: []string{"CN=cc-eu-west-1.amazonaws.com", " " + awsCaptureCSPID}}))
	err := pinnedToVerify(t, anchor, env, nonce, measurement, MachinePin{CSPIDs: []string{"CN=cc-eu-west-1.amazonaws.com"}})
	require.ErrorContains(t, err, "which the policy's csp_ids does not name", "another provider's key")

	// The entry's own providers are not widened by the pin.
	anchor.AWSSEVSNP.CSPIDs = []string{"CN=cc-eu-west-1.amazonaws.com"}
	_, err = anchor.PinnedTo([]Measurement{measurement}, MachinePin{CSPIDs: []string{awsCaptureCSPID}})
	require.ErrorContains(t, err, "providers this verifier's own entry does not accept")
	pinned, err := anchor.PinnedTo([]Measurement{measurement}, MachinePin{CSPIDs: []string{awsCaptureCSPID, "CN=cc-eu-west-1.amazonaws.com"}})
	require.NoError(t, err)
	require.Equal(t, []string{"CN=cc-eu-west-1.amazonaws.com"}, pinned.AWSSEVSNP.CSPIDs)
	require.Equal(t, []string{"CN=cc-eu-west-1.amazonaws.com"}, anchor.AWSSEVSNP.CSPIDs)
}

// On Azure the chip's report rides beside the vTPM's quote, and names its
// chip as every VCEK-signed report does. On the chip-and-vTPM fixture.
func TestVerifierSpecPinnedTo_TheChip_OnTheAzureFixture(t *testing.T) {
	f := newAzureCGPUFixture(t)
	stubAMD(t, true)
	nonce := Nonce("a custodian's word, thirty-two bytes long")
	anchor := VerifierSpec{Provider: ProviderAzureSEVSNP, AzureSEVSNP: AzureSEVSNPVerifierConfig{
		AMDRootPEM: f.chain, VCEKCacheDir: t.TempDir(), AcceptablePCRDigests: azureFixtureBoot(),
	}}
	unpinned, err := anchor.Pinned([]Measurement{f.measurement})
	require.NoError(t, err)
	v, err := BuildVerifier(unpinned)
	require.NoError(t, err)
	_, detail, err := v.(interface {
		VerifyDetailed(Evidence, Nonce) (Measurement, *AttestationDetail, error)
	}).VerifyDetailed(f.sevsnpEvidence(t, nonce), nonce)
	require.NoError(t, err)
	chip := chipOf(t, detail)

	require.NoError(t, pinnedToVerify(t, anchor, f.sevsnpEvidence(t, nonce), nonce, f.measurement, MachinePin{ChipID: chip}), "the chip the policy names")
	other := *chip
	other[63] ^= 1
	err = pinnedToVerify(t, anchor, f.sevsnpEvidence(t, nonce), nonce, f.measurement, MachinePin{ChipID: &other})
	require.ErrorContains(t, err, "is not one the policy names", "the same image on another chip")
}

// Every family that can be pinned puts the machine's pin where its verifier
// reads it; a pin the family cannot hold is refused by name.
func TestVerifierSpecPinnedTo_WhereThePinGoes(t *testing.T) {
	m := make(Measurement, 48)
	m[0] = 0xa1
	var chip [64]byte
	chip[0] = 0x33
	floor := SEVTCBFloor{SNP: 0x1E, Microcode: 0xDF}
	for kind, read := range map[Provider]func(VerifierSpec) SEVSNPPolicy{
		ProviderGCPSEVSNP:     func(s VerifierSpec) SEVSNPPolicy { return s.GCPSEV.SEVSNP },
		ProviderGCPSEVSNPVTPM: func(s VerifierSpec) SEVSNPPolicy { return s.GCPSEVVTPM.SEV.SEVSNP },
		ProviderAzureSEVSNP:   func(s VerifierSpec) SEVSNPPolicy { return s.AzureSEVSNP.SEVSNP },
	} {
		pinned, err := VerifierSpec{Provider: kind}.PinnedTo([]Measurement{m}, MachinePin{ChipID: &chip, TCBFloor: &floor})
		require.NoError(t, err, kind)
		pol := read(pinned)
		require.Equal(t, [][64]byte{chip}, pol.ChipIDs, kind)
		require.Equal(t, &floor, pol.AlsoAbove, kind)
		require.Nil(t, pol.TCBFloor, "%s: the pinned floor stands beside the entry's, not in its place", kind)
		_, err = VerifierSpec{Provider: kind}.PinnedTo([]Measurement{m}, MachinePin{})
		require.ErrorContains(t, err, "is pinned by its chip (CHIP_ID): none was named", kind)
		_, err = VerifierSpec{Provider: kind}.PinnedTo([]Measurement{m}, MachinePin{ChipID: &chip, CSPIDs: []string{"CN=a"}})
		require.ErrorContains(t, err, "there is no provider to pin", kind)
		_, err = VerifierSpec{Provider: kind}.PinnedTo([]Measurement{m}, MachinePin{ChipID: &chip, TCBFloor: &SEVTCBFloor{}})
		require.ErrorContains(t, err, "a firmware floor that names no component", kind)
	}
	pinned, err := VerifierSpec{Provider: ProviderAWSSEVSNP}.PinnedTo([]Measurement{m}, MachinePin{CSPIDs: []string{"CN=a", "CN=b"}, TCBFloor: &floor})
	require.NoError(t, err)
	require.Equal(t, []string{"CN=a", "CN=b"}, pinned.AWSSEVSNP.CSPIDs)
	require.Equal(t, &floor, pinned.AWSSEVSNP.SEV.SEVSNP.AlsoAbove)
	require.Empty(t, pinned.AWSSEVSNP.SEV.SEVSNP.ChipIDs)
	_, err = VerifierSpec{Provider: ProviderAWSSEVSNP}.PinnedTo([]Measurement{m}, MachinePin{ChipID: &chip})
	require.ErrorContains(t, err, "names no chip")
	_, err = VerifierSpec{Provider: ProviderAWSSEVSNP}.PinnedTo([]Measurement{m}, MachinePin{})
	require.ErrorContains(t, err, "none was named")
	_, err = VerifierSpec{Provider: ProviderAWSSEVSNP}.PinnedTo([]Measurement{m}, MachinePin{CSPIDs: []string{"CN=a", " "}})
	require.ErrorContains(t, err, "a provider with no name")
	// A floor the entry already holds beside its own is not lowered.
	held := VerifierSpec{Provider: ProviderGCPSEVSNP}
	held.GCPSEV.SEVSNP.AlsoAbove = &SEVTCBFloor{SNP: 0x20, BootLoader: 0x02}
	pinned, err = held.PinnedTo([]Measurement{m}, MachinePin{ChipID: &chip, TCBFloor: &floor})
	require.NoError(t, err)
	require.Equal(t, &SEVTCBFloor{BootLoader: 0x02, SNP: 0x20, Microcode: 0xDF}, pinned.GCPSEV.SEVSNP.AlsoAbove)
	require.Equal(t, &SEVTCBFloor{SNP: 0x20, BootLoader: 0x02}, held.GCPSEV.SEVSNP.AlsoAbove, "the entry is left as it was")
	// Component by component the higher stands, whichever of the two holds
	// it.
	high, low := SEVTCBFloor{FMC: 0x03, BootLoader: 0x02, TEE: 0x05, SNP: 0x20, Microcode: 0xE0}, SEVTCBFloor{FMC: 0x02, BootLoader: 0x01, TEE: 0x04, SNP: 0x1E, Microcode: 0xDF}
	for name, c := range map[string]struct{ entry, pin SEVTCBFloor }{"the entry's is the higher": {high, low}, "the pin's is the higher": {low, high}} {
		held := VerifierSpec{Provider: ProviderAzureSEVSNP}
		entry, pin := c.entry, c.pin
		held.AzureSEVSNP.SEVSNP.AlsoAbove = &entry
		pinned, err := held.PinnedTo([]Measurement{m}, MachinePin{ChipID: &chip, TCBFloor: &pin})
		require.NoError(t, err, name)
		require.Equal(t, &high, pinned.AzureSEVSNP.SEVSNP.AlsoAbove, name)
	}
	// Every family that is pinned to measurements is pinned to a machine:
	// by its chip, or by its providers.
	for _, kind := range PinnableProviders() {
		pin := MachinePin{ChipID: &chip}
		if kind == ProviderAWSSEVSNP {
			pin = MachinePin{CSPIDs: []string{"CN=a"}}
		}
		_, err := VerifierSpec{Provider: kind}.PinnedTo([]Measurement{m}, pin)
		require.NoError(t, err, kind)
	}
	// A family that is not pinned to measurements is not pinned to a machine.
	_, err = VerifierSpec{Provider: ProviderAWSNitro}.PinnedTo([]Measurement{m}, MachinePin{ChipID: &chip})
	require.ErrorContains(t, err, "is not pinned to a policy's measurements by this build")
}
