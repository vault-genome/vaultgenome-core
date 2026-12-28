// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"fmt"
	"slices"
	"strings"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// sevSNPMeasurementSize is the size of an SEV-SNP launch measurement
// (MEASUREMENT, SHA-384).
const sevSNPMeasurementSize = 48

// pinnable are the families whose verifier is held to launch measurements
// named elsewhere than in its own entry, in the order they are said. All
// four are SEV-SNP: the chip alone on Compute Engine and on EC2, the chip
// with the vTPM that measures the system on Compute Engine and on Azure.
var pinnable = []Provider{ProviderGCPSEVSNP, ProviderGCPSEVSNPVTPM, ProviderAWSSEVSNP, ProviderAzureSEVSNP}

// PinnableProviders are the TEE families a machine can be pinned on by
// its launch measurement (VerifierSpec.Pinned).
func PinnableProviders() []Provider { return append([]Provider(nil), pinnable...) }

// Pinned is s held to measurements in place of its own pin: a report must
// attest one of them, whatever s expected and whatever it listed. What
// verifies a report of the family whatever it measures stays s's — the AMD
// chain, the KDS mirror and the VCEK cache, the TCB floor and the attack
// record's policy, the provider a VLEK must be of and, for a family that
// measures the system in its vTPM, the boots it accepts.
//
// A policy that names a machine by its launch measurement pins it with
// this: the measurement is the policy's, the anchors are those of whoever
// verifies. A family whose verifier is not held to a list of launch
// measurements is refused by name. s itself is left as it was.
func (s VerifierSpec) Pinned(measurements []Measurement) (VerifierSpec, error) {
	refuse := func(msg string) (VerifierSpec, error) {
		return VerifierSpec{}, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "tee: "+msg, nil)
	}
	supported := false
	names := make([]string, 0, len(pinnable))
	for _, p := range pinnable {
		supported = supported || p == s.Provider
		names = append(names, string(p))
	}
	if !supported {
		return refuse(fmt.Sprintf("a %s verifier is not pinned to a policy's measurements by this build (pinned: %s)", s.Provider, strings.Join(names, ", ")))
	}
	if len(measurements) == 0 {
		return refuse(fmt.Sprintf("a pinned %s verifier needs at least one measurement", s.Provider))
	}
	pins := make([]Measurement, 0, len(measurements))
	for _, m := range measurements {
		switch {
		case len(m) == 0:
			return refuse(fmt.Sprintf("a pinned %s verifier was given an empty measurement", s.Provider))
		case len(m) != sevSNPMeasurementSize:
			return refuse(fmt.Sprintf("a %s launch measurement is %d bytes; a pin of %d can match no report", s.Provider, sevSNPMeasurementSize, len(m)))
		}
		pins = append(pins, append(Measurement(nil), m...))
	}
	s.ExpectedMeasurement = pins[0]
	switch s.Provider {
	case ProviderGCPSEVSNP:
		s.GCPSEV.AcceptableMeasurements = pins
	case ProviderGCPSEVSNPVTPM:
		s.GCPSEVVTPM.SEV.AcceptableMeasurements = pins
	case ProviderAWSSEVSNP:
		s.AWSSEVSNP.SEV.AcceptableMeasurements = pins
	case ProviderAzureSEVSNP:
		s.AzureSEVSNP.AcceptableMeasurements = pins
	}
	return s, nil
}

// MachinePin is what a policy pins of one machine beside the measurements
// its report may attest (VerifierSpec.PinnedTo): the chip, where the
// family's report names it; the providers whose key may sign the report,
// where it names none; and the firmware the report must be at or above.
type MachinePin struct {
	// ChipID is the chip the report must name (CHIP_ID).
	ChipID *[64]byte
	// CSPIDs are the providers whose key may sign the report, as a VLEK's
	// CSP_ID extension spells them.
	CSPIDs []string
	// TCBFloor is held beside the verifier's own floor — its entry's, or the
	// bulletins' —, and never in its place.
	TCBFloor *SEVTCBFloor
}

// PinnedTo is s held to measurements (Pinned) and to one machine. A family
// whose report names its chip is held to that chip: an image is not a
// machine, and another machine that runs the same image attests the same
// measurement. The family whose report names no chip — EC2's, signed by the
// provider's key — is held to the providers named. The pin narrows what s
// accepts and widens nothing: a chip or a provider s's own entry does not
// accept is refused here, and the firmware floor stands beside the entry's.
// s itself is left as it was.
func (s VerifierSpec) PinnedTo(measurements []Measurement, pin MachinePin) (VerifierSpec, error) {
	s, err := s.Pinned(measurements)
	if err != nil {
		return VerifierSpec{}, err
	}
	refuse := func(msg string) (VerifierSpec, error) {
		return VerifierSpec{}, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "tee: "+msg, nil)
	}
	var pol *SEVSNPPolicy
	switch s.Provider {
	case ProviderGCPSEVSNP:
		pol = &s.GCPSEV.SEVSNP
	case ProviderGCPSEVSNPVTPM:
		pol = &s.GCPSEVVTPM.SEV.SEVSNP
	case ProviderAWSSEVSNP:
		pol = &s.AWSSEVSNP.SEV.SEVSNP
	case ProviderAzureSEVSNP:
		pol = &s.AzureSEVSNP.SEVSNP
	}
	if byProvider := s.Provider == ProviderAWSSEVSNP; byProvider {
		switch {
		case pin.ChipID != nil:
			return refuse(fmt.Sprintf("a %s report names no chip: the machine is pinned by the providers whose key may sign it, and by no chip", s.Provider))
		case len(pin.CSPIDs) == 0:
			return refuse(fmt.Sprintf("a %s machine is pinned by the providers whose key may sign its report: none was named", s.Provider))
		}
		var named []string
		for _, id := range pin.CSPIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				return refuse(fmt.Sprintf("a %s machine is pinned to a provider with no name", s.Provider))
			}
			if own := s.AWSSEVSNP.CSPIDs; len(own) == 0 || slices.Contains(own, id) {
				named = append(named, id)
			}
		}
		if len(named) == 0 {
			return refuse(fmt.Sprintf("a %s machine is pinned to providers this verifier's own entry does not accept", s.Provider))
		}
		s.AWSSEVSNP.CSPIDs = named
	} else {
		switch {
		case pin.ChipID == nil:
			return refuse(fmt.Sprintf("a %s machine is pinned by its chip (CHIP_ID): none was named", s.Provider))
		case len(pin.CSPIDs) != 0:
			return refuse(fmt.Sprintf("a %s report is signed by its chip's own key: there is no provider to pin", s.Provider))
		case len(pol.ChipIDs) > 0 && !slices.Contains(pol.ChipIDs, *pin.ChipID):
			return refuse(fmt.Sprintf("a %s machine is pinned to a chip this verifier's own entry does not accept", s.Provider))
		}
		pol.ChipIDs = [][64]byte{*pin.ChipID}
	}
	if pin.TCBFloor != nil {
		floor := *pin.TCBFloor
		if floor == (SEVTCBFloor{}) {
			return refuse(fmt.Sprintf("a %s machine is pinned to a firmware floor that names no component", s.Provider))
		}
		if was := pol.AlsoAbove; was != nil {
			floor = SEVTCBFloor{FMC: max(floor.FMC, was.FMC), BootLoader: max(floor.BootLoader, was.BootLoader), TEE: max(floor.TEE, was.TEE),
				SNP: max(floor.SNP, was.SNP), Microcode: max(floor.Microcode, was.Microcode)}
		}
		pol.AlsoAbove = &floor
	}
	return s, nil
}
