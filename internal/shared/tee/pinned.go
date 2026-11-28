// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"fmt"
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
