// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"fmt"
	"slices"
	"strings"
)

// Setting is a field of a file, or a flag, that says what a verifier holds
// its peer to: an entry of the verifier registry has them, and the pin of a
// console's pass, each under a name of its own.
type Setting struct {
	Name string
	Set  bool
	// Of are the kinds of TEE whose verifier reads it.
	Of []Provider
}

// ReadBy refuses the first of settings that is set and that a verifier of
// kind does not read. A policy written down for a chip that nobody holds to
// it is worse than none: its author believes in it.
func ReadBy(kind Provider, settings []Setting) error {
	for _, s := range settings {
		if !s.Set || slices.Contains(s.Of, kind) {
			continue
		}
		kinds := make([]string, len(s.Of))
		for i, k := range s.Of {
			kinds[i] = string(k)
		}
		return fmt.Errorf("%s applies to %s only, not %s", s.Name, strings.Join(kinds, ", "), kind)
	}
	return nil
}

// The kinds of TEE whose verifiers read the same settings.
var (
	// KindsWithVCEK are the ones whose report a SEV-SNP chip signs with the
	// key AMD issues for that chip: the report names the chip, and AMD's
	// service has the certificate.
	KindsWithVCEK = []Provider{ProviderGCPSEVSNP, ProviderGCPSEVSNPVTPM, ProviderAzureSEVSNP, ProviderAzureCGPU}
	// KindsOnSEVSNP are the ones whose report comes from a SEV-SNP chip,
	// whoever signs it: EC2's is signed under a VLEK, which travels with the
	// report, and names no chip.
	KindsOnSEVSNP = append(slices.Clone(KindsWithVCEK), ProviderAWSSEVSNP)
	// KindsWithBoot are the ones whose vTPM says which system booted.
	KindsWithBoot = []Provider{ProviderGCPSEVSNPVTPM, ProviderAzureSEVSNP, ProviderAzureCGPU}
	// KindsOnGCEVTPM is the one whose vTPM's key Google certifies.
	KindsOnGCEVTPM = []Provider{ProviderGCPSEVSNPVTPM}
	// KindsOnTDX is the one whose quote Intel's documents are asked about.
	KindsOnTDX = []Provider{ProviderGCPTDX}
)
