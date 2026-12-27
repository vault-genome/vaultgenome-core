// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import "encoding/hex"

// ChipOf is the CHIP_ID the reports of this producer's machine name, in
// the lower-case hex the records print it in: what pins a server of a
// fleet to its machine beside its measurement (ADR 0044, decision 1), and
// what sev_snp.chip_ids names (ADR 0033). It is read from the report the
// producer took when it was opened. ok is false for a producer whose
// reports name no chip: a family without one, an EC2 guest — its VLEK
// signs, and CHIP_ID is zero (VLEKOf names the provider) —, or a guest
// whose policy masks the chip.
func ChipOf(p Producer) (string, bool) {
	var chip [64]byte
	switch c := p.(type) {
	case *GCPSEVProducer:
		chip = c.chipID
	case *GCPSEVVTPMProducer:
		return ChipOf(c.chip)
	case *AzureSEVSNPProducer:
		chip = c.vtpm.hcl.SNP.ChipID
	case *AzureCGPUProducer:
		chip = c.vtpm.hcl.SNP.ChipID
	default:
		return "", false
	}
	if chip == ([64]byte{}) {
		return "", false
	}
	return hex.EncodeToString(chip[:]), true
}
