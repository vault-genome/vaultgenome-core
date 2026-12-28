// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A challenge of fewer than 16 bytes is refused by every family: by whoever
// quotes for it, before a chip is asked, and by whoever verifies, before a
// certificate is. So nobody who asks for a quote has to look at its length.
func TestEveryFamilyRefusesAShortNonce(t *testing.T) {
	boot, err := json.Marshal(gcpSEVVTPMEvidence{Schema: GCPSEVVTPMEvidenceSchema})
	require.NoError(t, err)
	families := map[Provider]struct {
		quotes   Producer
		verifies Verifier
	}{
		ProviderSimulated:     {&Simulated{}, &SimulatedVerifier{}},
		ProviderAWSNitro:      {&AWSNitroProducer{}, &AWSNitroVerifier{}},
		ProviderAzureSGX:      {&AzureSGXProducer{}, &AzureSGXVerifier{}},
		ProviderGCPSEVSNP:     {&GCPSEVProducer{}, &GCPSEVVerifier{}},
		ProviderIntelSGXDCAP:  {&IntelSGXProducer{}, &IntelSGXVerifier{}},
		ProviderGCPTDX:        {&GCPTDXProducer{}, &GCPTDXVerifier{}},
		ProviderAzureCGPU:     {&AzureCGPUProducer{}, &AzureCGPUVerifier{}},
		ProviderAzureSEVSNP:   {&AzureSEVSNPProducer{}, &AzureSEVSNPVerifier{}},
		ProviderGCPSEVSNPVTPM: {&GCPSEVVTPMProducer{}, &GCPSEVVTPMVerifier{chip: &GCPSEVVerifier{}}},
		ProviderAWSSEVSNP:     {&AWSSEVSNPProducer{chip: &GCPSEVProducer{}}, &AWSSEVSNPVerifier{}},
	}
	for _, p := range AllProviders() {
		t.Run(string(p), func(t *testing.T) {
			require.Contains(t, families, p, "nobody asks this family")
			_, quoted := families[p].quotes.Quote(make(Nonce, 15))
			_, verified := families[p].verifies.Verify(boot, make(Nonce, 15))
			for _, err := range []error{quoted, verified} {
				require.ErrorContains(t, err, "nonce")
				require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural), "%v", err)
			}
		})
	}
}
