// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// The worker reads the GPU policy of its vault as the vault reads the
// worker's: any of the three evaluations, and nothing that only an
// evaluation of its own reads where there is none.
func TestConfig_ReadsTheGPUPolicyAsTheVaultDoes(t *testing.T) {
	c := goodConfig()
	c.TEE.Peer = PeerTEEConfig{Provider: "azure-cgpu", MeasurementPath: "/m", AMDCertChainPath: "/c", PCRDigests: []string{testPCRDigestHex}}
	for _, ok := range []*tee.GPUPolicyConfig{nil, {}, {Evaluation: "nras", HWModels: []string{"GH100"}}, {Evaluation: "both", Revocation: "off"},
		{Evaluation: "own", RIMCacheDir: "/rim", Revocation: "ocsp", OCSPURL: "http://ocsp.example"}} {
		c.TEE.Peer.GPUPolicy = ok
		require.NoError(t, c.Validate(), ok)
	}
	for want, bad := range map[string]*tee.GPUPolicyConfig{
		"tee.peer.gpu_policy.evaluation":    {Evaluation: "nvidia-plus"},
		"tee.peer.gpu_policy.revocation":    {Evaluation: "nras", Revocation: "ocsp"},
		"tee.peer.gpu_policy.rim_cache_dir": {RIMCacheDir: "/rim"},
	} {
		c.TEE.Peer.GPUPolicy = bad
		require.ErrorContains(t, c.Validate(), want)
	}
}
