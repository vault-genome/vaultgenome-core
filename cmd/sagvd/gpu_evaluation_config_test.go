// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A peer entry that asks for "own" is admitted at validation (the
// verifier verifies the manifests' signatures); a revocation setting
// without an evaluation of our own is refused there, before any
// handshake.
func TestConfig_AdmitsOwnGPUEvaluationAndValidatesRevocation(t *testing.T) {
	c := minimalValidConfig()
	c.TEE.Provider = "azure-cgpu"
	c.TEE.GPUAttestCommand = []string{"gpu-token"}
	c.TEE.Peer = PeerTEEConfig{Provider: "azure-cgpu", MeasurementPath: "/m", AMDCertChainPath: "/c", GPUPolicy: &tee.GPUPolicyConfig{Evaluation: "own"}}
	if err := c.Validate(); err != nil {
		require.NotContains(t, err.Error(), "gpu_policy.evaluation")
	}
	c.TEE.Peer.GPUPolicy = &tee.GPUPolicyConfig{Evaluation: "nras", Revocation: "ocsp"}
	require.ErrorContains(t, c.Validate(), "gpu_policy.revocation")
}
