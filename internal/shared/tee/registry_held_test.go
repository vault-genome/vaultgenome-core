// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/test/heldtest"
)

// What an entry of the registry says of a peer is held by the verifier the
// entry gives, or the entry is refused: for every setting, and every kind.
func TestRegistryEntry_EverySettingIsHeldOrRefused(t *testing.T) {
	heldtest.Reader{
		Section: tee.RegistryEntry{},
		Kinds: []tee.Provider{tee.ProviderSimulated, tee.ProviderGCPSEVSNP, tee.ProviderGCPSEVSNPVTPM, tee.ProviderAWSSEVSNP, tee.ProviderAzureSEVSNP,
			tee.ProviderAzureCGPU, tee.ProviderGCPTDX, tee.ProviderAWSNitro},
		Names: map[string]string{"measurement_path": "expected_measurement_hex", "public_key_path": "attestor_pubkey_path"},
		Says:  "verifier_registry[0].",
		Build: func(t *testing.T, entry []byte) (tee.Verifier, error) {
			path := filepath.Join(t.TempDir(), "registry.json")
			if err := os.WriteFile(path, []byte(`{"verifiers":[`+string(entry)+`]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			specs, err := tee.LoadRegistrySpecs(path, true)
			if err != nil {
				return nil, err
			}
			return tee.BuildVerifier(specs[0].Spec)
		},
	}.Hold(t)
}
