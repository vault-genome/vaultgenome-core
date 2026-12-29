// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// sealKeysOutput is what `acp-compute seal-keys` prints.
type sealKeysOutput struct {
	TEE            string        `json:"tee"`
	MeasurementHex string        `json:"measurement_hex"`
	Sealer         string        `json:"sealer"`
	Sealed         []tee.KeyFile `json:"sealed"`
	AlreadySealed  []tee.KeyFile `json:"already_sealed,omitempty"`
}

// keyFiles are the daemon's key files, which seal-keys seals and the daemon
// opens, each under the setting that names it.
func keyFiles(cfg Config) []tee.KeyFile {
	// The signing key's length follows its suite (ADR 0031); the config
	// is validated before this runs.
	signingSuite, _ := cfg.Keys.WorkerSigning.signatureSuite()
	files := []tee.KeyFile{
		{Name: "keys.worker_signing.seed_path", Path: cfg.Keys.WorkerSigning.SeedPath, Len: signingSuite.KeyFileSize()},
		{Name: "keys.session_sealing.material_path", Path: cfg.Keys.SessionSealing.MaterialPath, Len: crypto.AES256KeySize},
	}
	if cfg.Vault.TLS.Enabled && cfg.Vault.TLS.ClientKey != "" {
		files = append(files, tee.KeyFile{Name: "vault.tls.client_key", Path: cfg.Vault.TLS.ClientKey})
	}
	if v := cfg.TEE.Peer.Verifier; v.delegated() && v.ClientKeyPath != "" {
		files = append(files, tee.KeyFile{Name: "tee.peer.verifier.client_key_path", Path: v.ClientKeyPath})
	}
	return files
}

// runSealKeysCmd implements `acp-compute seal-keys -config <path>`: the key files the
// config names are sealed to this host's TEE where they lie (ADR 0023,
// tee.SealKeyFiles). The simulated TEE's own identity (tee.seed_path) is no key
// file and is not touched.
func runSealKeysCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("acp-compute seal-keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to acp-compute JSON config (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if configPath == "" {
		return errors.New("seal-keys: -config required")
	}
	cfg, err := LoadConfigFile(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("seal-keys: config validation: %w", err)
	}
	mat, err := LoadMaterials(cfg, shared_time.NewSystemClock())
	if err != nil {
		return err
	}
	defer mat.Store.Zeroize()
	sealer, closer, kind, err := tee.SealerFor(mat.Producer, tee.SealerOptions{Mode: cfg.TEE.SealerMode(), SEVGuestDevice: cfg.TEE.SEVDevice(), TPM2ToolsDir: cfg.TEE.TPM2ToolsDir, VTPMSealPCRs: cfg.TEE.VTPMSealPCRs})
	if err != nil {
		return fmt.Errorf("seal-keys: %w", err)
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}
	if kind == tee.SealerKindSimulated {
		fmt.Fprintln(stderr, "seal-keys: SIMULATED TEE: the keys are sealed under a key derived from the simulated measurement, with no hardware behind it; development and tests only")
	}
	measurement := mat.Producer.Measurement()
	out := sealKeysOutput{TEE: string(mat.Provider), MeasurementHex: hex.EncodeToString(measurement), Sealer: string(kind)}
	out.Sealed, out.AlreadySealed, err = tee.SealKeyFiles(keyFiles(cfg), "", tee.SealOfHost(sealer, kind, mat.Provider, measurement), durable.Replace)
	if err != nil {
		return fmt.Errorf("seal-keys: %w", err)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
