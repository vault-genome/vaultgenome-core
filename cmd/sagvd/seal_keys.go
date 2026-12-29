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

// sealKeysOutput is what `sagvd seal-keys` prints.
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
	// The signing keys' lengths follow their suites (ADR 0031): the
	// 32-byte seed of ed25519 and ml-dsa-87, any length for the PKCS#8 PEM
	// of ecdsa-p384-sha384. The config is validated before this runs.
	authSuite, _ := cfg.Keys.AuthoritySigning.signatureSuite()
	files := []tee.KeyFile{
		{Name: "keys.authority_signing.seed_path", Path: cfg.Keys.AuthoritySigning.SeedPath, Len: authSuite.KeyFileSize()},
		{Name: "keys.session_sealing.material_path", Path: cfg.Keys.SessionSealing.MaterialPath, Len: crypto.AES256KeySize},
	}
	if cfg.Keys.AuditSigning.SeedPath != "" {
		auditSuite, _ := cfg.Keys.AuditSigning.signatureSuite()
		files = append(files, tee.KeyFile{Name: "keys.audit_signing.seed_path", Path: cfg.Keys.AuditSigning.SeedPath, Len: auditSuite.KeyFileSize()})
	}
	if cfg.Vault.TLS.Enabled && cfg.Vault.TLS.ServerKey != "" {
		files = append(files, tee.KeyFile{Name: "vault.tls.server_key", Path: cfg.Vault.TLS.ServerKey})
	}
	if cfg.CrossCloud.TransportTLS.Enabled && cfg.CrossCloud.TransportTLS.ClientKey != "" {
		files = append(files, tee.KeyFile{Name: "crosscloud.transport_tls.client_key", Path: cfg.CrossCloud.TransportTLS.ClientKey})
	}
	if cfg.CrossCloud.Custody.TLS.Enabled && cfg.CrossCloud.Custody.TLS.ServerKey != "" {
		files = append(files, tee.KeyFile{Name: "crosscloud.custody.tls.server_key", Path: cfg.CrossCloud.Custody.TLS.ServerKey})
	}
	if cfg.CrossCloud.TransportBearerTokenFile != "" {
		files = append(files, tee.KeyFile{Name: "crosscloud.transport_bearer_token_file", Path: cfg.CrossCloud.TransportBearerTokenFile})
	}
	if v := cfg.TEE.Peer.Verifier; v.delegated() && v.ClientKeyPath != "" {
		files = append(files, tee.KeyFile{Name: "tee.peer.verifier.client_key_path", Path: v.ClientKeyPath})
	}
	if cfg.HTTPAPI.BearerTokenFile != "" {
		files = append(files, tee.KeyFile{Name: "http_api.bearer_token_file", Path: cfg.HTTPAPI.BearerTokenFile})
	}
	return files
}

// runSealKeysCmd implements `sagvd seal-keys -config <path>`: the key files the
// config names are sealed to this host's TEE where they lie (ADR 0023,
// tee.SealKeyFiles). The simulated TEE's own identity (tee.seed_path) is no key
// file and is not touched.
func runSealKeysCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sagvd seal-keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to sagvd JSON config (required)")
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
	mat, err := LoadMaterials(cfg.withoutEscrowKey(), shared_time.NewSystemClock())
	if err != nil {
		return err
	}
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	sealer, err := mat.TEESealer()
	if err != nil {
		return err
	}
	kind, err := mat.SealerKind()
	if err != nil {
		return err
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
