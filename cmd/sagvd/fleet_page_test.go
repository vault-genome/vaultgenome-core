// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// What the runbook of a fleet has the operator put on a custodian's machine
// is what this daemon takes: its configuration, also as it stands before the
// escrow key is made; the registry of whom it believes; and the list of the
// measurements it releases a share to.
func TestFleetPage_ACustodiansFiles(t *testing.T) {
	page, dir := fleettest.Page(t, "11_fleet.md"), t.TempDir()
	block := fleettest.PageBlock(t, page, "json", `"redealings_dir"`)
	cfg, err := DecodeConfig(strings.NewReader(block))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("the configuration of the page: %v", err)
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(block), &first); err != nil {
		t.Fatal(err)
	}
	cc := first["crosscloud"].(map[string]any)
	delete(cc, "key_escrow_path")
	delete(cc, "custody")
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	before, err := DecodeConfig(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if err := before.Validate(); err != nil {
		t.Errorf("the configuration of the page without key_escrow_path and custody: %v", err)
	}

	amd := filepath.Join("..", "..", "internal", "shared", "tee", "testdata", "amd")
	measured := strings.Repeat("ab", 48)
	registry := strings.NewReplacer(
		"THE MEASUREMENT OF ONE OF THEM", measured,
		"/etc/acp/amd-milan-vlek.pem", filepath.Join(amd, "kds-vlek-Genoa-cert_chain.pem"),
		"/etc/acp/amd-milan.pem", filepath.Join(amd, "kds-Milan-cert_chain.pem"),
		"/var/lib/acp/vcek", filepath.Join(dir, "vcek"),
	).Replace(fleettest.PageBlock(t, page, "json", `"verifiers"`))
	if _, err := loadVerifierRegistry(writeFile(t, dir, "verifiers.json", []byte(registry)), false); err != nil {
		t.Errorf("the registry of the page: %v", err)
	}
	allow := strings.NewReplacer("A MEASUREMENT", measured, "ANOTHER", strings.Repeat("cd", 48)).Replace(fleettest.PageBlock(t, page, "json", `"allowed"`))
	if _, err := loadAllowListPolicy(cfg.CrossCloud.PolicyVersion, writeFile(t, dir, "allow.json", []byte(allow))); err != nil {
		t.Errorf("the allow list of the page: %v", err)
	}
}
