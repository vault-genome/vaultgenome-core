// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"regexp"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// The configuration the runbook of a fleet gives a server is one this daemon
// takes on every family of chips a fleet's server can be of; on Azure with
// the registers of the boot the page names, as it says.
func TestFleetPage_AServersConfiguration(t *testing.T) {
	page := fleettest.Page(t, "11_fleet.md")
	block := fleettest.PageBlock(t, page, "json", `"model_dir"`)
	registers := regexp.MustCompile(`sha256:[0-9,]+`).FindString(page)
	for _, kind := range tee.PinnableProviders() {
		if !strings.Contains(page, "`"+string(kind)+"`") {
			t.Errorf("the page does not name %s, which a fleet's server can be of", kind)
		}
		cfg, err := DecodeConfig(strings.NewReader(block))
		if err != nil {
			t.Fatal(err)
		}
		cfg.TEE.Provider = string(kind)
		if kind == tee.ProviderAzureSEVSNP {
			cfg.TEE.VTPMQuotePCRs, cfg.TEE.VTPMSealPCRs = registers, registers
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		if ring := cfg.Genome.Ring; ring.Server != 2 || ring.Train == nil || ring.Answer == nil || !cfg.Genome.Gate.Required {
			t.Errorf("%s: %+v", kind, ring)
		}
	}
}
