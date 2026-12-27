// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The fleet-ring kit writes a server's configuration for the family of its
// machine's chip (scripts/hardware-test/fleet-ring/server.sh, config). A
// workstation's run is of simulated chips, and a configuration this program
// refuses for a family of real ones would be found on machines that are
// paid for: every family the kit's machines are of is written here, and the
// program takes each.
func TestFleetRingKit_ItsServersConfigurationIsTakenForEveryFamily(t *testing.T) {
	script, err := filepath.Abs("../../scripts/hardware-test/fleet-ring/server.sh")
	require.NoError(t, err)
	for _, family := range []string{"simulated", "gcp-sev-snp", "gcp-sev-snp-vtpm", "aws-sev-snp", "azure-sev-snp"} {
		t.Run(family, func(t *testing.T) {
			home := t.TempDir()
			cmd := exec.Command("bash", script, "config")
			cmd.Dir = home
			cmd.Env = append(os.Environ(), "VG_INDEX=2", "VG_BIN="+home, "VG_TEE="+family, "VG_ADDR=203.0.113.7", "VG_PORTS=8443 8080")
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", out)
			cfg, err := LoadConfigFile(filepath.Join(home, "config.json"))
			require.NoError(t, err)
			require.NoError(t, cfg.Validate())
			require.Equal(t, family, cfg.TEE.Provider)
		})
	}
}
