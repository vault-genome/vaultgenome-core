// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDeploy_ShowsTheStepTheGuestIsAt: while deploy.sh waits for the guest's
// record it shows the last step on the serial console, whole and alone. The
// console holds bytes that are no text and the lines of others, each cloud has
// its own words before the guest's, and a step may not have come yet.
func TestDeploy_ShowsTheStepTheGuestIsAt(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	show := func(console, width string) string {
		serial := filepath.Join(t.TempDir(), "serial.txt")
		require.NoError(t, os.WriteFile(serial, []byte(console), 0o600))
		cmd := exec.Command("bash", "-c", `set -euo pipefail; . "$1"; vg_show_step "$2"`, "show", filepath.Join(root, "deploy", "lib", "console.sh"), serial)
		cmd.Env = append(os.Environ(), "COLUMNS="+width, "LC_ALL=en_US.UTF-8")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return string(out)
	}
	for _, c := range []struct{ console, says string }{
		{"[   31.2] cloud-init[1093]: == the network, then packages\r\n[   40.7] cloud-init[1093]: == the worker runtime from the hash-pinned locks\r\n[   41.0] audit: done\r\n",
			"the worker runtime from the hash-pinned locks"},
		{"== the gate job over the Return Path\r\n\x00\x00\x00\x00[    0.000000] Linux version 6.8\r\n\xe2\x80 login: ", "the gate job over the Return Path"},
		{`2026-12-29T03:52:29Z host google_metadata_script_runner[1028]: Metadata key("startup-script"), command("/bin/bash"): == the daemons as systemd services` + "\r\n",
			"the daemons as systemd services"},
		{"\xff== the first genome: a LoRA fine-tune\xff, sealed\r\n", "the first genome: a LoRA fine-tune\xff, sealed"},
		{"== emit\r\n\r\n===VG-DEPLOY-BEGIN=== 20261229T194224Z size=28048 lines=370 copy=1\r\nQlpoOTFB\r\n", "emit"},
	} {
		require.Equal(t, "\r  "+c.says+"\033[K", show(c.console, "200"), "%q", c.console)
	}
	require.Equal(t, "\r  the gate jo\033[K", show("== the gate job over the Return Path\r\n", "15"))
	require.Empty(t, show("[    0.000000] Linux version 6.8\r\n", "200"))
	require.Empty(t, show("", "200"))

	for _, cloud := range []string{"aws", "azure", "gcp"} {
		raw, err := os.ReadFile(filepath.Join(root, "deploy", cloud, "deploy.sh"))
		require.NoError(t, err)
		require.Equal(t, 1, strings.Count(string(raw), "\n  vg_show_step \"$SERIAL\"\n"), cloud)
		guest, err := os.ReadFile(filepath.Join(root, "deploy", cloud, "guest.sh"))
		require.NoError(t, err)
		steps := regexp.MustCompile(`(?m)^ *step "(.*)`).FindAllStringSubmatch(string(guest), -1)
		require.NotEmpty(t, steps, cloud)
		for _, step := range steps {
			require.Regexp(t, "^[a-z]", step[1], "%s: a step is found by the small letter it begins with", cloud)
		}
	}
}

// TestDeploy_AStepIsOnTheConsole: no one else carries each step there. At
// Google the system's log no longer reaches the console once new packages have
// restarted it; at Azure the guest goes on after its reboot as a service. At
// Amazon the whole script is cloud-init's, whose output is on the console.
func TestDeploy_AStepIsOnTheConsole(t *testing.T) {
	t.Parallel()
	for _, cloud := range []string{"azure", "gcp"} {
		raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), "deploy", cloud, "guest.sh"))
		require.NoError(t, err)
		_, function, found := strings.Cut(string(raw), "\nstep() {")
		require.True(t, found, cloud)
		function, _, _ = strings.Cut(function, "\n")
		require.Equal(t, 1, strings.Count(function, "/dev/ttyS0"), cloud)
		dir := t.TempDir()
		console := filepath.Join(dir, "console")
		cmd := exec.Command("bash", "-uc", "step() {"+strings.ReplaceAll(function, "/dev/ttyS0", `"$CONSOLE"`)+"\nstep the gate job")
		cmd.Env = append(os.Environ(), "OUT="+dir, "CONSOLE="+console)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err)
		steps, err := os.ReadFile(filepath.Join(dir, "steps.txt"))
		require.NoError(t, err)
		said, err := os.ReadFile(console)
		require.NoError(t, err)
		for _, s := range []string{string(out), string(steps), string(said)} {
			require.Equal(t, "== the gate job\n", s, cloud)
		}
	}
}
