// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDeploy_ARecordToEachOfTwoThatBeginInOneSecond: the second a deployment
// begins in names its record. A run that finds the second taken takes the next
// one, and a record that cannot be written ends the run before a machine is made.
func TestDeploy_ARecordToEachOfTwoThatBeginInOneSecond(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	begin := func(records string) (string, error) {
		cmd := exec.Command("bash", "-c", `set -euo pipefail; . "$1"
date() { if [ -e "$RECORDS.asked" ]; then echo 20261230T003108Z; else : > "$RECORDS.asked"; echo 20261230T003107Z; fi; }
vg_second "$RECORDS"; printf %s "$STAMP"`, "begin", filepath.Join(root, "deploy", "lib", "second.sh"))
		cmd.Env = append(os.Environ(), "RECORDS="+records)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	free := filepath.Join(t.TempDir(), "records")
	stamp, err := begin(free)
	require.NoError(t, err, stamp)
	require.Equal(t, "20261230T003107Z", stamp)
	require.DirExists(t, filepath.Join(free, stamp))

	taken := filepath.Join(t.TempDir(), "records")
	require.NoError(t, os.MkdirAll(filepath.Join(taken, "20261230T003107Z"), 0o700))
	stamp, err = begin(taken)
	require.NoError(t, err, stamp)
	require.Equal(t, "20261230T003108Z", stamp)
	require.DirExists(t, filepath.Join(taken, stamp))

	closed := filepath.Join(t.TempDir(), "records")
	require.NoError(t, os.MkdirAll(closed, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(closed, "20261230T003107Z"), nil, 0o600))
	said, err := begin(closed)
	require.Error(t, err)
	require.Equal(t, filepath.Join(closed, "20261230T003107Z")+" cannot be made\n", said)

	for _, cloud := range []string{"aws", "azure", "gcp"} {
		for path, dir := range map[string]string{
			"deploy/" + cloud + "/deploy.sh":                    `"$HERE/records"`,
			"scripts/hardware-test/" + cloud + "-deploy/run.sh": `"$RAW_DIR/runs"`,
		} {
			raw, err := os.ReadFile(filepath.Join(root, path))
			require.NoError(t, err)
			require.Equal(t, 1, strings.Count(string(raw), "\nvg_second "+dir), path)
			require.NotContains(t, string(raw), `STAMP="$(date`, path)
		}
	}
}
