// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Test_AJobTakesItsPackagesFromUbuntuAlone: a machine of GitHub's comes with
// sources of packages beside Ubuntu's, Microsoft's among them, and apt-get
// update fails when one of them does not answer. Nothing here is installed from
// them, so a job there, which needs sudo for it, leaves them out before it asks:
// a release's build stands on it. A container has its own sources alone.
func Test_AJobTakesItsPackagesFromUbuntuAlone(t *testing.T) {
	t.Parallel()
	root, asked := locateModuleRoot(t), 0
	require.NoError(t, filepath.WalkDir(filepath.Join(root, ".github"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yml") {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		before := ""
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "sudo apt-get update") {
				asked++
				require.Equalf(t, "sudo find /etc/apt/sources.list.d -type f ! -name ubuntu.sources -delete", before, "%s:%d", p, i)
			}
			before = strings.TrimSpace(line)
		}
		return nil
	}))
	require.NotZero(t, asked, "no job asks for packages")
}
