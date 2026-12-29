// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A check that could not read what it checks has checked nothing, and says
// so: a list that cannot be made is no empty list, an empty list is no clean
// tree, and a file that cannot be read is no clean file. It is so on a machine
// without find, in a folder without the tree, or for a range of commits that
// git does not know.

// checksOf are the checks that read the files of the tree they run in.
var checksOf = []string{"terminology_check.sh", "license_header_check.sh", "check-records.sh"}

// checkIn runs a check of scripts/ in dir, with the programs of first, if it
// is given, found before the system's, and says what it printed and whether
// it passed.
func checkIn(t *testing.T, dir, first, script string, args ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(locateModuleRoot(t), "scripts", script)}, args...)...)
	cmd.Dir = dir
	if first != "" {
		cmd.Env = append(os.Environ(), "PATH="+first+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// treeOf is a tree with one file for each of the checks, which pass on it.
func treeOf(t *testing.T) string {
	t.Helper()
	tree := t.TempDir()
	for name, content := range map[string]string{
		"clean.go": "// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin\n// SPDX-License-Identifier: AGPL-3.0-or-later\n\npackage clean\n",
		"clean.md": "A clean page.\n",
	} {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, script := range checksOf {
		if out, passed := checkIn(t, tree, "", script); !passed || !strings.Contains(out, "PASS") {
			t.Fatalf("%s does not pass on a clean tree:\n%s", script, out)
		}
	}
	return tree
}

// failed holds that the check failed and said so.
func failed(t *testing.T, script, out string, passed bool) {
	t.Helper()
	if passed || strings.Contains(out, "PASS") || !strings.Contains(out, "FAIL") {
		t.Errorf("%s: passed %v:\n%s", script, passed, out)
	}
}

func Test_Regression_AListOfFilesThatCannotBeMadeIsNoPass(t *testing.T) {
	t.Parallel()
	tree, broken := treeOf(t), t.TempDir()
	fails, err := exec.LookPath("false")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fails, filepath.Join(broken, "find")); err != nil {
		t.Fatal(err)
	}
	for _, script := range checksOf {
		out, passed := checkIn(t, tree, broken, script)
		failed(t, script, out, passed)
	}
}

func Test_Regression_ATreeWithNothingToReadIsNoPass(t *testing.T) {
	t.Parallel()
	for _, script := range checksOf {
		out, passed := checkIn(t, t.TempDir(), "", script)
		failed(t, script, out, passed)
	}
}

func Test_Regression_AFileThatCannotBeReadIsNoPass(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	tree := treeOf(t)
	for _, name := range []string{"clean.go", "clean.md"} {
		if err := os.Chmod(filepath.Join(tree, name), 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, script := range checksOf {
		out, passed := checkIn(t, tree, "", script)
		failed(t, script, out, passed)
	}
}

func Test_Regression_ARangeOfCommitsGitCannotReadIsNoPass(t *testing.T) {
	t.Parallel()
	out, passed := checkIn(t, locateModuleRoot(t), "", "dco_check.sh", "no-such-commit..HEAD")
	failed(t, "dco_check.sh", out, passed)
}
