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

// The weekly mutation run is named as evidence for a control (VG-020). From
// September to December 2026 it changed nothing and asked nothing: its tool
// refused an argument it was given, a pipe hid that, and every run was green
// within a minute. A run that asked nothing fails now, and this holds it to
// that, with programs in the place of go and of the tool.

// mutationTree is a tree with the run's script, its make target and a list of
// packages, and programs that answer by the package's name.
func mutationTree(t *testing.T, floors string) (run func(program string, args ...string) (string, bool), table func() string) {
	t.Helper()
	root, tree := locateModuleRoot(t), t.TempDir()
	write := func(name, content string) {
		t.Helper()
		at := filepath.Join(tree, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(at), 0o750))
		require.NoError(t, os.WriteFile(at, []byte(content), 0o700))
	}
	for _, name := range []string{"Makefile", "scripts/mutation.sh"} {
		raw, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		write(name, string(raw))
	}
	write("scripts/mutation_floors.txt", "# a list\n"+floors)
	write("bin/go", `#!/bin/sh
case "$*" in
  "test "*fails*) echo "FAIL $3 0.1s"; exit 1 ;;
  "test "*slow*)  echo "ok $3 1.001s" ;;
  "test "*empty*) echo "? $3 [no test files]" ;;
  *)              echo "ok $3 1.000s" ;;
esac
`)
	write("bin/go-mutesting", `#!/bin/sh
echo "$*" >> asked
case "$*" in
  *=false*|*refused*) echo 'bool flag --debug cannot have an argument'; exit 1 ;;
  *nothing*) echo 'The mutation score is 0.000000 (0 passed, 0 failed, 0 duplicated, 0 skipped, total is 0)' ;;
  *) echo 'FAIL "/tmp/x.go.1" with checksum c0ffee'
     echo 'The mutation score is 0.750000 (3 passed, 1 failed, 2 duplicated, 1 skipped, total is 5)' ;;
esac
touch report.json
`)
	path := filepath.Join(tree, "bin") + ":/usr/bin:/bin"
	run = func(program string, args ...string) (string, bool) {
		cmd := exec.Command(program, args...)
		cmd.Dir = tree
		cmd.Env = append(os.Environ(), "PATH="+path, "MUTATION_SECONDS=3")
		out, err := cmd.CombinedOutput()
		return string(out), err == nil
	}
	table = func() string {
		raw, err := os.ReadFile(filepath.Join(tree, "dist", "mutation.txt"))
		require.NoError(t, err)
		require.NoFileExists(t, filepath.Join(tree, "report.json"))
		return string(raw)
	}
	return run, table
}

func TestMutationRun_FailsWhereNothingWasAsked(t *testing.T) {
	t.Parallel()
	run, table := mutationTree(t, "internal/good 75\ninternal/other 70\n")
	out, passed := run("make", "-s", "mutation")
	require.True(t, passed, out)
	require.Equal(t, "internal/good has 3 of 4 changes noticed, 75 %\ninternal/other has 3 of 4 changes noticed, 75 %\n", table())
	// The tool is given the package, and not what stands under it.
	asked, _ := run("cat", "asked")
	require.Equal(t, "--exec-timeout=3 ./internal/good/\n--exec-timeout=3 ./internal/other/\n", asked)

	// What one package scored is not taken for the score of the next.
	for name, says := range map[string]string{
		"internal/refused": "its tests were asked nothing: bool flag --debug cannot have an argument",
		"internal/nothing": "its tests were asked nothing: The mutation score is 0.000000",
		"internal/fails":   "its tests were asked nothing: FAIL ./internal/fails/",
		"internal/slow":    "its tests were asked nothing: ok ./internal/slow/ 1.001s",
		"internal/empty":   "its tests were asked nothing: ? ./internal/empty/",
	} {
		out, passed := run("bash", "scripts/mutation.sh", "internal/good", name)
		require.False(t, passed, out)
		require.Contains(t, table(), "internal/good has 3 of 4 changes noticed, 75 %\n"+name+": FAIL: "+says)
		require.Contains(t, out, "mutation: FAIL: 1 of 2\n")
	}
}

func TestMutationRun_HoldsAPackageToItsFloor(t *testing.T) {
	t.Parallel()
	run, table := mutationTree(t, "internal/good 76\ninternal/good/one.go 75\n")
	out, passed := run("make", "-s", "mutation-quick", "PKG=internal/good")
	require.False(t, passed, out)
	require.Equal(t, "internal/good: FAIL: 3 of 4 changes noticed, fewer than 76 %\n", table())
	// Without a package's name it would ask about all of them, for hours.
	for _, none := range [][]string{{}, {"PKG="}} {
		out, passed = run("make", append([]string{"-s", "mutation-quick"}, none...)...)
		require.False(t, passed, out)
		require.Contains(t, out, "name a package")
		require.NotContains(t, out, "== ", "nothing is run")
	}
	out, passed = run("bash", "scripts/mutation.sh", "internal/unlisted", "internal/good/one.go")
	require.True(t, passed, out)
	require.Contains(t, table(), "internal/good/one.go has 3 of 4 changes noticed, 75 %\n")

	run, _ = mutationTree(t, "")
	out, passed = run("bash", "scripts/mutation.sh")
	require.False(t, passed)
	require.Contains(t, out, "names nothing")
}

// The weekly run makes a job of each name on the list, and asks there about
// that one alone.
func TestMutationRun_EachNameOnTheListHasItsJob(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), ".github", "workflows", "mutation.yml"))
	require.NoError(t, err)
	runs := func(step string) string {
		t.Helper()
		_, after, is := strings.Cut(string(raw), "- name: "+step+"\n")
		require.True(t, is, step)
		_, command, runs := strings.Cut(after, "        run: ")
		require.True(t, runs, step)
		command, _, _ = strings.Cut(command, "\n")
		return command
	}
	for _, line := range []string{
		"        id: read",
		"      all: ${{ steps.read.outputs.all }}",
		"    needs: list",
		"      fail-fast: false",
		"        what: ${{ fromJSON(needs.list.outputs.all) }}",
		"          WHAT: ${{ matrix.what }}",
	} {
		require.Contains(t, string(raw), "\n"+line+"\n")
	}

	run, table := mutationTree(t, "internal/good 75\ninternal/other 70\n")
	out, passed := run("bash", "-c", "GITHUB_OUTPUT=said; "+runs("Read what is asked about")+"; cat said")
	require.True(t, passed, out)
	require.Equal(t, `all=["internal/good","internal/other"]`+"\n", out)
	out, passed = run("bash", "-c", "WHAT=internal/other; "+runs("Run mutation testing"))
	require.True(t, passed, out)
	require.Equal(t, "internal/other has 3 of 4 changes noticed, 75 %\n", table())
}

// What the list names is there, and the page says what is asked of it.
func TestMutationRun_TheListAndThePageAgree(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	list, err := os.ReadFile(filepath.Join(root, "scripts", "mutation_floors.txt"))
	require.NoError(t, err)
	page, err := os.ReadFile(filepath.Join(root, "docs", "testing", "mutation_testing.md"))
	require.NoError(t, err)
	listed := 0
	for line := range strings.Lines(string(list)) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		listed++
		fields := strings.Fields(line)
		require.Len(t, fields, 2, line)
		_, err := os.Stat(filepath.Join(root, filepath.FromSlash(fields[0])))
		require.NoError(t, err)
		require.Contains(t, string(page), "| `"+fields[0]+"` | "+fields[1]+" % |")
	}
	require.Positive(t, listed)
}
