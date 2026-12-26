// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A release stops at a command that fails, inside a pipe too. GitHub runs a
// step whose shell is not named by `bash -e`, to which a pipe is as good as
// its last command, and one whose shell is named by `bash -eo pipefail`.
// Until 2026-12-26 the job that builds and signs a release named none, and
// it made the list of the applications in a pipe: one that was not there
// would have been left out, and the release would have gone on without it.

// releaseStep is a step of release.yml that runs a script.
type releaseStep struct {
	job, name, script string
	named             bool // its job names the shell
}

// releaseJob is the line a job of a workflow begins with.
var releaseJob = regexp.MustCompile(`^  ([a-z][a-z0-9-]*):$`)

// releaseSteps reads the steps of release.yml that run a script. The file is
// read as text, like the rest of what holds it (TestInvariant_11).
func releaseSteps(t *testing.T) []releaseStep {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), ".github", "workflows", "release.yml"))
	require.NoError(t, err)
	_, jobs, found := strings.Cut(string(raw), "\njobs:\n")
	require.True(t, found, "release.yml names no jobs")
	var steps []releaseStep
	var at releaseStep
	lines := strings.Split(jobs, "\n")
	for i := 0; i < len(lines); i++ {
		if m := releaseJob.FindStringSubmatch(lines[i]); m != nil {
			at = releaseStep{job: m[1]}
		}
		if strings.HasPrefix(strings.Join(lines[i:min(i+3, len(lines))], "\n")+"\n", "    defaults:\n      run:\n        shell: bash\n") {
			at.named = true
		}
		if name, ok := strings.CutPrefix(lines[i], "      - name: "); ok {
			at.name = name
		}
		script, ok := strings.CutPrefix(lines[i], "        run: ")
		if !ok {
			continue
		}
		if script == "|" {
			var b strings.Builder
			for ; i+1 < len(lines) && (lines[i+1] == "" || strings.HasPrefix(lines[i+1], "          ")); i++ {
				b.WriteString(strings.TrimPrefix(lines[i+1], "          ") + "\n")
			}
			script = b.String()
		}
		step := at
		step.script = script
		steps = append(steps, step)
	}
	return steps
}

// TestInvariant_11c_AReleaseStopsInsideAPipe holds every step of the release
// that has more than one command to a shell that does.
func TestInvariant_11c_AReleaseStopsInsideAPipe(t *testing.T) {
	t.Parallel()
	steps := releaseSteps(t)
	require.Greater(t, len(steps), 15, "the steps of release.yml are not read")
	for _, s := range steps {
		if strings.Contains(s.script, "\n") && !s.named {
			require.Truef(t, strings.HasPrefix(s.script, "set -euo pipefail\n"),
				"release.yml, %s, %q: its job names no shell, and it does not begin with set -euo pipefail: a command that fails inside a pipe does not stop it", s.job, s.name)
		}
	}
}

// TestInvariant_11d_NoApplicationIsLeftOut runs the step that takes the
// console's applications into a release, as the release runs it: with all
// four it lists them, and without any one of them, or with a program in it
// that is not the one built here, it stops.
func TestInvariant_11d_NoApplicationIsLeftOut(t *testing.T) {
	t.Parallel()
	var step releaseStep
	for _, s := range releaseSteps(t) {
		if s.name == "The applications hold the programs built here" {
			step = s
		}
	}
	require.NotEmpty(t, step.script, "release.yml has no step that takes the applications in")
	shell := []string{"-e"}
	if step.named {
		shell = []string{"--noprofile", "--norc", "-eo", "pipefail"}
	}
	made := []string{
		"macos/Vault-Genome-v1.2.3.dmg", "windows/Vault-Genome-v1.2.3-setup.exe",
		"linux-amd64/vault-genome_1.2.3_amd64.deb", "linux-arm64/vault-genome_1.2.3_arm64.deb",
	}
	run := func(t *testing.T, without, program string) (list, said string, passed bool) {
		dir := t.TempDir()
		write := func(name, content string) {
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
		}
		for _, app := range made {
			system := filepath.Dir(app)
			write("bin/vgconsole-"+system, system)
			sum := sha256.Sum256([]byte(system))
			if program == system {
				sum = sha256.Sum256([]byte("another"))
			}
			write(fmt.Sprintf("apps/app-%s/programs-%s.sha256", system, system), fmt.Sprintf("%x *vgconsole-%s\n", sum, system))
			if app != without {
				write("apps/app-"+app, app)
			}
		}
		write("env", "")
		write("step.sh", step.script)
		cmd := exec.Command("bash", append(shell, filepath.Join(dir, "step.sh"))...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GITHUB_ENV="+filepath.Join(dir, "env"))
		out, err := cmd.CombinedOutput()
		env, readErr := os.ReadFile(filepath.Join(dir, "env"))
		require.NoError(t, readErr)
		return string(env), string(out), err == nil
	}

	list, said, passed := run(t, "", "")
	require.Truef(t, passed, "the four applications are not taken:\n%s", said)
	for _, app := range made {
		require.Contains(t, strings.Fields(strings.TrimPrefix(list, "RELEASE_APPS=")), filepath.Base(app))
	}
	for _, app := range made {
		_, said, passed := run(t, app, "")
		require.Falsef(t, passed, "without %s the release goes on:\n%s", app, said)
		require.Contains(t, said, "not made: ")
		_, said, passed = run(t, "", filepath.Dir(app))
		require.Falsef(t, passed, "with another program in %s the release goes on:\n%s", app, said)
	}
}
