// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// inPlace lays programs of the test's in dir/bin, in place of what a
// deployment runs on the machine it is started from, and returns that folder.
// They write a line of themselves to the file ASKED. A verifier fails its
// first FAILS checks of what FAILING names. A question for this machine's
// address is answered with ADDRESS, and with an error where that is empty.
func inPlace(t *testing.T, dir string, more map[string]string) string {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	program := func(name, script string) {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+script), 0o755))
	}
	// The list of checksums is asked for first and names the five files that
	// follow, each of which holds one line.
	program("curl", `for url; do :; done
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; *) shift;; esac; done
if [ -z "$out" ]; then echo "curl $url" >> "$ASKED"; [ -n "$ADDRESS" ] || exit 22; echo "$ADDRESS"; exit 0; fi
echo bytes > "$out"
case "$out" in *checksums-v0.0.1.txt)
  sum="$( (sha256sum "$out" 2>/dev/null || shasum -a 256 "$out") | cut -d' ' -f1)"
  for f in sagvd acp-compute acpctl acp-keygen genome-worker-v0.0.1.tar.gz; do echo "$sum  $f"; done > "$out.new"; mv "$out.new" "$out";;
esac
`)
	verifier := `what="$(basename "$0")"; [ "$what" = cosign ] || what="$2"
echo "$what home=$HOME root=$TUF_ROOT" >> "$ASKED"
if [ "$what" = "$FAILING" ] && [ "$(grep -c "^$what " "$ASKED")" -le "$FAILS" ]; then echo "tuf refresh failed" >&2; exit 1; fi
`
	program("cosign", verifier+"echo 'Verified OK' >&2\n")
	program("slsa-verifier", verifier+"echo 'PASSED: SLSA verification passed' >&2\n")
	program("git", `case "$*" in *verify-tag*) echo 'Good "git" signature for a maintainer' >&2;; esac
`)
	program("sleep", `echo "waited $1" >> "$ASKED"
`)
	for name, script := range more {
		program(name, script)
	}
	return bin
}

// deployment runs the check of a release that the three deployments share
// (deploy/lib/verify-release.sh), with the programs above. It returns what
// was printed, the lines the programs wrote of themselves, and how it ended.
func deployment(t *testing.T, failing string, fails int) (out string, asked []string, err error) {
	t.Helper()
	root, dir := locateModuleRoot(t), t.TempDir()
	bin := inPlace(t, dir, nil)
	log := filepath.Join(dir, "asked")
	cmd := exec.Command("bash", "-c", `set -euo pipefail
ROOT="$PWD"; COSIGN=cosign; SLSA=slsa-verifier
say() { echo "$*"; }
die() { echo "STOPPED: $*"; exit 1; }
. deploy/lib/verify-release.sh
vg_verify_release v0.0.1 "$WORK/release" "$WORK/record"
echo VERIFIED
`)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+filepath.Join(dir, "person"),
		"WORK="+dir, "ASKED="+log, "FAILING="+failing, "FAILS="+string(rune('0'+fails)))
	raw, err := cmd.CombinedOutput()
	said, readErr := os.ReadFile(log)
	require.NoError(t, readErr, string(raw))
	return string(raw), strings.Split(strings.TrimSpace(string(said)), "\n"), err
}

// TestDeploy_TheVerifiersHaveAHomeOfTheirOwn: what cosign and slsa-verifier
// keep of Sigstore's trust root lies in the deployment's own folder. Two
// deployments begun at once from one computer renewed one copy under the
// person's home together, and one of them stopped.
func TestDeploy_TheVerifiersHaveAHomeOfTheirOwn(t *testing.T) {
	t.Parallel()
	out, asked, err := deployment(t, "", 0)
	require.NoError(t, err, out)
	require.Contains(t, out, "VERIFIED")
	require.Len(t, asked, 6, "the list, and the provenance of five files: %v", asked)
	for _, a := range asked {
		require.Regexp(t, `^\S+ home=(\S+)/release\.home root=\S+/release\.home/\.sigstore/root$`, a)
		require.NotContains(t, a, "/person")
	}
}

// TestDeploy_ATrustRootThatDidNotComeIsAskedForAgain: a check that failed is
// made three times in all, and the third failure stops the deployment with
// what the verifier said.
func TestDeploy_ATrustRootThatDidNotComeIsAskedForAgain(t *testing.T) {
	t.Parallel()
	for _, failing := range []string{"cosign", "acpctl"} {
		out, asked, err := deployment(t, failing, 2)
		require.NoErrorf(t, err, "%s failed twice: %s", failing, out)
		require.Contains(t, out, "VERIFIED")
		require.Contains(t, out, "5 of 5 provenances passed")
		require.Len(t, asked, 6+2+2, "two checks more, and a wait before each: %v", asked)
		require.Contains(t, asked, "waited 5")
		require.Contains(t, asked, "waited 10")

		out, asked, err = deployment(t, failing, 3)
		require.Errorf(t, err, "%s failed three times: %s", failing, out)
		require.NotContains(t, out, "VERIFIED")
		require.Regexp(t, `tuf refresh failed\nSTOPPED: .* could not be verified against `, out)
		require.Equal(t, 3, strings.Count(strings.Join(asked, "\n")+"\n", failing+" home="), "%v", asked)
	}
}

// TestDeploy_ARecordThatCameWholeIsKept: a deployment fetches the record from
// its guest, and keeps the copy when the list in it names every file and each
// is as the list says. So it is with every program that a person's computer has
// for it: a Mac's sha256sum takes a list with nothing in it.
func TestDeploy_ARecordThatCameWholeIsKept(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	line := func(name, text string) string { return fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(text)), name) }
	job, log := line("job.json", "{}"), line("guest.log", "a line\n")
	for what, c := range map[string]struct {
		files map[string]string
		whole bool
	}{
		"as the guest wrote it":        {map[string]string{"job.json": "{}", "guest.log": "a line\n", "sha256sums.txt": job + log}, true},
		"a list with nothing in it":    {map[string]string{"job.json": "{}", "guest.log": "a line\n", "sha256sums.txt": ""}, false},
		"no list":                      {map[string]string{"job.json": "{}", "guest.log": "a line\n"}, false},
		"nothing but the list":         {map[string]string{"sha256sums.txt": ""}, false},
		"the list ends too early":      {map[string]string{"job.json": "{}", "guest.log": "a line\n", "sha256sums.txt": job}, false},
		"a line of the list is broken": {map[string]string{"job.json": "{}", "sha256sums.txt": job + log[:40] + "\n"}, false},
		"a file did not come":          {map[string]string{"job.json": "{}", "sha256sums.txt": job + log}, false},
		"a file came in part":          {map[string]string{"job.json": "{}", "guest.log": "a li", "sha256sums.txt": job + log}, false},
	} {
		for _, program := range []string{"sha256sum", "shasum -a 256"} {
			if _, err := exec.LookPath(strings.Fields(program)[0]); err != nil {
				continue
			}
			t.Run(what+", "+program, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				for name, text := range c.files {
					require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
				}
				cmd := exec.Command("bash", "-c", `set -euo pipefail; . deploy/lib/verify-release.sh
VG_SHA256="$1"; if vg_record_whole "$2"; then echo whole; else echo not; fi`, "bash", program, dir)
				cmd.Dir = root
				raw, err := cmd.CombinedOutput()
				require.NoError(t, err, string(raw))
				require.Equal(t, map[bool]string{true: "whole\n", false: "not\n"}[c.whole], string(raw))
			})
		}
	}
	for _, cloud := range []string{"aws", "azure"} {
		script, err := os.ReadFile(filepath.Join(root, "deploy", cloud, "deploy.sh"))
		require.NoError(t, err)
		require.Regexp(t, `(?m)^if .* scp .* "\$WORK/guest" 2>/dev/null \\\n   && vg_record_whole "\$WORK/guest"; then\n  mv "\$WORK/guest" "\$REC/guest"$`, string(script), cloud)
	}
}
