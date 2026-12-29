// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// started runs deploy/<cloud>/deploy.sh as a person does who says no to its
// question, in a copy of the scripts and with programs of the test's in
// place of the cloud's and the verifiers'. address is what this machine's is
// said to be, or empty where nobody says. It returns what was printed, what
// the programs were asked, and how it ended.
func started(t *testing.T, cloud, address string, more ...string) (out, asked string, err error) {
	t.Helper()
	root, dir := locateModuleRoot(t), t.TempDir()
	for _, of := range []string{cloud, "lib"} {
		require.NoError(t, os.CopyFS(filepath.Join(dir, "deploy", of), os.DirFS(filepath.Join(root, "deploy", of))))
	}
	bin := inPlace(t, dir, map[string]string{
		// No stack, no group and no machine of that name is there yet.
		"aws": `echo "aws $*" >> "$ASKED"
case "$*" in *describe-stacks*) exit 255;; *get-caller-identity*) echo somebody;; esac
`,
		"az": `echo "az $*" >> "$ASKED"
case "$*" in "group show"*|"vm show"*) exit 3;; "account show"*) echo "a subscription";; version*) echo 2;; esac
`,
	})
	key := filepath.Join(dir, "key")
	require.NoError(t, os.WriteFile(key, nil, 0o600))
	require.NoError(t, os.WriteFile(key+".pub", []byte("ssh-ed25519 AAAA somebody\n"), 0o600))
	cmd := exec.Command("bash", append([]string{filepath.Join(dir, "deploy", cloud, "deploy.sh"), "--tag", "v0.0.1", "--ssh-key", key + ".pub"}, more...)...)
	cmd.Dir, cmd.Stdin = dir, strings.NewReader("n\n")
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+dir,
		"ASKED="+filepath.Join(dir, "asked"), "ADDRESS="+address, "FAILING=", "FAILS=0")
	raw, err := cmd.CombinedOutput()
	said, readErr := os.ReadFile(filepath.Join(dir, "asked"))
	require.NoError(t, readErr, string(raw))
	return string(raw), string(said), err
}

// TestDeploy_OpensSSHToWhomItKnows: port 22 of the machine that a deployment
// makes is opened to the machine that deploys it, or to whom the person names.
// Where this machine's address is not to be had the deployment stops and says
// what to pass, and has made nothing: it never opens the port to everybody by
// itself. Neither does it make anything before the person has said yes.
func TestDeploy_OpensSSHToWhomItKnows(t *testing.T) {
	t.Parallel()
	for _, cloud := range []string{"aws", "azure"} {
		t.Run(cloud, func(t *testing.T) {
			t.Parallel()
			out, asked, err := started(t, cloud, "203.0.113.7")
			require.NoError(t, err, out)
			require.Contains(t, out, "ssh from 203.0.113.7/32")
			require.Contains(t, out, "not deployed")
			require.NotContains(t, asked, " create", "nothing is made before the person says yes")

			out, asked, err = started(t, cloud, "203.0.113.7", "--ssh-from", "198.51.100.0/24")
			require.NoError(t, err, out)
			require.Contains(t, out, "ssh from 198.51.100.0/24")
			require.NotContains(t, asked, "curl ", "nobody is asked for an address that is given")

			for _, says := range []string{"", "<html>203.0.113.7</html>", "2001:db8::7", "203.0.113"} {
				out, asked, err = started(t, cloud, says, "--yes")
				require.Errorf(t, err, "%q: %s", says, out)
				require.Contains(t, out, "pass --ssh-from <address>/32")
				require.NotContains(t, out, "ssh from ")
				require.NotContains(t, asked, " create")
			}
		})
	}
}

// TestDeploy_AButtonAsksWhoMayReachSSH: whoever deploys from the cloud's own
// console types who may reach port 22. The templates have no answer ready.
func TestDeploy_AButtonAsksWhoMayReachSSH(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]struct{ list, parameter, answer string }{
		"deploy/aws/template.json":      {"Parameters", "SshSourceCidr", "Default"},
		"deploy/azure/azuredeploy.json": {"parameters", "sshSourcePrefix", "defaultValue"},
	} {
		raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), name))
		require.NoError(t, err)
		var template map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &template))
		var parameters map[string]map[string]any
		require.NoError(t, json.Unmarshal(template[want.list], &parameters))
		require.Contains(t, parameters, want.parameter, name)
		require.NotContains(t, parameters[want.parameter], want.answer, name)
	}
}

// TestDeploy_GoogleGoesWhereItIsTold: a machine at Google stands in a network
// of the project's, and that network's rules say who reaches it. The person
// is told which network before they say yes, and can name another: a project
// that has no network "default" has no other way in.
func TestDeploy_GoogleGoesWhereItIsTold(t *testing.T) {
	t.Parallel()
	google := func(t *testing.T, answer string, more ...string) (out, asked string, err error) {
		root, dir := locateModuleRoot(t), t.TempDir()
		for _, of := range []string{"gcp", "lib"} {
			require.NoError(t, os.CopyFS(filepath.Join(dir, "deploy", of), os.DirFS(filepath.Join(root, "deploy", of))))
		}
		bin := inPlace(t, dir, map[string]string{"gcloud": `echo "gcloud $*" >> "$ASKED"
case "$*" in *"instances create"*) echo "no such right" >&2; exit 1;; "services list"*) echo compute.googleapis.com;; version*) echo 1;; esac
`})
		cmd := exec.Command("bash", append([]string{filepath.Join(dir, "deploy", "gcp", "deploy.sh"), "--tag", "v0.0.1", "--project", "p", "--zone", "z"}, more...)...)
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(answer)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+dir,
			"ASKED="+filepath.Join(dir, "asked"), "ADDRESS=", "FAILING=", "FAILS=0")
		raw, err := cmd.CombinedOutput()
		said, readErr := os.ReadFile(filepath.Join(dir, "asked"))
		require.NoError(t, readErr, string(raw))
		return string(raw), string(said), err
	}

	out, asked, err := google(t, "n\n")
	require.NoError(t, err, out)
	require.Contains(t, out, "in the project's network default, whose firewall rules say who reaches its port 22")
	require.Contains(t, out, "not deployed")
	require.NotContains(t, asked, "instances create", "nothing is made before the person says yes")

	out, asked, err = google(t, "y\n")
	require.Error(t, err)
	require.Contains(t, out, "could not create vaultgenome in z")
	require.Contains(t, asked, "instances create vaultgenome")
	require.NotContains(t, asked, "--subnet")

	out, asked, err = google(t, "", "--subnet", "mine", "--yes")
	require.Error(t, err)
	require.Contains(t, out, "in the project's subnet mine, whose firewall rules")
	require.Contains(t, asked, " --subnet mine ")
}

// TestDeploy_TheBootIsHeld: where the key files are sealed to the vTPM they
// open under the boot they were sealed in alone. The guest keeps what that
// boot is made of from the image's own upgrades before it reboots onto it, in
// the same way on both clouds, and does not go on where it cannot.
func TestDeploy_TheBootIsHeld(t *testing.T) {
	t.Parallel()
	var held string
	for _, cloud := range []string{"azure", "gcp"} {
		raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), "deploy", cloud, "guest.sh"))
		require.NoError(t, err)
		guest := string(raw)
		from := strings.Index(guest, "\nhold_boot() {\n")
		require.Positive(t, from, cloud)
		function := guest[from+1 : from+strings.Index(guest[from:], "\n}\n")+3]
		if held == "" {
			held = function
		}
		require.Equal(t, held, function, "the two guests hold the same things")
		use, reboot := strings.Index(guest, "hold_boot || fail "), strings.Index(guest, "sleep 3; reboot")
		require.Positive(t, use, cloud)
		require.Less(t, use, reboot, "%s: the boot is held before the machine starts on it", cloud)
	}

	run := func(t *testing.T, installed string, refusals int) (list, asked string, err error) {
		dir := t.TempDir()
		bin := inPlace(t, dir, map[string]string{
			"dpkg-query": `printf '%s' "$INSTALLED"; exit 1` + "\n",
			"apt-mark": `echo "apt-mark $*" >> "$ASKED"
[ "$(grep -c '^apt-mark ' "$ASKED")" -gt "$REFUSALS" ]
`,
		})
		cmd := exec.Command("bash", "-uc", `apt_free() { echo free >> "$ASKED"; }
retry() { local n; for n in 1 2 3; do "$@" && return 0; done; return 1; }
`+held+"hold_boot")
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"OUT="+dir, "ASKED="+filepath.Join(dir, "asked"), "INSTALLED="+installed, fmt.Sprint("REFUSALS=", refusals))
		_, err = cmd.CombinedOutput()
		names, _ := os.ReadFile(filepath.Join(dir, "held.txt"))
		said, _ := os.ReadFile(filepath.Join(dir, "asked"))
		return string(names), string(said), err
	}
	const some = "installed linux-image-gcp\nnot-installed linux-image\nconfig-files linux-image-6.8.0-1\ninstalled shim-signed\n"
	list, asked, err := run(t, some, 0)
	require.NoError(t, err)
	require.Equal(t, "linux-image-gcp\nshim-signed\n", list)
	require.Equal(t, "free\napt-mark hold linux-image-gcp shim-signed\n", asked)
	_, asked, err = run(t, some, 2)
	require.NoError(t, err, "the lock of the packages may be taken for a moment")
	require.Equal(t, 3, strings.Count(asked, "apt-mark hold linux-image-gcp shim-signed\n"))
	_, _, err = run(t, some, 9)
	require.Error(t, err)
	_, asked, err = run(t, "not-installed linux-image\n", 0)
	require.Error(t, err, "a machine whose kernel is nobody's package is not one to seal keys on")
	require.NotContains(t, asked, "apt-mark")
}

// TestDeploy_PowerCutsDoNotStopAzuresMachine: a TPM takes a power cut for a
// wrong guess at a password, and Azure's locks at the third in a row, with the
// key of the system disk in it. The guest widens that guard as soon as it has
// the tools, and does not go on where it cannot.
func TestDeploy_PowerCutsDoNotStopAzuresMachine(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), "deploy", "azure", "guest.sh"))
	require.NoError(t, err)
	guest := string(raw)
	from := strings.Index(guest, "\nwiden_guard() {")
	require.Positive(t, from)
	function := guest[from+1 : from+1+strings.Index(guest[from+1:], "\n")+1]
	tools, use, reboot := strings.Index(guest, "retry apt_install tpm2-tools || fail "), strings.Index(guest, "\n  widen_guard || fail "), strings.Index(guest, "sleep 3; reboot")
	require.Positive(t, tools)
	require.Less(t, tools, use, "the guard is widened once the tools are there")
	require.Less(t, use, reboot, "and before the machine starts on the boot its keys are sealed in")

	run := func(t *testing.T, refusals int) (string, error) {
		dir := t.TempDir()
		bin := inPlace(t, dir, map[string]string{
			"tpm2_dictionarylockout": `echo "$*" >> "$ASKED"
[ "$(wc -l < "$ASKED")" -gt "$REFUSALS" ]
`,
		})
		cmd := exec.Command("bash", "-uc", `retry() { local n; for n in 1 2 3; do "$@" && return 0; done; return 1; }
`+function+"widen_guard")
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"ASKED="+filepath.Join(dir, "asked"), fmt.Sprint("REFUSALS=", refusals))
		_, err := cmd.CombinedOutput()
		said, _ := os.ReadFile(filepath.Join(dir, "asked"))
		return string(said), err
	}
	const asked = "--setup-parameters --max-tries=32 --recovery-time=600 --lockout-recovery-time=1000\n"
	said, err := run(t, 0)
	require.NoError(t, err)
	require.Equal(t, asked, said)
	said, err = run(t, 2)
	require.NoError(t, err, "another program may have the TPM for a moment")
	require.Equal(t, strings.Repeat(asked, 3), said)
	_, err = run(t, 9)
	require.Error(t, err)
}
