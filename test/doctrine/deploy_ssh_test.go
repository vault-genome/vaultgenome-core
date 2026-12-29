// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"encoding/json"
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
