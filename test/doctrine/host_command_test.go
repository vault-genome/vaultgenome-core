// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A deployment that a button made has one command for its operator, vg, and
// that is the same on every cloud. Until 2026-12-27 it printed the first
// events of the audit log where a page promised the last, and each time it
// read the log it started both services, those too that somebody had stopped:
// in the middle of an incident, for example.

// hostCommand is vg as the script of that cloud writes it.
func hostCommand(t *testing.T, cloud string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), "deploy", cloud, "guest.sh"))
	require.NoError(t, err)
	_, after, begins := strings.Cut(string(raw), "\ncat > \"$BIN/vg\" <<'VG'\n")
	script, _, ends := strings.Cut(after, "\nVG\n")
	require.Truef(t, begins && ends, "deploy/%s/guest.sh writes no vg", cloud)
	return script + "\n"
}

func TestHostCommand_IsTheSameOnEveryCloud(t *testing.T) {
	for _, cloud := range []string{"aws", "azure"} {
		require.Equal(t, hostCommand(t, "gcp"), hostCommand(t, cloud), cloud)
	}
}

// TestHostCommand_ReadsTheLog has vg read the audit log on a host whose
// services are in one state and another: both stand still for the read, the
// one that ran runs after it, and the one that did not does not. The events it
// prints are the last ones.
func TestHostCommand_ReadsTheLog(t *testing.T) {
	const events = 30
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, content string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(at(name)), 0o750))
		require.NoError(t, os.WriteFile(at(name), []byte(content), 0o700))
	}
	script := hostCommand(t, "gcp")
	const paths = "BIN=/opt/vaultgenome/bin; ETC=/etc/vaultgenome; VAR=/var/lib/vaultgenome\n"
	require.Equal(t, 1, strings.Count(script, paths))
	write("vg", strings.Replace(script, paths, fmt.Sprintf("BIN=%[1]s; ETC=%[1]s; VAR=%[1]s\n", dir), 1))
	write("provision.json", `{"vault": {"audit_kid": "the-audit-key"}}`)
	write("path/curl", "#!/bin/sh\n")
	write("path/systemctl", `#!/bin/sh
does=$1; shift
for s in "$@"; do
  case $does in
    is-active) cat "$HOST/$s"; exec grep -qx active "$HOST/$s" ;;
    stop)      echo inactive > "$HOST/$s" ;;
    start)     echo active > "$HOST/$s" ;;
    *)         exit 1 ;;
  esac
done
`)
	write("acpctl", `#!/bin/sh
cat "$HOST/sagvd.service" "$HOST/acp-compute.service" > "$HOST/while-it-read"
[ ! -e "$HOST/unreadable" ] || exit 1
case "$1 $2" in "audit query") ;; *) echo "$*"; exit 0 ;; esac
while [ $# -gt 1 ]; do [ "$1" != --limit ] || n=$2; shift; done
i=0; while [ $i -lt `+fmt.Sprint(events)+` ] && { [ $n = 0 ] || [ $i -lt $n ]; }; do i=$((i+1)); echo "event $i"; done
`)
	vg := func(args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command("bash", append([]string{at("vg")}, args...)...)
		cmd.Env = append(os.Environ(), "HOST="+dir, "PATH="+at("path")+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.Output()
		return string(out), err
	}
	state := func(service string) string {
		t.Helper()
		raw, err := os.ReadFile(at(service + ".service"))
		require.NoError(t, err)
		return strings.TrimSpace(string(raw))
	}

	for _, was := range []struct{ sagvd, compute, sagvdIs, computeIs string }{
		{"active", "active", "active", "active"},
		{"activating", "reloading", "active", "active"}, // one that fails is started again and again
		{"active", "inactive", "active", "inactive"},
		{"inactive", "active", "inactive", "active"},
		{"failed", "deactivating", "inactive", "inactive"},
	} {
		for _, reads := range []string{"verify", "audit", "events"} {
			write("sagvd.service", was.sagvd+"\n")
			write("acp-compute.service", was.compute+"\n")
			_, err := vg(reads)
			require.NoError(t, err, reads)
			meanwhile, err := os.ReadFile(at("while-it-read"))
			require.NoError(t, err)
			require.Equal(t, "inactive\ninactive\n", string(meanwhile), "the log is read while a daemon has it")
			require.Equal(t, was.sagvdIs, state("sagvd"), "sagvd was %s before vg %s", was.sagvd, reads)
			require.Equal(t, was.computeIs, state("acp-compute"), "acp-compute was %s before vg %s", was.compute, reads)
		}
	}

	for _, asks := range []struct {
		args  []string
		first int
	}{
		{[]string{"events"}, events - 20 + 1},
		{[]string{"events", "3"}, events - 3 + 1},
		{[]string{"events", "0"}, 1},
		{[]string{"events", "1000"}, 1},
	} {
		var last strings.Builder
		for i := asks.first; i <= events; i++ {
			fmt.Fprintln(&last, "event", i)
		}
		out, err := vg(asks.args...)
		require.NoError(t, err)
		require.Equal(t, last.String(), out, "vg %s", strings.Join(asks.args, " "))
	}
	write("unreadable", "")
	for _, reads := range []string{"verify", "audit", "events"} {
		_, err := vg(reads)
		require.Error(t, err, "vg %s passes over a log that does not read", reads)
	}
}
