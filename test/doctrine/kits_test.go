// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// aKit is script in the place of a kit's run.sh: beside the tree's end.sh and
// drop.sh, with a check.sh whose exit code is judge, and with programs of the
// test's in place of the clouds'. The command's folder is the kits'.
func aKit(t *testing.T, script, judge string, programs map[string]string) *exec.Cmd {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"end.sh", "drop.sh"} {
		raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), "scripts", "hardware-test", name))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0o600))
	}
	here := filepath.Join(dir, "kit")
	require.NoError(t, os.Mkdir(here, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(here, "check.sh"), []byte("echo \"judged $1\"; exit "+judge+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(here, "run.sh"), []byte("set -euo pipefail\nHERE=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n"+script), 0o600))
	if programs == nil {
		programs = map[string]string{}
	}
	programs["sleep"] = "" // the pauses
	bin := inPlace(t, dir, programs)
	cmd := exec.Command("bash", filepath.Join(here, "run.sh"))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return cmd
}

// asAKit runs aKit. It returns what was printed, and the exit code.
func asAKit(t *testing.T, script, judge string, programs map[string]string) (string, int) {
	t.Helper()
	cmd := aKit(t, script, judge, programs)
	out, err := cmd.CombinedOutput()
	var ended *exec.ExitError
	if err != nil {
		require.ErrorAs(t, err, &ended, string(out))
	}
	return string(out), cmd.ProcessState.ExitCode()
}

// TestKits_EndAsTheirRecordSays: a kit with machines cleans up, has its record
// judged and ends with 0 for PASS alone. A run that broke off keeps its code
// though its record passes, and one that may have left a machine ends with 4.
func TestKits_EndAsTheirRecordSays(t *testing.T) {
	t.Parallel()
	const kept, left = "The record passes, but the run did not finish cleanly", "A machine may still run and cost money"
	for name, tt := range map[string]struct {
		cleanup, run, judge string
		code                int
		says, never         []string
	}{
		"PASS":                         {":", "RECORD=r", "0", 0, []string{"judged r"}, []string{kept, left}},
		"FAIL":                         {":", "RECORD=r", "1", 1, []string{"judged r"}, []string{kept, left}},
		"broke off, PASS":              {":", "RECORD=r; exit 3", "0", 3, []string{"judged r", kept}, []string{left}},
		"broke off, FAIL":              {":", "RECORD=r; exit 3", "1", 1, []string{"judged r"}, []string{kept, left}},
		"broke off without a record":   {":", "exit 3", "0", 3, nil, []string{"judged", kept, left}},
		"a machine is left, PASS":      {"LEFT=1", "RECORD=r", "0", 4, []string{"judged r", left}, []string{kept}},
		"a machine is left, FAIL":      {"LEFT=1", "RECORD=r", "1", 4, []string{"judged r", left}, nil},
		"a machine is left, no record": {"LEFT=1", "exit 3", "0", 4, nil, []string{"judged"}},
		"the clean-up itself fails":    {"false; echo went on", "RECORD=r", "0", 0, []string{"went on", "judged r"}, []string{kept, left}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, code := asAKit(t, "cleanup() { "+tt.cleanup+"; }\n. \"$HERE/../end.sh\"\ntrap end EXIT\n"+tt.run+"\n", tt.judge, nil)
			assert.Equal(t, tt.code, code, out)
			for _, s := range tt.says {
				assert.Contains(t, out, s)
			}
			for _, s := range tt.never {
				assert.NotContains(t, out, s)
			}
		})
	}
}

// TestKits_NothingStopsACleanUp: a second Ctrl-C, or a window that is closed,
// does not end a clean-up that has begun, for it would leave a machine running.
func TestKits_NothingStopsACleanUp(t *testing.T) {
	t.Parallel()
	const kit = "cleanup() { delete first; delete second; }\n. \"$HERE/../end.sh\"\ntrap end EXIT\nRECORD=r\necho the run\n"

	// By what it does: whoever deletes a machine tells the script to stop.
	out, code := asAKit(t, kit, "0",
		map[string]string{"delete": "kill -INT $PPID; kill -HUP $PPID; kill -TERM $PPID; echo \"deleted $1\"\n"})
	require.Equal(t, 0, code, out)
	require.Contains(t, out, "deleted first\ndeleted second\njudged r\n")

	// And when nobody reads what it prints: its words go into a file.
	cmd := aKit(t, kit, "0", map[string]string{"delete": "echo \"deleted $1\"\n"})
	reader, window, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	cmd.Stdout, cmd.Stderr = window, window
	require.Error(t, cmd.Run(), "the run itself ends when it cannot print")
	require.NoError(t, window.Close())
	said, err := os.ReadFile(filepath.Join(cmd.Dir, "kit", "evidence", "cleanup.log"))
	require.NoError(t, err)
	require.Contains(t, string(said), "deleted first\ndeleted second\n")

	// By their text, for each script that ends with a clean-up.
	root := filepath.Join(locateModuleRoot(t), "scripts", "hardware-test")
	cleans := regexp.MustCompile(`(?m)\A(  (rc|local code)=\$\?\n)?  cleaning "\$(HERE|KIT|KIT_DIR)"$`)
	makes := regexp.MustCompile(`compute instances create |ec2 run-instances |az vm create |terraform .*apply|/deploy\.sh"`)
	traps := regexp.MustCompile(`(?m)^trap (\w+) EXIT`)
	shared, err := os.ReadFile(filepath.Join(root, "end.sh"))
	require.NoError(t, err)
	read := 0
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "evidence" {
			return filepath.SkipDir
		}
		if d.IsDir() || filepath.Ext(path) != ".sh" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		text := string(raw)
		m := traps.FindStringSubmatch(text)
		if m == nil {
			assert.False(t, d.Name() == "run.sh" && makes.MatchString(text), "%s makes a machine and has no clean-up at its end", rel)
			return nil
		}
		read++
		if m[1] == "end" {
			text = string(shared)
		}
		_, body, ok := strings.Cut(text, "\n"+m[1]+"() {\n")
		require.True(t, ok, "%s: %s is not there", rel, m[1])
		body, _, ok = strings.Cut(body, "\n}\n")
		require.True(t, ok, rel)
		assert.Regexp(t, cleans, body, "%s: what %s begins with", rel, m[1])
		return nil
	}))
	require.GreaterOrEqual(t, read, 40, "the kits' scripts were not found")
}

// TestKits_NameWhatTheyCouldNotDelete: what is gone already counts as deleted;
// anything else that a clean-up could not delete is named, and it goes on.
func TestKits_NameWhatTheyCouldNotDelete(t *testing.T) {
	t.Parallel()
	const named = "WARNING: the bucket is not deleted; delete it by hand"
	for name, tt := range map[string]struct {
		says  string // what the cloud answers, or nothing when it lets go
		tries string
		named bool
		asked int
	}{
		"it lets go":                    {"", "1", false, 1},
		"gcloud compute: it is gone":    {"ERROR: (gcloud.compute.firewall-rules.delete) Could not fetch resource: - The resource 'projects/p/global/firewalls/x' was not found", "3", false, 1},
		"gcloud storage: it is gone":    {"ERROR: (gcloud.storage.rm) gs://x not found: 404.", "3", false, 1},
		"gcloud storage: nothing there": {"ERROR: (gcloud.storage.rm) The following URLs matched no objects or files: -gs://x", "3", false, 1},
		"az: it is gone":                {"(ResourceNotFound) The Resource 'x' under resource group 'g' was not found.", "3", false, 1},
		"aws: it is gone":               {"An error occurred (InvalidGroup.NotFound) when calling the DeleteSecurityGroup operation", "3", false, 1},
		"it is held":                    {"An error occurred (DependencyViolation)", "1", true, 1},
		"it is held for good":           {"An error occurred (DependencyViolation)", "3", true, 3},
		"nobody is signed in":           {"ERROR: (gcloud.storage.rm) There was a problem refreshing your current auth tokens", "1", true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cloud := "echo asked\n"
			if tt.says != "" {
				cloud += "echo \"" + tt.says + "\" >&2; exit 1\n"
			}
			out, code := asAKit(t, ". \"$HERE/../drop.sh\"\nDROP_TRIES="+tt.tries+" drop \"the bucket\" noted\necho \"went on\"; wc -l < asked\n", "0",
				map[string]string{"cloud": cloud, "noted": "echo x >> asked; exec cloud\n"})
			require.Equal(t, 0, code, out)
			assert.Contains(t, out, "went on")
			assert.Equal(t, tt.named, strings.Contains(out, named), out)
			lines := strings.Fields(out)
			assert.Equal(t, []string{"0", "1", "2", "3"}[tt.asked], lines[len(lines)-1], "the times it asked")
		})
	}
	out, code := asAKit(t, ". \"$HERE/../drop.sh\"\ndrop \"the bucket\" a-tool-that-is-not-there\n", "0", nil)
	require.Equal(t, 0, code, out)
	assert.Contains(t, out, named, "a tool that is not there says \"not found\" too")
}

// TestKits_LookForAMachineThatComesLate: Azure goes on by itself with a VM that
// a run asked for and did not wait for. A clean-up looks for it during a minute,
// and says so when a machine may have stayed.
func TestKits_LookForAMachineThatComesLate(t *testing.T) {
	t.Parallel()
	const late = "WARNING: vm may still run; delete it by hand"
	for name, tt := range map[string]struct {
		answered string // what the call that makes the VM has printed
		there    int    // the look at which the VM is there, or never
		held     bool   // it is there and does not go
		looks    string
		left     string
	}{
		"it is there":                    {"{}", 1, false, "1", ""},
		"it is there and stays":          {"{}", 1, true, "1", "1"},
		"it was made and is gone":        {"{}", 0, false, "1", ""},
		"the run did not wait":           {"", 3, false, "3", ""},
		"the run did not wait, it stays": {"", 3, true, "3", "1"},
		"it never comes":                 {"", 0, false, "7", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			there, held := strconv.Itoa(tt.there), strconv.FormatBool(tt.held)
			out, code := asAKit(t, ". \"$HERE/../drop.sh\"\nLEFT=\"\"; printf '%s' '"+tt.answered+"' > answer\ndrop_vm group vm answer\necho \"left=$LEFT looks=$(grep -c x looks) rest=$(grep -c x rest)\"\n", "0",
				map[string]string{"az": `case "$1 $2" in
  "vm delete")
    echo x >> looks; n="$(grep -c x looks)"
    [ ` + there + ` != 0 ] && [ "$n" -ge ` + there + ` ] || { echo "(ResourceNotFound) The Resource 'vm' was not found." >&2; exit 3; }
    [ ` + held + ` = false ] || { echo "(Conflict) The VM is held." >&2; exit 1; } ;;
  "resource list") echo x >> rest ;;
esac
`})
			require.Equal(t, 0, code, out)
			assert.Contains(t, out, "left="+tt.left+" looks="+tt.looks+" rest=3\n")
			assert.Equal(t, tt.left != "", strings.Contains(out, late), out)
		})
	}
}

// TestKits_TheRecordSaysWhatCame: a wait on a kit's machine ends when the thing
// has come or when its time is over, and the record says which. The scripts run
// alone on their machines, so each has the function came of its own, letter for
// letter the same, and none writes "after … s" or marks a time behind a wait
// without a look at how it ended.
func TestKits_TheRecordSaysWhatCame(t *testing.T) {
	t.Parallel()
	function := regexp.MustCompile(`(?ms)^came\(\) \{.*?^\}$`)
	blind := regexp.MustCompile(`\|\| \[ \$n -ge [^\n]*done(?:\n *|; *)echo "[^"\n]*after \$(?:\{n\}|\(\(n\*\d+\)\))s`)
	marked := regexp.MustCompile(`(?m)^(?: *came .*|.*\|\| \[ \$n -ge .*done|.*&& break(?:.*|\n *)done)\n *mark (.*)$`)
	copies := map[string][]string{}
	require.NoError(t, filepath.WalkDir(filepath.Join(locateModuleRoot(t), "scripts", "hardware-test"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "evidence" {
			return fs.SkipDir
		}
		if d.IsDir() || filepath.Ext(path) != ".sh" {
			return nil
		}
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Empty(t, string(blind.Find(raw)), "%s: a wait that ran out of time is written down like one that did not", path)
		for _, m := range marked.FindAllSubmatch(raw, -1) {
			if string(m[1]) != "soak_start" { // the start of the load itself, whichever worker is up
				assert.Fail(t, "a time is marked behind a wait, whether the thing came or not", "%s: %s", path, m[0])
			}
		}
		if f := function.Find(raw); f != nil {
			copies[string(f)] = append(copies[string(f)], path)
		}
		return nil
	}))
	require.Len(t, copies, 1, "the copies of came differ, or there is none")
	for came := range copies {
		out := t.TempDir()
		script := "set -u; sleep() { :; }\n" + came + `
third() { asked=$((${asked:-0}+1)); [ "$asked" = 3 ]; }
came 5 "at once" true; echo "$?"
came 5 "at the third look" third; echo "$?"
came 5 "never" false; echo "$?"
`
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = append(os.Environ(), "OUT="+out)
		said, err := cmd.CombinedOutput()
		require.NoError(t, err, string(said))
		assert.Equal(t, "0\n0\n1\n", string(said))
		steps, err := os.ReadFile(filepath.Join(out, "steps.txt"))
		require.NoError(t, err)
		assert.Equal(t, "at once after 0s\nat the third look after 2s\nafter 5s still not: never\n", string(steps))
	}
}
