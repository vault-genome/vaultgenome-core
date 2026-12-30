// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The records of the hardware kits' runs are evidence that others read,
// and name no account of the workstation a run was made from, nor of the
// person at it: the paths a runner prints under its home, the user a
// machine's guest agent makes for a key, the owner of a file a listing names
// (scripts/check-records.sh, scripts/hardware-test/redact-record.py).

// Each form the check knows is caught wherever it stands in a file that is
// not source code, and the file is named; a test of code that sets a home
// of its own is not read.
func Test_Regression_RecordsScriptCatchesEachForm(t *testing.T) {
	t.Parallel()
	script := filepath.Join(locateModuleRoot(t), "scripts", "check-records.sh")
	tree := t.TempDir()
	planted := map[string]string{
		"kit/evidence/a/runner.log":              "== evidence: /Users/someone/dev/vg-kit/evidence/a\n",
		"kit/evidence/a/report.json":             `{"corpus": "/Users/someone/dev/vg-kit/test/corpus"}` + "\n",
		"kit/evidence/b/vm-serial-console.txt":   "Nov 27 13:28:01 vm google_guest_agent[947]: Creating user someone.\n",
		"kit/evidence/b/vm-2-serial-console.txt": "Nov 27 13:28:02 vm google_guest_agent[947]: Updating keys for user someone.\n",
		"kit/evidence/c/listing.txt":             "-rw-r--r--@ 1 someone  staff  2.7M Oct 29 20:12 genome.tar\n",
		"kit/evidence/d/steps.txt":               "the oracle: /private/tmp/program-501/-Users-someone-Desktop-X/12345678-1234-1234-1234-123456789abc/scratchpad/bin/oracle\n",
		"docs/notes.md":                          "the plan (`~/.program/projects/-Users-someone-Desktop-X/plan.md`)\n",
		"kit/evidence/e/deployment.txt":          "ip=198.18.0.9\nssh_from=198.18.0.7/32\n",
		"kit/evidence/e/runner.log":              "boot the worker (Standard_DC4as_v5, westeurope; ssh from 198.18.0.5 only)\n",
		"kit/evidence/e/metadata.txt":            "runner_ip=198.18.0.6\n",
		"kit/evidence/f/tools.txt":               "Vault Genome v0.16.0 → project p, as someone@example.org; the record goes to records/f\n",
		"kit/evidence/f/metadata.json":           `{"key": "ssh-keys", "value": "vg:ssh-ed25519 AAAAC3NzaC1lZDI1 someone@laptop"}` + "\n",
	}
	for rel, content := range planted {
		p := filepath.Join(tree, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	code := filepath.Join(tree, "cmd", "x", "x_test.go")
	if err := os.MkdirAll(filepath.Dir(code), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(code, []byte("package x\n\n// t.Setenv(\"HOME\", \"/Users/someone\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := runScript(t, script, tree)
	if err == nil {
		t.Fatalf("check-records.sh returned green on a tree whose records name an account\noutput:\n%s", out)
	}
	if !strings.Contains(out, "check-records: FAIL") {
		t.Fatalf("check-records.sh failed but did not say FAIL\noutput:\n%s", out)
	}
	for rel := range planted {
		if !strings.Contains(out, "./"+rel) {
			t.Errorf("check-records.sh did not name %s\noutput:\n%s", rel, out)
		}
	}
	if strings.Contains(out, "x_test.go") {
		t.Errorf("check-records.sh read source code: a test of code may set a home of its own\noutput:\n%s", out)
	}
}

// A record that names nobody passes: the forms as the redaction writes
// them are not taken for names, nor is a path under /Users/Shared.
func Test_Regression_RecordsScriptPassesCleanTree(t *testing.T) {
	t.Parallel()
	script := filepath.Join(locateModuleRoot(t), "scripts", "check-records.sh")
	tree := t.TempDir()
	clean := strings.Join([]string{
		"== evidence: ~/dev/vg-kit/evidence/a",
		"Nov 27 13:28:01 vm google_guest_agent[947]: Creating user (an account of whoever runs the kit).",
		"Nov 27 13:28:02 vm google_guest_agent[947]: Updating keys for user (an account of whoever runs the kit).",
		"-rw-r--r--@ 1 (owner)  staff  2.7M Oct 29 20:12 genome.tar",
		"the oracle: <scratch>/bin/oracle",
		"a shared file: /Users/Shared/vg/notes.txt",
		"ssh_from=<runner>/32", "runner_ip=<runner>", "ssh from <runner> only", "ssh_from=*",
		"ssh from 192.168.1.7, ssh from 10.0.0.7, ssh from 172.16.0.7, ssh from 127.0.0.1, ssh from 203.0.113.7",
		"the machine's own address: ip=198.18.0.9; ssh to 198.18.0.9",
		"Vault Genome v0.16.0 → project p, as (an account of whoever runs the kit); the record goes to records/f",
		"the machine's own host key: ssh-ed25519 AAAAC3NzaC1lZDI1 root@vm",
		"",
	}, "\n")
	p := filepath.Join(tree, "kit", "evidence", "a", "steps.txt")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(clean), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := runScript(t, script, tree)
	if err != nil {
		t.Fatalf("check-records.sh returned non-zero on a clean tree\noutput:\n%s\nerr: %v", out, err)
	}
	if !strings.Contains(out, "check-records: PASS") {
		t.Fatalf("check-records.sh returned zero but did not say PASS\noutput:\n%s", out)
	}
}

// In a git checkout the check leaves out what git ignores, as the records that
// deploy.sh keeps on the computer it was run from, and nothing else: a file
// that is not added yet is read, and so is one that was added all the same.
func TestRecords_WhatGitIgnoresIsNotTheTrees(t *testing.T) {
	t.Parallel()
	script := filepath.Join(locateModuleRoot(t), "scripts", "check-records.sh")
	const (
		record        = "deploy/azure/records/20261229T183605Z/deployment.txt"
		names, nobody = "== evidence: /Users/someone/dev/vg-kit/a\n", "== evidence: ~/dev/vg-kit/a\n"
	)
	for _, c := range []struct {
		name, notes string
		added       bool
		named       []string
	}{
		{name: "a deployment's record", notes: nobody},
		{name: "a file not added yet", notes: names, named: []string{"notes.txt"}},
		{name: "a record added all the same", notes: nobody, added: true, named: []string{record}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tree := t.TempDir()
			files := map[string]string{record: names, "notes.txt": c.notes, ".gitignore": "/deploy/azure/records/\n"}
			for name, text := range files {
				p := filepath.Join(tree, filepath.FromSlash(name))
				if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(text), 0o644)); err != nil {
					t.Fatal(err)
				}
			}
			steps := [][]string{{"init", "-q"}}
			if c.added {
				steps = append(steps, []string{"add", "-f", record})
			}
			for _, args := range steps {
				if out, err := exec.Command("git", append([]string{"-C", tree}, args...)...).CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
			}
			out, err := runScript(t, script, tree)
			if passes := len(c.named) == 0; passes != (err == nil) || passes != strings.Contains(out, "check-records: PASS") {
				t.Errorf("%v\n%s", err, out)
			}
			for name := range files {
				if slices.Contains(c.named, name) != strings.Contains(out, "./"+name) {
					t.Errorf("%s: %v are to be named:\n%s", name, c.named, out)
				}
			}
		})
	}
}

// A record is redacted in place: every name goes, and its lists of sums are
// written again for what changed, and for nothing else. An address that one of
// its files says is the runner's goes from all of them, and so does the one a
// kit knows; another machine's stays. What the tool writes in a name's place
// stays too, though the account be named by a word of it, as on a machine of CI.
func TestRecords_AreRedactedInPlace(t *testing.T) {
	t.Parallel()
	for _, account := range []string{"someone-else", "runner"} {
		t.Run(account, func(t *testing.T) { redactedInPlace(t, account) })
	}
}

func redactedInPlace(t *testing.T, account string) {
	tool := filepath.Join(locateModuleRoot(t), "scripts", "hardware-test", "redact-record.py")
	record, bin := filepath.Join(t.TempDir(), "kit", "evidence", "20261227T000000Z"), t.TempDir()
	if out, err := exec.Command("sh", "-c", `printf '#!/bin/sh\necho %s\n' "$1" > "$0" && chmod 755 "$0"`, filepath.Join(bin, "id"), account).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	env := append(os.Environ(), "VG_RUNNER_ADDRESS=198.18.0.8", "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	const (
		of, ofNow   = "ip=198.18.0.9\nssh_from=198.18.0.7/32\n", "ip=198.18.0.9\nssh_from=<runner>/32\n"
		log, logNow = "from 198.18.0.7:56674: EOF\nfrom 198.18.0.70:1: EOF\nfrom 1198.18.0.7, 9.198.18.0.7, 198.18.0.7.1\nknown 198.18.0.8: /Users/someone/x\n",
			"from <runner>:56674: EOF\nfrom 198.18.0.70:1: EOF\nfrom 1198.18.0.7, 9.198.18.0.7, 198.18.0.7.1\nknown <runner>: ~/x\n"
		others, othersNow = "from 198.18.0.7\n", "from <runner>\n"
		same, bytesOnly   = "ip=198.18.0.9, 198.18.0-7, 198-18.0.7\n", "\x00ssh_from=198.18.0.7/32"
		whoever           = "(an account of whoever runs the kit)"
		signed, signedNow = "Vault Genome → project p, as x@example.org; the record goes to r\nssh-ed25519 AAAAC3Nz x@laptop\nssh-ed25519 AAAAC3Nz root@vm\n",
			"Vault Genome → project p, as " + whoever + "; the record goes to r\nssh-ed25519 AAAAC3Nz " + whoever + "\nssh-ed25519 AAAAC3Nz root@vm\n"
	)
	files := map[string][2]string{
		"deployment.txt": {of, ofNow}, "guest/sagvd.log": {log, logNow}, "guest/same.txt": {same, same}, "report.bin": {bytesOnly, bytesOnly},
		"guest/others.txt": {others, othersNow}, "verify/tools.txt": {signed, signedNow}, "guest/who.txt": {account + " ran it from 198.18.0.7\n", whoever + " ran it from <runner>\n"},
		"guest/sha256sums.txt": {sum(log) + "  sagvd.log\n" + sum(same) + "  same.txt\n", sum(logNow) + "  sagvd.log\n" + sum(same) + "  same.txt\n"},
	}
	files["sha256sums.txt"] = [2]string{
		sum(of) + "  ./deployment.txt\n" + sum(log) + " *guest/sagvd.log\n" + sum(bytesOnly) + "  ./report.bin\n",
		sum(ofNow) + "  ./deployment.txt\n" + sum(logNow) + " *guest/sagvd.log\n" + sum(bytesOnly) + "  ./report.bin\n",
	}
	for name, was := range files {
		p := filepath.Join(record, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(was[0]), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		cmd := exec.Command("python3", append([]string{tool}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run("--check", filepath.Join(record, "guest"))
	if err == nil || !strings.Contains(out, "sagvd.log") || strings.Contains(out, "same.txt") {
		t.Errorf("an address the kit knows is looked for: %v\n%s", err, out)
	}
	if out, err = run("--check", record); err == nil || !strings.Contains(out, "deployment.txt") || !strings.Contains(out, "others.txt") || strings.Contains(out, "same.txt") {
		t.Errorf("a file that names the address and does not say whose it is, is named too: %v\n%s", err, out)
	}
	if out, err = run(record); err != nil || !strings.Contains(out, "redacted 5 file(s); 3 line(s) of sums lists written again") {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err = run(record); err != nil || !strings.Contains(out, "redacted 0 file(s); 0 line(s) of sums lists written again") {
		t.Errorf("a record that is clean stays as it is: %v\n%s", err, out)
	}
	for name, now := range files {
		raw, err := os.ReadFile(filepath.Join(record, filepath.FromSlash(name)))
		if err != nil || string(raw) != now[1] {
			t.Errorf("%s: %v\n%q, want\n%q", name, err, raw, now[1])
		}
	}
	if out, err = run("--check", record); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	stream := exec.Command("python3", tool, "--stream")
	stream.Env, stream.Stdin = env, strings.NewReader(account+" from 198.18.0.8, ssh from 198.18.0.7, from 198.18.0.9\n")
	if raw, err := stream.Output(); err != nil || string(raw) != whoever+" from <runner>, ssh from <runner>, from 198.18.0.9\n" {
		t.Errorf("%v: %q", err, raw)
	}
}

// The tree itself: no record of a run, nor any other file but source code,
// names an account of a workstation or of the person at it.
func TestRecords_TheTreeNamesNoAccountOfAWorkstation(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	out, err := runScript(t, filepath.Join(root, "scripts", "check-records.sh"), root)
	if err != nil || !strings.Contains(out, "check-records: PASS") {
		t.Fatalf("a file of the tree names an account (redact it with scripts/hardware-test/redact-record.py):\n%s\nerr: %v", out, err)
	}
}

// The captures the tests read are files of the records in
// vault-genome/evidence, byte for byte: test/captures/SHA256SUMS names each
// with its sum, and nothing stands beside them that it does not name. The
// differential workflow holds the same list to the records themselves.
func TestCaptures_AreWhatTheirListNames(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(locateModuleRoot(t), "test", "captures")
	list, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]string{}
	for line := range strings.Lines(string(list)) {
		sum, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		if !ok || named[name] != "" {
			t.Errorf("%q: no line of a list of sums, or a second one for its file", line)
		}
		named[name] = sum
	}
	if len(named) == 0 {
		t.Fatal("the list names no file")
	}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, err := filepath.Rel(dir, p)
		if err != nil || name == "SHA256SUMS" || name == "README.md" {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		if name = filepath.ToSlash(name); named[name] != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: not the bytes that SHA256SUMS names, or not named there", name)
		}
		delete(named, name)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range named {
		t.Errorf("%s: named in SHA256SUMS, and not there", name)
	}
}
