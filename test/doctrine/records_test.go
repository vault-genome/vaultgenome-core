// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The records of the hardware kits' runs are evidence that others read,
// and name no account of the workstation a run was made from, nor of the
// person at it (scripts/check-records.sh, scripts/hardware-test/
// redact-record.py). Until 2026-11-27 they did: 111 files of the records
// on main named the workstation's user — the paths its runners printed
// under its home, the user a machine's guest agent made for the key gcloud
// put in the project's metadata, the owner of a file a listing named —,
// and nothing held the tree to it.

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
		"kit/evidence/d/steps.txt":               "the oracle: /private/tmp/claude-501/-Users-someone-Desktop-X/12345678-1234-1234-1234-123456789abc/scratchpad/bin/oracle\n",
		"docs/notes.md":                          "the plan (`~/.claude/projects/-Users-someone-Desktop-X/plan.md`)\n",
		"kit/evidence/e/deployment.txt":          "ip=198.18.0.9\nssh_from=198.18.0.7/32\n",
		"kit/evidence/e/runner.log":              "boot the worker (Standard_DC4as_v5, westeurope; ssh from 198.18.0.5 only)\n",
		"kit/evidence/e/metadata.txt":            "runner_ip=198.18.0.6\n",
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
	)
	files := map[string][2]string{
		"deployment.txt": {of, ofNow}, "guest/sagvd.log": {log, logNow}, "guest/same.txt": {same, same}, "report.bin": {bytesOnly, bytesOnly},
		"guest/others.txt": {others, othersNow}, "guest/who.txt": {account + " ran it from 198.18.0.7\n", whoever + " ran it from <runner>\n"},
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
	if out, err = run(record); err != nil || !strings.Contains(out, "redacted 4 file(s); 3 line(s) of sums lists written again") {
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

// A record is whole by its own list. A kit writes down the SHA-256 of every
// file of a run (sha256sums.txt), where the run was made, so that whoever reads
// the record can hold it to that. Until 2026-12-27 the records named 51 files
// that were not in them. .gitignore keeps keys and what a build makes out of the
// repository, by how a file's name ends, and had kept 45 out with them: the
// signatures of a vTPM's quotes (*.sig) and what commands printed (*.out), each
// kind until somebody missed one. The other six a kit had summed and not copied.
// A test that needed one of them passed itself over
// (TestTests_NoneIsPassedOverForWhatTheRepositoryHolds). 45 came back, each held
// to the sum in its list.

// gone are the files that the list of a record names and that the record does
// not have, by the record, with the reason.
var gone = map[string]map[string]string{

	"azure-deploy/evidence/20261028T210406Z": {"deploy.out": keptOut},
	"azure-deploy/evidence/20261028T215840Z": {"deploy.out": keptOut, "refused-host.out": keptOut},

	"gcp-sev-snp/returnpath-rats/evidence/20261017T123758Z": {"runner/veraison-src.tgz": notOurs},
	"gcp-sev-snp/returnpath-rats/evidence/20261020T224352Z": {"runner/veraison-src.tgz": notOurs},
	"gcp-sev-snp/returnpath-rats/evidence/20261023T220010Z": {"runner/veraison-src.tgz": notOurs},

	"gcp-tdx/capture/evidence/20260916T031937Z": {"q1.layout.txt": "made again from q1.quote.bin by the script as it is now: the list has the first one's sum"},
}

const (
	keptOut = "kept out by .gitignore, and no copy is left: runner.log, summary.txt and the guest's own record say what it said"
	notOurs = "Veraison's own sources, as they were sent to the Verifier's host: summed, and never in the record; runner/veraison-sources.txt names their commits"
)

var (
	listOfSums = regexp.MustCompile(`(?i)^sha256sums(\.txt)?$`)
	sumLine    = regexp.MustCompile(`^([0-9a-f]{64}) [ *](.+)$`)
)

// notAsListed holds every record below dir to its lists of sums, and says of
// each file that one names whether it is «not there» or has «other bytes», by
// its path from dir; and how many files the lists name.
func notAsListed(dir string) (faults map[string]string, named int, err error) {
	faults = map[string]string{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !listOfSums.MatchString(d.Name()) {
			return err
		}
		list, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		record := filepath.Dir(p)
		for line := range strings.Lines(string(list)) {
			m := sumLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
			if m == nil {
				continue
			}
			named++
			name := m[2]
			// The first kits' lists name a file by its path on the machine.
			if _, below, ok := strings.Cut(name, "/"+filepath.Base(record)+"/"); ok && strings.HasPrefix(name, "/") {
				name = below
			}
			file := filepath.Join(record, filepath.FromSlash(name))
			rel, err := filepath.Rel(dir, file)
			if err != nil {
				return err
			}
			switch raw, err := os.ReadFile(file); {
			case errors.Is(err, fs.ErrNotExist):
				faults[filepath.ToSlash(rel)] = "not there"
			case err != nil:
				return err
			case !beginsWithSum(raw, m[1]):
				faults[filepath.ToSlash(rel)] = "other bytes"
			}
		}
		return nil
	})
	return faults, named, err
}

// beginsWithSum says whether a file has that sum, or did when its list was
// made: a log that a run goes on writing after the list is longer now.
func beginsWithSum(raw []byte, sum string) bool {
	h := sha256.New()
	for line := range bytes.Lines(raw) {
		h.Write(line)
		if hex.EncodeToString(h.Sum(nil)) == sum {
			return true
		}
	}
	return len(raw) == 0 && hex.EncodeToString(h.Sum(nil)) == sum
}

func TestRecords_HoldWhatTheirListsOfSumsName(t *testing.T) {
	t.Parallel()
	faults, named, err := notAsListed(filepath.Join(locateModuleRoot(t), "scripts", "hardware-test"))
	if err != nil {
		t.Fatal(err)
	}
	if named < 15000 {
		t.Errorf("the lists name %d files: they are not all read", named)
	}
	known := map[string]string{}
	for record, files := range gone {
		for name, why := range files {
			known[path.Join(record, name)] = why
		}
	}
	for file, what := range faults {
		if known[file] == "" {
			t.Errorf("%s: %s, though the record's list of sums names it (did .gitignore keep it out? git status --ignored)", file, what)
		}
	}
	for file := range known {
		if faults[file] == "" {
			t.Errorf("%s is as its record's list says: it is not gone", file)
		}
	}
}

// What a record can lack is seen: a file that is not there, one of other bytes;
// not a log that went on after the list was made, nor a path of the machine that
// made it.
func TestRecords_WhatIsNotAsListedIsSeen(t *testing.T) {
	t.Parallel()
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	dir := t.TempDir()
	record := filepath.Join(dir, "kit", "evidence", "20261227T000000Z")
	for name, content := range map[string]string{
		"as-it-was.json": "{}\n", "guest/below.txt": "below\n", "empty.err": "", "altered.json": "{ }\n", "shorter.txt": "one\n",
		"steps.txt": "== one\n== two\n== the sums\nDONE\n", "no-newline.txt": "one line", "refused/20261227T000000Z/chip.txt": "Genoa\n",
		"sha256sums.txt": sum("{}\n") + "  as-it-was.json\n" + sum("below\n") + "  ./guest/below.txt\n" + sum("") + " *empty.err\n" + sum("one line") + "  no-newline.txt\n" +
			sum("== one\n== two\n") + "  /root/out/20261227T000000Z/steps.txt\n" +
			sum("Genoa\n") + "  ./refused/20261227T000000Z/chip.txt\n" +
			sum("{}\n") + "  altered.json\n" + sum("one\ntwo\n") + "  shorter.txt\n" + sum("a signature") + "  quote1.sig\r\n" + "no sum of anything\n",
		"guest/SHA256SUMS": sum("other\n") + "  below.txt\n",
		"inputs.sha256":    sum("a program") + "  sagvd\n",
	} {
		p := filepath.Join(record, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	faults, named, err := notAsListed(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"altered.json": "other bytes", "shorter.txt": "other bytes", "quote1.sig": "not there", "guest/below.txt": "other bytes"}
	if named != 10 || len(faults) != len(want) {
		t.Errorf("%d files named, %v", named, faults)
	}
	for name, what := range want {
		if got := faults["kit/evidence/20261227T000000Z/"+name]; got != what {
			t.Errorf("%s: %q, want %q", name, got, what)
		}
	}
	if _, _, err := notAsListed(filepath.Join(dir, "nowhere")); err == nil {
		t.Error("a tree that is not there has no fault")
	}
}
