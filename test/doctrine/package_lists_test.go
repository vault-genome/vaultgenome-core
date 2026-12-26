// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every list of packages in the tree is read for known vulnerabilities by
// the gate's osv-scanner, by its name (docs/doctrine/ci-security-policy.md
// §5). Until 2026-12-26 the step named two Go modules and its comment said
// that Scorecard reads the same ones: the worker's runtime, the oracle's
// module and two kits' lists had advisories that the gate did not show.

// packageList is a file that says which packages, in which versions, are
// installed or built.
var packageList = regexp.MustCompile(`^(go\.mod|[^/]*requirements[^/]*\.(txt|lock)|(poetry|uv|Cargo|Pipfile|yarn|composer|Gemfile)\.lock|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|gradle\.lockfile)$`)

// packageLists are the lists in the tree. What a record keeps of its run is
// no list of the tree's.
func packageLists(tree fs.FS) ([]string, error) {
	var lists []string
	err := fs.WalkDir(tree, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && slices.Contains([]string{".git", "evidence", "node_modules", "testdata"}, d.Name()):
			return fs.SkipDir
		case !d.IsDir() && packageList.MatchString(d.Name()):
			lists = append(lists, p)
		}
		return nil
	})
	return lists, err
}

// scannedLists are the files the workflow's scanner is given by name.
func scannedLists(workflow string) []string {
	var lists []string
	lines := strings.Split(workflow, "\n")
	for i, l := range lines[:len(lines)-1] {
		if strings.TrimSpace(l) == "--lockfile" {
			_, file, as := strings.Cut(strings.TrimSpace(lines[i+1]), ":")
			if !as {
				file = strings.TrimSpace(lines[i+1])
			}
			lists = append(lists, file)
		}
	}
	return lists
}

// ignoredWithout are the advisories a configuration of the scanner ignores
// without a reason or a last day.
func ignoredWithout(config string) []string {
	var bare []string
	for _, entry := range strings.Split(config, "[[IgnoredVulns]]")[1:] {
		id := regexp.MustCompile(`(?m)^id = "([^"]+)"$`).FindStringSubmatch(entry)
		reason := regexp.MustCompile(`(?m)^reason = "+\s*\\?\n?[^"\s]`).MatchString(entry)
		day := regexp.MustCompile(`(?m)^ignoreUntil = [0-9]{4}-[0-9]{2}-[0-9]{2}$`).MatchString(entry)
		switch {
		case id == nil:
			bare = append(bare, "an entry with no id")
		case !reason || !day:
			bare = append(bare, id[1])
		}
	}
	return bare
}

func TestInvariant_11e_EveryListOfPackagesIsScanned(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	inTree, err := packageLists(os.DirFS(root))
	if err != nil {
		t.Fatalf("read the tree: %v", err)
	}
	if !slices.Contains(inTree, "go.mod") || !slices.Contains(inTree, "workers/genome/requirements-ci.lock") {
		t.Fatalf("the lists found are %q: the check did not read the tree", inTree)
	}
	raw, err := os.ReadFile(filepath.Join(root, ".github/workflows/vault-gate.yml"))
	if err != nil {
		t.Fatalf("read the gate: %v", err)
	}
	scanned := scannedLists(string(raw))
	for _, l := range inTree {
		if !slices.Contains(scanned, l) {
			t.Errorf("%s is a list of packages that the gate's osv-scanner is not given (.github/workflows/vault-gate.yml, step 11)", l)
		}
	}
	for _, l := range scanned {
		if !slices.Contains(inTree, l) {
			t.Errorf("the gate's osv-scanner is given %s, which is not in the tree", l)
		}
	}
	dirs := map[string]bool{}
	for _, l := range inTree {
		dirs[path.Dir(l)] = true
	}
	for d := range dirs {
		config, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(d), "osv-scanner.toml"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("read the scanner's configuration in %s: %v", d, err)
		}
		for _, id := range ignoredWithout(string(config)) {
			t.Errorf("%s/osv-scanner.toml ignores %s without a reason or a last day", d, id)
		}
	}
}

// The check finds what it is for.
func TestEveryListOfPackages_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	for name, list := range map[string]bool{
		"go.mod": true, "requirements.txt": true, "requirements-ci.lock": true, "dev-requirements.txt": true, "Cargo.lock": true,
		"package-lock.json": true, "go.sum": false, "pip-requirements.log": false, "main.go": false, "stop.lock": false,
	} {
		if packageList.MatchString(name) != list {
			t.Errorf("%s: taken for a list of packages: %v, want %v", name, !list, list)
		}
	}
	workflow := "          scan-args: |-\n            --lockfile\n            go.mod\n            --lockfile\n            requirements.txt:a/b.lock\n            --no-resolve\n"
	if got, want := scannedLists(workflow), []string{"go.mod", "a/b.lock"}; !slices.Equal(got, want) {
		t.Errorf("the lists the scanner is given: %q, want %q", got, want)
	}
	config := `# words
[[IgnoredVulns]]
id = "GOOD-1"
ignoreUntil = 2027-03-31
reason = """
It is of a part that nothing here starts."""

[[IgnoredVulns]]
id = "NO-REASON"
ignoreUntil = 2027-03-31

[[IgnoredVulns]]
id = "EMPTY-REASON"
ignoreUntil = 2027-03-31
reason = ""

[[IgnoredVulns]]
id = "NO-DAY"
reason = "some"

[[IgnoredVulns]]
reason = "some"
ignoreUntil = 2027-03-31
`
	want := []string{"NO-REASON", "EMPTY-REASON", "NO-DAY", "an entry with no id"}
	if got := ignoredWithout(config); !slices.Equal(got, want) {
		t.Errorf("ignored without a reason or a last day: %q, want %q", got, want)
	}
}
