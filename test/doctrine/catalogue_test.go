// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// The control catalogue, the maps drawn from it, the assurance case and the
// threat model say for each control where it is done and what shows it: a
// file, a test, a setting, a claim, a trial row, a decision. Until
// 2026-12-26 nothing held them to the tree. The catalogue counted
// twenty-five kinds of event where there were thirty-six and named no
// decision after ADR 0037; the threat model relied on a test, on a hook of
// the logger and on settings of systemd's units that were not in the tree.

// heldPages are the pages held to the tree. A review is a record of its day
// (docs/security/review-*.md) and is not held.
var heldPages = []string{
	"docs/compliance/README.md",
	"docs/compliance/banking.md",
	"docs/compliance/controls.md",
	"docs/compliance/openssf-best-practices.md",
	"docs/compliance/sev-snp-tcb-floors.md",
	"docs/security/assurance_case.md",
	"docs/security/supply_chain.md",
	"docs/security/threat_model.md",
}

const (
	cataloguePage = "docs/compliance/controls.md"
	trialPage     = "docs/TRIAL-v0.10.0.md"
	thisCheck     = "test/doctrine/catalogue_test.go" // it names what is not there, and is not read for words
)

// namesOfOthers are what the pages call by its name and the tree does not
// hold: a word of Intel's language of enclaves, and the badge's list of
// criteria with one of its entries.
var namesOfOthers = []string{"user_check", "criteria.md", "dynamic_analysis_unsafe"}

// saidToBeAbsent are what a page says is not in the tree. It must not be.
var saidToBeAbsent = map[string]string{"LogValuer": "docs/security/assurance_case.md"}

var (
	codeSpan     = regexp.MustCompile("`([^`\n]+)`")
	pageLink     = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	testName     = regexp.MustCompile(`^(Test|Fuzz)[A-Z_*][A-Za-z0-9_*]*$`)
	testDeclared = regexp.MustCompile(`^(?:Test|Fuzz)[A-Z_]`)
	bareFile     = regexp.MustCompile(`^[A-Za-z0-9_.*-]+\.(go|py|sh|yml|md)$`)
	claimNamed   = regexp.MustCompile(`\bC([1-9][0-9]*)\b`)
	trialNamed   = regexp.MustCompile(`\bT([1-9][0-9]*)\b`)
	trialRow     = regexp.MustCompile(`(?m)^\| (T[0-9]+) \|`)
	decision     = regexp.MustCompile(`\bADR[ -](0[0-9]{3}(?:(?:, | and |, and )0[0-9]{3})*)`)
	fourDigits   = regexp.MustCompile(`0[0-9]{3}`)
	controlNamed = regexp.MustCompile(`\bVG-([0-9]{3})\b`)
	controlRow   = regexp.MustCompile(`(?m)^\| (VG-[0-9]{3}) \|`)
	flagNamed    = regexp.MustCompile(`(?:^|[\s\[(])--([a-z][a-z0-9-]*)`)
	wordNamed    = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_*]*`)
	wordOfCode   = regexp.MustCompile(`[A-Za-z0-9_][A-Za-z0-9_-]*`)
	innerCapital = regexp.MustCompile(`[a-z0-9][A-Z]`)
)

// treeFacts is what the tree has of all a page may name.
type treeFacts struct {
	tree      fs.FS
	tops      map[string]bool // the tree's own directories
	files     map[string]bool // every file's name, without its directory
	tests     map[string]bool // every test and fuzz target
	words     map[string]bool // every word of the code, the scripts and the settings
	product   map[string]bool // every word of the product's own code, without its tests
	claims    map[string]bool
	trials    map[string]bool
	controls  map[string]bool
	decisions map[string]bool
}

// ofTheCode reports whether a file's words are the code's: its own sources,
// scripts, workflows and settings, not its pages.
func ofTheCode(name string) bool {
	switch path.Ext(name) {
	case ".go", ".py", ".sh", ".yml", ".yaml", ".json", ".toml", ".pv", ".html", ".js", ".edl", ".c", ".cpp", ".h", ".service", ".lock":
		return true
	}
	return path.Base(name) == "Makefile" || strings.HasPrefix(path.Base(name), "Dockerfile")
}

// factsOf reads the tree once. The records of the kits' runs are not read,
// nor what is not the project's own.
func factsOf(tree fs.FS) (treeFacts, error) {
	f := treeFacts{tree: tree, tops: map[string]bool{}, files: map[string]bool{}, tests: map[string]bool{}, words: map[string]bool{}, product: map[string]bool{},
		claims: map[string]bool{}, trials: map[string]bool{}, controls: map[string]bool{}, decisions: map[string]bool{}}
	err := fs.WalkDir(tree, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch name := d.Name(); {
			case p == ".":
				return nil
			case name == "node_modules", name == "third_party", name == "vendor", name == "evidence":
				return fs.SkipDir
			case strings.HasPrefix(name, ".") && name != ".github":
				return fs.SkipDir
			}
			if !strings.Contains(p, "/") {
				f.tops[p] = true
			}
			return nil
		}
		f.files[d.Name()] = true
		if !ofTheCode(p) || p == thisCheck {
			return nil
		}
		raw, err := fs.ReadFile(tree, p)
		if err != nil {
			return err
		}
		text := string(raw)
		if strings.HasSuffix(p, "_test.go") {
			// What the file declares. Code that stands in a text of it, such as a
			// sample for a rule, is no test.
			file, err := parser.ParseFile(token.NewFileSet(), p, raw, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			for _, d := range file.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && testDeclared.MatchString(fn.Name.Name) {
					f.tests[fn.Name.Name] = true
				}
			}
		}
		ours := path.Ext(p) == ".go" && !strings.HasSuffix(p, "_test.go") && (strings.HasPrefix(p, "cmd/") || strings.HasPrefix(p, "internal/"))
		for _, w := range wordOfCode.FindAllString(text, -1) {
			f.words[w] = true
			for _, part := range strings.Split(w, "-") {
				f.words[part] = true
				if ours {
					f.product[part] = true
				}
			}
		}
		return nil
	})
	if err != nil {
		return f, err
	}
	for _, of := range []struct {
		page string
		row  *regexp.Regexp
		into map[string]bool
	}{
		{claimsRegister, regexp.MustCompile(`(?m)^### (C[0-9]+) — `), f.claims},
		{trialPage, trialRow, f.trials},
		{cataloguePage, controlRow, f.controls},
	} {
		raw, err := fs.ReadFile(tree, of.page)
		if err != nil {
			return f, err
		}
		for _, m := range of.row.FindAllStringSubmatch(string(raw), -1) {
			of.into[m[1]] = true
		}
	}
	records, err := fs.Glob(tree, "docs/adr/0[0-9][0-9][0-9]-*.md")
	for _, r := range records {
		f.decisions[path.Base(r)[:4]] = true
	}
	return f, err
}

// has reports whether the tree has a path, which may have a star in it.
func (f treeFacts) has(p string) bool {
	if strings.Contains(p, "*") {
		found, err := fs.Glob(f.tree, p)
		return err == nil && len(found) > 0
	}
	_, err := fs.Stat(f.tree, p)
	return err == nil
}

// among reports whether a name, which may have a star in it, is in the set.
func among(set map[string]bool, name string) bool {
	if !strings.Contains(name, "*") {
		return set[name]
	}
	for n := range set {
		if ok, err := path.Match(name, n); err == nil && ok {
			return true
		}
	}
	return false
}

// spanFaults is what a piece of code in a page's line names and the tree
// does not have: a path that begins at one of the tree's own directories, a
// file by its name, a test, a flag, and a word of code — one with an
// underscore or a capital inside it.
func (f treeFacts) spanFaults(span string) (faults []string) {
	for _, m := range flagNamed.FindAllStringSubmatch(span, -1) {
		if !f.words[m[1]] {
			faults = append(faults, "the flag --"+m[1])
		}
	}
	for _, field := range strings.Fields(span) {
		field = strings.TrimPrefix(strings.Trim(field, `,;:()"'`), "./")
		top, _, deeper := strings.Cut(field, "/")
		switch {
		case strings.ContainsAny(field, "<>{}$|=…"):
		case deeper && f.tops[top]:
			if p, _, _ := strings.Cut(strings.TrimSuffix(field, "/"), ":"); !f.has(p) {
				faults = append(faults, "the path "+field)
			}
			continue
		case testName.MatchString(field):
			if !among(f.tests, field) {
				faults = append(faults, "the test "+field)
			}
			continue
		case bareFile.MatchString(field):
			if !among(f.files, field) && !slices.Contains(namesOfOthers, field) {
				faults = append(faults, "the file "+field)
			}
			continue
		case deeper:
			continue
		}
		for _, w := range wordNamed.FindAllString(field, -1) {
			if !strings.Contains(strings.Trim(w, "_"), "_") && !innerCapital.MatchString(w) {
				continue
			}
			if !among(f.words, w) && !slices.Contains(namesOfOthers, w) && saidToBeAbsent[w] == "" {
				faults = append(faults, "the name "+w)
			}
		}
	}
	return faults
}

// faults is what a page names and the tree does not have, each with the
// line it stands at. A link leads from the page; one by URL is not read.
func (f treeFacts) faults(page, text string) (faults []string) {
	headings := map[string]bool{}
	prose(text, func(_ int, line string) {
		if m := headingText.FindStringSubmatch(line); m != nil {
			headings[headingSlug(m[1])] = true
		}
	})
	retired := page == cataloguePage // the catalogue alone may name a number it retired
	prose(text, func(n int, line string) {
		say := func(what string) { faults = append(faults, fmt.Sprintf("%s:%d: %s", page, n, what)) }
		for _, m := range codeSpan.FindAllStringSubmatch(line, -1) {
			for _, what := range f.spanFaults(m[1]) {
				say(what)
			}
		}
		for _, m := range pageLink.FindAllStringSubmatch(line, -1) {
			to, place, _ := strings.Cut(m[1], "#")
			switch {
			case strings.Contains(m[1], "://"), strings.HasPrefix(m[1], "mailto:"):
			case to == "" && !headings[place]:
				say("the place #" + place + " of its own")
			case to != "" && !f.has(path.Join(path.Dir(page), to)):
				say("the link " + to)
			}
		}
		for _, m := range claimNamed.FindAllString(line, -1) {
			if !f.claims[m] {
				say("the claim " + m)
			}
		}
		for _, m := range trialNamed.FindAllString(line, -1) {
			if !f.trials[m] {
				say("the trial row " + m)
			}
		}
		for _, m := range decision.FindAllString(line, -1) {
			for _, d := range fourDigits.FindAllString(m, -1) {
				if !f.decisions[d] {
					say("the decision ADR " + d)
				}
			}
		}
		for _, m := range controlNamed.FindAllString(line, -1) {
			if !f.controls[m] && !retired {
				say("the control " + m)
			}
		}
	})
	return faults
}

// counted is a number the pages give of a thing the tree can count.
type counted struct {
	what  string
	said  *regexp.Regexp // its one group is the number
	pages []string       // the pages that give it
	of    func(tree fs.FS) (int, error)
}

// lines counts the matches of a pattern in the files a glob names.
func lines(glob, pattern string) func(fs.FS) (int, error) {
	return func(tree fs.FS) (int, error) {
		names, err := fs.Glob(tree, glob)
		if err != nil {
			return 0, err
		}
		n := 0
		for _, name := range names {
			raw, err := fs.ReadFile(tree, name)
			if err != nil {
				return 0, err
			}
			n += len(regexp.MustCompile(pattern).FindAllString(string(raw), -1))
		}
		return n, nil
	}
}

// fuzzTargets counts them in the whole tree.
func fuzzTargets(tree fs.FS) (int, error) {
	f, err := factsOf(tree)
	n := 0
	for name := range f.tests {
		if strings.HasPrefix(name, "Fuzz") {
			n++
		}
	}
	return n, err
}

// The numbers are read as digits: a number in words is no number to this
// check, and it says so.
var counts = []counted{
	{"kinds of event", regexp.MustCompile(`(\S+) event kinds`), []string{cataloguePage, "docs/compliance/banking.md"},
		lines("internal/contracts/audit_event/audit_event.go", `(?m)^\tKind[A-Za-z]+ +Kind = "`)},
	{"fuzz targets", regexp.MustCompile(`(\S+) fuzz targets`), []string{cataloguePage, "docs/compliance/openssf-best-practices.md"}, fuzzTargets},
	{"rules for Semgrep", regexp.MustCompile(`(\S+) rules of our own`), []string{cataloguePage}, lines("scripts/semgrep/rules.yml", `(?m)^  - id: `)},
	{"reports of the corpus", regexp.MustCompile(`(\S+) reports, `), []string{cataloguePage}, lines("test/corpus/sev-snp/manifest.tsv", `(?m)^[^\t\n]+\t(file|receipt)\t`)},
	{"models of the protocols", regexp.MustCompile(`(\S+) models, [0-9]+ recorded verdicts`), []string{cataloguePage}, func(tree fs.FS) (int, error) {
		names, err := fs.Glob(tree, "formal/*.pv")
		return len(names), err
	}},
	{"direct dependencies", regexp.MustCompile(`(\S+) direct dependencies`), []string{"docs/security/assurance_case.md"}, func(tree fs.FS) (int, error) {
		raw, err := fs.ReadFile(tree, "go.mod")
		first, _, _ := strings.Cut(string(raw), "\n)\n")
		return len(regexp.MustCompile(`(?m)^\t[^\s/]+\.[^\s]+ v[^\s]+$`).FindAllString(first, -1)), err
	}},
}

// The check finds each fault it is for and names the line it stands at, and
// passes what it must: a star, a test's name with one, a field of a
// setting, a retired control in the catalogue, a word that is another's.
func TestCatalogue_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	facts := treeFacts{tree: os.DirFS(t.TempDir()), tops: map[string]bool{"internal": true, "docs": true},
		files: map[string]bool{"gate.go": true}, tests: map[string]bool{"TestGate_Opens": true}, words: map[string]bool{"tcb_floor": true, "kds-url": true, "MinVersion": true},
		claims: map[string]bool{"C1": true}, trials: map[string]bool{"T1": true}, controls: map[string]bool{"VG-001": true}, decisions: map[string]bool{"0001": true}}
	page := strings.Join([]string{
		"# A page",
		"`gate.go`, `TestGate_*`, `tee.peer.tcb_floor`, `--kds-url`, `MinVersion: x`, `[user_check]`, `internal/<name>/`, C1, T1, VG-001, ADR 0001, [here](#a-page).",
		"`door.go` `TestDoor_Opens` `TestDoor*` `internal/door/`",
		"`tee.peer.tcb_ceiling` `--amd-kds-url` `LogReader`",
		"C2, T2, VG-002, ADR 0001, 0002 and 0003.",
		"[there](door.md) [nowhere](#another-page) [out](https://example.com/door.md#x)",
		"```",
		"`nothing.go` is read in a block of code, nor C9",
		"```",
	}, "\n")
	want := []string{
		"docs/a.md:3: the file door.go", "docs/a.md:3: the test TestDoor_Opens", "docs/a.md:3: the test TestDoor*", "docs/a.md:3: the path internal/door/",
		"docs/a.md:4: the name tcb_ceiling", "docs/a.md:4: the flag --amd-kds-url", "docs/a.md:4: the name LogReader",
		"docs/a.md:5: the claim C2", "docs/a.md:5: the trial row T2", "docs/a.md:5: the decision ADR 0002", "docs/a.md:5: the decision ADR 0003", "docs/a.md:5: the control VG-002",
		"docs/a.md:6: the link door.md", "docs/a.md:6: the place #another-page of its own",
	}
	if got := facts.faults("docs/a.md", page); !slices.Equal(got, want) {
		t.Errorf("the check's faults:\n got %q\nwant %q", got, want)
	}
	if got := facts.faults(cataloguePage, "VG-015 is retired."); len(got) != 0 {
		t.Errorf("the catalogue may name a number it retired, and the check says %q", got)
	}
}

// Whatever the pages name is in the tree, what they say is not there is not,
// and what they count is what there is.
func TestCatalogue_ThePagesNameWhatIsInTheTree(t *testing.T) {
	t.Parallel()
	tree := os.DirFS(locateModuleRoot(t))
	facts, err := factsOf(tree)
	if err != nil {
		t.Fatalf("read the tree: %v", err)
	}
	if len(facts.tests) == 0 || len(facts.product) == 0 || len(facts.claims) == 0 || len(facts.trials) == 0 || len(facts.controls) == 0 || len(facts.decisions) == 0 {
		t.Fatalf("%d tests, %d words of the product, %d claims, %d trial rows, %d controls, %d decisions: the check read nothing of one of them",
			len(facts.tests), len(facts.product), len(facts.claims), len(facts.trials), len(facts.controls), len(facts.decisions))
	}
	pages := map[string]string{}
	for _, page := range heldPages {
		raw, err := fs.ReadFile(tree, page)
		if err != nil {
			t.Fatalf("read %s: %v", page, err)
		}
		pages[page] = string(raw)
		if faults := facts.faults(page, pages[page]); len(faults) > 0 {
			t.Errorf("%d names that are not in the tree:\n%s", len(faults), strings.Join(faults, "\n"))
		}
	}
	for name, page := range saidToBeAbsent {
		if !strings.Contains(pages[page], name) {
			t.Errorf("%s is kept as a name %s says is absent, and the page does not name it", name, page)
		}
		if facts.product[name] {
			t.Errorf("%s says there is no %s, and the product has one", page, name)
		}
	}
	for _, c := range counts {
		n, err := c.of(tree)
		if err != nil || n == 0 {
			t.Errorf("count the %s: %d, %v", c.what, n, err)
			continue
		}
		for _, page := range c.pages {
			said := c.said.FindAllStringSubmatch(strings.Join(strings.Fields(pages[page]), " "), -1)
			if len(said) == 0 {
				t.Errorf("%s does not say how many %s there are", page, c.what)
			}
			for _, m := range said {
				if got, err := strconv.Atoi(strings.TrimLeft(m[1], "(*")); err != nil || got != n {
					t.Errorf("%s says %q; the tree has %d %s", page, m[0], n, c.what)
				}
			}
		}
	}
}

// Every decision has its place in the catalogue: a control names it, or the
// list of what is no control does. So a decision that adds a control cannot
// be left out of the catalogue without a word.
func TestCatalogue_EveryDecisionHasItsPlace(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, cataloguePage))
	if err != nil {
		t.Fatalf("read the catalogue: %v", err)
	}
	named := map[string]bool{}
	for _, m := range decision.FindAllString(string(raw), -1) {
		for _, d := range fourDigits.FindAllString(m, -1) {
			named[d] = true
		}
	}
	records, err := filepath.Glob(filepath.Join(root, "docs", "adr", "0[0-9][0-9][0-9]-*.md"))
	if err != nil || len(records) == 0 {
		t.Fatalf("%d decisions, %v: the check read nothing", len(records), err)
	}
	for _, r := range records {
		if d := filepath.Base(r)[:4]; !named[d] {
			t.Errorf("no control names %s, and it is not in the catalogue's list of what is none", filepath.Base(r))
		}
	}
}

// Every family of TEEs the code knows is one the pages place: shipped, a
// destination for keys, a kit for measurement, or for tests.
func TestCatalogue_EveryFamilyIsPlaced(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	placed := map[tee.Provider]string{tee.ProviderAWSNitro: "AWS Nitro Enclaves", tee.ProviderAzureSGX: "Azure SGX", tee.ProviderIntelSGXDCAP: "Intel SGX", tee.ProviderSimulated: ""}
	for page, begins := range map[string]string{cataloguePage: "| VG-001 |", "docs/security/threat_model.md": "| Shipped backends |"} {
		raw, err := os.ReadFile(filepath.Join(root, page))
		if err != nil {
			t.Fatalf("read %s: %v", page, err)
		}
		_, row, found := strings.Cut(string(raw), "\n"+begins)
		row, _, _ = strings.Cut(row, "\n")
		if !found {
			t.Fatalf("%s has no row that begins %q", page, begins)
		}
		for _, p := range tee.AllProviders() {
			name, apart := placed[p]
			if apart && (name == "" || strings.Contains(row, name) || strings.Contains(row, "`"+string(p)+"`")) {
				continue
			}
			if !strings.Contains(row, "`"+string(p)+"`") {
				t.Errorf("%s: the row %q does not name %s", page, begins, p)
			}
		}
	}
}
