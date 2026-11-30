// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// A claim of VERIFIABLE-CLAIMS.md is reached by its anchor, the
// `<a id="cN"></a>` above its heading: the README, STATUS, KNOWN_ISSUES,
// the operator's documents and the register itself link a claim so, and
// so does the project's site. Until 2026-11-30 the custodians' record on
// hardware, C63, had none, and the seven links to it opened the register
// at its top: nothing held the register to its anchors, nor a link to
// what it names.

const claimsRegister = "VERIFIABLE-CLAIMS.md"

var (
	claimHeading   = regexp.MustCompile(`^### (C[0-9]+) — `)
	anchorAlone    = regexp.MustCompile(`^<a id="([^"]+)"></a>$`)
	anchorInLine   = regexp.MustCompile(`<a id="([^"]+)"></a>`)
	headingText    = regexp.MustCompile(`^#{1,6}[ \t]+(.+?)[ \t]*$`)
	linkToRegister = regexp.MustCompile(`\]\(([^)\s#]*` + regexp.QuoteMeta(claimsRegister) + `)#([^)\s]+)\)`)
	linkInRegister = regexp.MustCompile(`\]\(#([^)\s]+)\)`)
)

// headingSlug is the name GitHub gives a heading of the register: lower
// case, what is neither a letter, a digit, a hyphen nor an underscore left
// out, each space a hyphen.
func headingSlug(text string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(text) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

// prose calls each line of a markdown document that is not inside a fenced
// block of code, with its number.
func prose(text string, each func(n int, line string)) {
	fenced := false
	for i, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if !fenced {
			each(i+1, line)
		}
	}
}

// registerTargets is what a link may name in the register — each anchor,
// and each heading by its slug, a slug that came before taking -1, -2, … as
// GitHub gives it — and what the register itself gets wrong: a claim with
// no anchor of its own above its heading, a claim twice, an anchor twice.
func registerTargets(text string) (map[string]bool, []string) {
	targets := map[string]bool{}
	anchors := map[string]int{}
	slugs := map[string]int{}
	claims := map[string]int{}
	var faults []string
	var lines []string
	prose(text, func(n int, line string) {
		for len(lines) < n-1 {
			lines = append(lines, "")
		}
		lines = append(lines, line)
		for _, m := range anchorInLine.FindAllStringSubmatch(line, -1) {
			if first, ok := anchors[m[1]]; ok {
				faults = append(faults, fmt.Sprintf("line %d: the anchor %q, already at line %d", n, m[1], first))
				continue
			}
			anchors[m[1]] = n
			targets[m[1]] = true
		}
		if m := headingText.FindStringSubmatch(line); m != nil {
			s := headingSlug(m[1])
			if k := slugs[s]; k > 0 {
				slugs[s] = k + 1
				s = fmt.Sprintf("%s-%d", s, k)
			} else {
				slugs[s] = 1
			}
			targets[s] = true
		}
		m := claimHeading.FindStringSubmatch(line)
		if m == nil {
			return
		}
		if first, ok := claims[m[1]]; ok {
			faults = append(faults, fmt.Sprintf("line %d: %s, already at line %d", n, m[1], first))
			return
		}
		claims[m[1]] = n
		j := len(lines) - 2
		for j >= 0 && strings.TrimSpace(lines[j]) == "" {
			j--
		}
		want := strings.ToLower(m[1])
		var above []string
		if j >= 0 {
			above = anchorAlone.FindStringSubmatch(strings.TrimSpace(lines[j]))
		}
		if above == nil || above[1] != want {
			faults = append(faults, fmt.Sprintf("line %d: %s has no <a id=%q></a> above its heading", n, m[1], want))
		}
	})
	return targets, faults
}

// linkFaults is each link of the document at name, a path from the root
// of the tree, into the register that does not land: one whose path is not
// the register's, or that names what the register does not have; and how
// many links it read. Within the register a link to a place of its own is
// read too. A link by URL is to a register of another commit, and is not
// read here.
func linkFaults(name, text string, targets map[string]bool) ([]string, int) {
	var faults []string
	read := 0
	prose(text, func(n int, line string) {
		for _, m := range linkToRegister.FindAllStringSubmatch(line, -1) {
			if strings.Contains(m[1], "://") {
				continue
			}
			read++
			if to := path.Clean(path.Join(path.Dir(name), m[1])); to != claimsRegister {
				faults = append(faults, fmt.Sprintf("%s:%d: %s#%s leads to %s, not to the register", name, n, m[1], m[2], to))
			} else if !targets[m[2]] {
				faults = append(faults, fmt.Sprintf("%s:%d: links #%s, which the register does not have", name, n, m[2]))
			}
		}
		if name != claimsRegister {
			return
		}
		for _, m := range linkInRegister.FindAllStringSubmatch(line, -1) {
			read++
			if !targets[m[1]] {
				faults = append(faults, fmt.Sprintf("%s:%d: links #%s, which the register does not have", name, n, m[1]))
			}
		}
	})
	return faults, read
}

// The check finds each fault it is for and names where it stands, and
// passes what it must pass: an anchor a blank line above its heading, a
// link by a heading's slug, a link by URL.
func TestClaims_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	register := strings.Join([]string{
		"# Register",
		"",
		"<a id=\"c1\"></a>",
		"### C1 — anchored right above",
		"",
		"<a id=\"c2\"></a>",
		"",
		"### C2 — anchored a blank line above",
		"",
		"### C3 — no anchor",
		"",
		"<a id=\"c5\"></a>",
		"### C4 — the anchor of another",
		"",
		"<a id=\"c1\"></a>",
		"",
		"```",
		"### C9 — inside a block of code, not a claim",
		"```",
		"",
		"## What we do not claim",
		"",
		"See [C1](#c1), [C3](#c3) and [the list](#what-we-do-not-claim).",
		"",
		"## What we do not claim",
	}, "\n")
	targets, faults := registerTargets(register)
	wantFaults := []string{
		`line 10: C3 has no <a id="c3"></a> above its heading`,
		`line 13: C4 has no <a id="c4"></a> above its heading`,
		`line 15: the anchor "c1", already at line 3`,
	}
	slices.Sort(faults)
	if !slices.Equal(faults, wantFaults) {
		t.Errorf("the register's faults:\n got %q\nwant %q", faults, wantFaults)
	}
	for _, s := range []string{"c1", "c2", "c5", "what-we-do-not-claim", "what-we-do-not-claim-1", "c1--anchored-right-above"} {
		if !targets[s] {
			t.Errorf("the register has %q, and the check does not know it", s)
		}
	}
	if targets["c9--inside-a-block-of-code-not-a-claim"] {
		t.Error("a heading inside a block of code was taken for one")
	}

	docs := map[string]string{
		claimsRegister:           register,
		"README.md":              "[C1](VERIFIABLE-CLAIMS.md#c1) [C3](VERIFIABLE-CLAIMS.md#c3) [not](VERIFIABLE-CLAIMS.md#what-we-do-not-claim)",
		"docs/STATUS.md":         "[C2](../VERIFIABLE-CLAIMS.md#c2) [C1](VERIFIABLE-CLAIMS.md#c1)",
		"docs/operator/07.md":    "[C2](../../VERIFIABLE-CLAIMS.md#c2) [main](https://github.com/o/r/blob/main/VERIFIABLE-CLAIMS.md#c99)",
		"docs/operator/fence.md": "```\n[C3](../../VERIFIABLE-CLAIMS.md#c3)\n```",
	}
	var got []string
	links := 0
	for name, text := range docs {
		f, n := linkFaults(name, text, targets)
		got, links = append(got, f...), links+n
	}
	// Three in the README, two in STATUS, one in 07 (the URL is not read),
	// none in a block of code, three in the register to places of its own.
	if links != 9 {
		t.Errorf("the check read %d links of the documents, where they have 9 it reads", links)
	}
	slices.Sort(got)
	want := []string{
		"README.md:1: links #c3, which the register does not have",
		"VERIFIABLE-CLAIMS.md:23: links #c3, which the register does not have",
		"docs/STATUS.md:1: VERIFIABLE-CLAIMS.md#c1 leads to docs/VERIFIABLE-CLAIMS.md, not to the register",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the links' faults:\n got %q\nwant %q", got, want)
	}
}

// The tree itself: every claim of the register has its anchor above its
// heading, and every link into the register from a document of the tree
// lands on what it names. The records of the kits' runs are kept as they
// were written and are not read, nor what is not the project's own: the
// code of others, and the hidden folders of tools.
func TestClaims_EveryClaimHasItsAnchorAndEveryLinkLands(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	register, err := os.ReadFile(filepath.Join(root, claimsRegister))
	if err != nil {
		t.Fatalf("read the register: %v", err)
	}
	targets, faults := registerTargets(string(register))
	read, links, linking := 0, 0, 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch name := d.Name(); {
			case name == "node_modules", name == "third_party", name == "vendor", name == "evidence":
				return filepath.SkipDir
			case p != root && strings.HasPrefix(name, ".") && name != ".github":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		text, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		read++
		f, n := linkFaults(filepath.ToSlash(rel), string(text), targets)
		faults, links = append(faults, f...), links+n
		if n > 0 {
			linking++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the tree: %v", err)
	}
	if read == 0 || !targets["c1"] {
		t.Fatalf("read %d documents, and the register's first claim is not among its targets: the check read nothing", read)
	}
	t.Logf("%d documents read, %d of them with links into the register: %d links", read, linking, links)
	if len(faults) > 0 {
		t.Errorf("%d faults of the register's anchors and the links to it:\n%s", len(faults), strings.Join(faults, "\n"))
	}
}
