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
	"testing/fstest"
	"unicode"
)

// A page of this repository says what the product is and does. What a run
// recorded is in the repository of the records, and what was changed is in
// the changelog and in git: a page gives the stamp of a run only as the way to
// its record, leads to the records as they are now, and to no pull request
// and no commit (CONTRIBUTING.md, "Documentation"). And every link of a page
// leads somewhere: to a file or a folder of the tree, and in a page to a place
// that it has.

const recordsRepository = "https://github.com/vault-genome/evidence"

var (
	anchorInLine = regexp.MustCompile(`<a id="([^"]+)"></a>`)
	headingText  = regexp.MustCompile(`^#{1,6}[ \t]+(.+?)[ \t]*$`)
	linkOfPage   = regexp.MustCompile(`\]\(([^)\s]+)(?: "[^"]*")?\)|(?:href|src)="([^"]+)"`)
	wholeLink    = regexp.MustCompile(`\[[^\]]*\]\([^)]*\)`)
	pathInCode   = regexp.MustCompile("`[^`\n]*/[^`\n]*`")
	runStamp     = regexp.MustCompile(`\b20[0-9]{6}T[0-9]{4,6}Z\b`)
	toRecords    = regexp.MustCompile(`^` + regexp.QuoteMeta(recordsRepository) + `/(?:blob|tree)/([^/#]+)`)
	toOurHistory = regexp.MustCompile(`^https://github\.com/vault-genome/[^/]+/(pull|commit)/`)
)

// headingSlug is the name GitHub gives a heading of a page: lower case, what
// is neither a letter, a digit, a hyphen nor an underscore left out, each
// space a hyphen.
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

// placesOf is what a link may name in a page — each anchor, and each heading
// by its slug, one that came before taking -1, -2, … as GitHub gives it — and
// the anchors that stand in it twice.
func placesOf(text string) (places map[string]bool, twice []string) {
	places = map[string]bool{}
	anchors, slugs := map[string]int{}, map[string]int{}
	prose(text, func(n int, line string) {
		for _, m := range anchorInLine.FindAllStringSubmatch(line, -1) {
			if first, ok := anchors[m[1]]; ok {
				twice = append(twice, fmt.Sprintf("%d: the anchor %q, already at line %d", n, m[1], first))
				continue
			}
			anchors[m[1]] = n
			places[m[1]] = true
		}
		if m := headingText.FindStringSubmatch(anchorInLine.ReplaceAllString(line, "")); m != nil {
			s := headingSlug(m[1])
			k := slugs[s]
			slugs[s] = k + 1
			if k > 0 {
				s = fmt.Sprintf("%s-%d", s, k)
			}
			places[s] = true
		}
	})
	return places, twice
}

// pageOf reads the pages of a tree, each once.
type pageOf struct {
	tree   fs.FS
	places map[string]map[string]bool
}

func (p pageOf) has(name, place string) (file, there bool) {
	if _, err := fs.Stat(p.tree, name); err != nil {
		return false, false
	}
	if place == "" || path.Ext(name) != ".md" {
		return true, true
	}
	if p.places[name] == nil {
		raw, err := fs.ReadFile(p.tree, name)
		if err != nil {
			return false, false
		}
		p.places[name], _ = placesOf(string(raw))
	}
	return true, p.places[name][place]
}

// faults is what is wrong with a page, each with the line it stands at, and
// how many links of the page were followed.
func (p pageOf) faults(name, text string) (faults []string, links int) {
	_, twice := placesOf(text)
	for _, t := range twice {
		faults = append(faults, name+":"+t)
	}
	prose(text, func(n int, line string) {
		say := func(what string) { faults = append(faults, fmt.Sprintf("%s:%d: %s", name, n, what)) }
		for _, m := range linkOfPage.FindAllStringSubmatch(line, -1) {
			to := m[1] + m[2]
			if strings.Contains(to, "://") {
				if r := toRecords.FindStringSubmatch(to); r != nil && r[1] != "main" {
					say("the link to the records at " + r[1] + ", not at main")
				}
				if h := toOurHistory.FindStringSubmatch(to); h != nil {
					say("the link to a " + h[1] + ": " + to)
				}
				continue
			}
			if strings.HasPrefix(to, "mailto:") {
				continue
			}
			links++
			file, place, _ := strings.Cut(to, "#")
			at := name
			if file != "" {
				at = path.Join(path.Dir(name), file)
			}
			switch file, there := p.has(at, place); {
			case !file:
				say("the link " + to + " leads to no file")
			case !there:
				say("the link " + to + " names a place that is not there")
			}
		}
		for _, s := range runStamp.FindAllString(pathInCode.ReplaceAllString(wholeLink.ReplaceAllString(line, ""), ""), -1) {
			say("the stamp of a run, " + s + ", with no way to its record")
		}
	})
	return faults, links
}

// The check finds each fault it is for and names where it stands, and passes
// what it must pass: a place by an anchor, by a heading and by a heading that
// stands twice, a folder, a line of the code, a block of code, a stamp in a
// link or a path, a link by URL. The two links to records that are not there
// stand in two parts: scripts/check-evidence-links.py reads this file as well.
func TestPages_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	page := strings.Join([]string{
		"# A page",
		"[a](b.md), [b](b.md#c1), [c](b.md#a-heading), [d](b.md#a-heading-1), [e](../code/), [f](../code/x.go#L3), [g](#a-page) <img src=\"p.svg\">",
		"[h](c.md) [i](b.md#c2) [j](#nowhere) [k](../../out.md) <a href=\"q.svg\">",
		"[l](" + recordsRepository + "/tree/main/runs/kit/20261229T034809Z), `runs/kit/20261229T034809Z`, [20261229T034809Z](b.md)",
		"The run 20261229T034809Z of `20261014T0343Z`",
		"[m](" + recordsRepository + "/blob/65f56090/README.md) [n](https://github.com/vault-genome/vaultgenome-core/pull/1) [o](https://github.com/vault-genome/core/commit/71c38c6b) [p](https://github.com/others/x/pull/1)",
		"```",
		"[q](nowhere.md) 20261229T034809Z",
		"```",
		"<a id=\"x\"></a>",
		"<a id=\"x\"></a> [r](mailto:info@example.com)",
	}, "\n")
	tree := fstest.MapFS{
		"docs/a.md": {Data: []byte(page)}, "docs/p.svg": {}, "code/x.go": {},
		"docs/b.md": {Data: []byte("<a id=\"c1\"></a>\n## A heading\n\n## A heading\n\n```\n## c2\n```\n")},
	}
	want := []string{
		`docs/a.md:11: the anchor "x", already at line 10`,
		"docs/a.md:3: the link c.md leads to no file",
		"docs/a.md:3: the link b.md#c2 names a place that is not there",
		"docs/a.md:3: the link #nowhere names a place that is not there",
		"docs/a.md:3: the link ../../out.md leads to no file",
		"docs/a.md:3: the link q.svg leads to no file",
		"docs/a.md:5: the stamp of a run, 20261229T034809Z, with no way to its record",
		"docs/a.md:5: the stamp of a run, 20261014T0343Z, with no way to its record",
		"docs/a.md:6: the link to the records at 65f56090, not at main",
		"docs/a.md:6: the link to a pull: https://github.com/vault-genome/vaultgenome-core/pull/1",
		"docs/a.md:6: the link to a commit: https://github.com/vault-genome/core/commit/71c38c6b",
	}
	got, links := pageOf{tree, map[string]map[string]bool{}}.faults("docs/a.md", page)
	if !slices.Equal(got, want) {
		t.Errorf("the page's faults:\n got %q\nwant %q", got, want)
	}
	if links != 14 {
		t.Errorf("the check followed %d links of the page, where it has 14 to follow", links)
	}
}

// The tree itself. What a kit keeps of its runs is a record and is not read,
// nor what is not the project's own: the code of others, and the hidden
// folders of tools.
func TestPages_SayWhatIsNowAndEveryLinkLeadsSomewhere(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	pages := pageOf{os.DirFS(root), map[string]map[string]bool{}}
	var faults []string
	read, links := 0, 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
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
		if path.Ext(d.Name()) != ".md" {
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
		f, n := pages.faults(filepath.ToSlash(rel), string(text))
		faults, read, links = append(faults, f...), read+1, links+n
		return nil
	})
	if err != nil {
		t.Fatalf("walk the tree: %v", err)
	}
	if read == 0 || links == 0 {
		t.Fatalf("%d pages, %d links: the check read nothing", read, links)
	}
	t.Logf("%d pages read, %d links followed", read, links)
	if len(faults) > 0 {
		t.Errorf("%d faults of the pages:\n%s", len(faults), strings.Join(faults, "\n"))
	}
}
