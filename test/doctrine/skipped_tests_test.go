// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A test that passes itself over has checked nothing, and the run says «ok» all
// the same. It may where what it needs is not the repository's to give: another
// user, another build, another kernel, a service asked for by hand. For what the
// repository holds it fails. Until 2026-12-27 seven tests of the genuine evidence
// of a confidential GPU VM passed themselves over everywhere but on the computer
// that evidence was captured from: a file they read was not in the repository
// (TestRecords_HoldWhatTheirListsOfSumsName), and nobody was told.

// mayPassOver are the reasons a test may give, as it words them.
var mayPassOver = []struct {
	words string
	// where is a file that has what such a test waits for, and what it says
	// there: they do run somewhere.
	where, says string
}{
	// The user root reads and writes whatever a file's mode says.
	{words: `^root |^permission bits do not bind root|^file permissions do not restrict root`},
	// The certified module has less, and another source of randomness (ADR 0030).
	{words: `fips140=only|FIPS 140-3 mode|in this build's mode|on this build|two suites available`,
		where: ".github/workflows/vault-gate.yml", says: "target: test-fips140-only"},
	{words: `^this build has (no )?ML-DSA$`, where: ".github/workflows/vault-gate.yml", says: "target: test-fips140-only"},
	// What a kernel or a file system lacks.
	{words: `AF_VSOCK|no vsock loopback|^symlinks unavailable|^the filesystem of |^this platform still reports a working directory`},
	// A machine that has for real what the test needs not to be there.
	{words: `^this host is a Nitro enclave|^a real /dev/sev-guest is present`},
	// Asked for by name.
	{words: `^set VG_GENOME_WORKER `, where: ".github/workflows/genome-worker.yml", says: "VG_GENOME_WORKER: "},
	{words: `^VG_VERAISON_URL not set`, where: "scripts/hardware-test/veraison-live/run.sh", says: "export VG_VERAISON_URL="},
	{words: `^asked at a release: make bulletins-fresh$`, where: ".github/workflows/release.yml", says: "run: make bulletins-fresh"},
	{words: `^VG_EARLIER names no earlier release$`, where: "scripts/upgrade_drill.sh", says: `VG_EARLIER="$WORK/programs"`},
	// A process that another test starts.
	{words: `^the helper process of `, where: "test/porttest/porttest_test.go", says: `"PORTTEST_HELPER=1"`},
}

// passOver is one place where a test passes itself over, and the words it
// gives: "" where it gives none.
type passOver struct {
	line  int
	words string
}

// passesOver are the places in a file of Go where a test passes itself over. A
// fuzz target passes over an input that is no case, and not itself.
func passesOver(name string, src any) ([]passOver, error) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, name, src, 0)
	if err != nil {
		return nil, err
	}
	var found []passOver
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && strings.HasPrefix(f.Name.Name, "Fuzz") {
			continue
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !slices.Contains([]string{"Skip", "Skipf", "SkipNow"}, sel.Sel.Name) {
				return true
			}
			var words strings.Builder
			for _, arg := range call.Args {
				ast.Inspect(arg, func(n ast.Node) bool {
					if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							words.WriteString(s)
						}
					}
					return true
				})
			}
			found = append(found, passOver{line: files.Position(call.Pos()).Line, words: words.String()})
			return true
		})
	}
	return found, nil
}

func TestTests_NoneIsPassedOverForWhatTheRepositoryHolds(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	used := make([]int, len(mayPassOver))
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && (d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules" || d.Name() == "evidence"):
			return fs.SkipDir
		case d.IsDir() || !strings.HasSuffix(p, "_test.go"):
			return nil
		}
		places, err := passesOver(p, nil)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		for _, place := range places {
			i := slices.IndexFunc(mayPassOver, func(may struct{ words, where, says string }) bool {
				return regexp.MustCompile(may.words).MatchString(place.words)
			})
			if i < 0 {
				t.Errorf("%s:%d passes itself over (%q): for what the repository holds a test fails; another reason has its place in mayPassOver", rel, place.line, place.words)
				continue
			}
			used[i]++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, may := range mayPassOver {
		if used[i] == 0 {
			t.Errorf("no test gives the reason %q any more", may.words)
		}
		if may.where != "" && !strings.Contains(readText(t, filepath.FromSlash(may.where)), may.says) {
			t.Errorf("%s does not say %q: do the tests of the reason %q run anywhere?", may.where, may.says, may.words)
		}
	}
}

// Every way to pass over is seen, wherever it stands in a test, with its words.
func TestTests_APassOverIsSeen(t *testing.T) {
	t.Parallel()
	places, err := passesOver("a_test.go", `package a

// t.Skip("in a comment")
func TestA(t *testing.T) {
	if _, err := os.ReadFile("chip.der"); err != nil {
		t.Skip("the chip is " + "not there")
	}
	t.Run("one", func(sub *testing.T) {
		sub.Skipf("no %s: %v", "kernel", err)
	})
}

func helper(tb testing.TB) { tb.SkipNow() }

func TestB(t *testing.T) { t.Skip(err); t.Log("Skip") }

func FuzzC(f *testing.F) { f.Fuzz(func(t *testing.T, raw []byte) { t.Skip("no case") }) }
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []passOver{{6, "the chip is not there"}, {9, "no %s: %vkernel"}, {13, ""}, {15, ""}}
	if !slices.Equal(places, want) {
		t.Errorf("%v, want %v", places, want)
	}
	if _, err := passesOver("b_test.go", "package"); err == nil {
		t.Error("a file that is no Go has no test that passes over")
	}
}
