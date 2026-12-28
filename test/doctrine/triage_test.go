// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const triageTable = "docs/operator/triage_table.md"

// aLine is where a line of a daemon's log is said, with what fields, and by which
// of the daemons.
type aLine struct {
	at     string
	fields map[string]bool
	by     map[string]bool
}

// Whoever is called by a line of level ERROR looks it up in the triage table.
// Each that a daemon can say has its row there. No row is of a line that none
// says any more, gives one to a daemon that does not say it, or names a field that
// its line does not have.
func TestTriageTable_HasEveryErrorThatADaemonLogs(t *testing.T) {
	root, said := locateModuleRoot(t), map[string]aLine{} // by its words
	daemons := []string{"sagvd", "acp-compute", "acp-bootstrap"}
	for _, daemon := range daemons {
		for dir := range madeOf(t, root, "cmd/"+daemon) {
			for words, line := range errorLines(t, root, filepath.Join(root, dir)) {
				maps.Copy(line.fields, said[words].fields)
				line.by = map[string]bool{daemon: true}
				maps.Copy(line.by, said[words].by)
				said[words] = line
			}
		}
	}
	require.Greater(t, len(said), 60, "the lines of level ERROR that the daemons can say")
	page := readText(t, triageTable)
	whole := strings.Join(strings.Fields(page), " ")
	for words, line := range said {
		if !strings.Contains(whole, words+"`") {
			t.Errorf("%s: %s has no row for the line %q", line.at, triageTable, words)
		}
	}
	first, others, _ := strings.Cut(page, "\n## The other lines of level `ERROR`\n")
	others, _, _ = strings.Cut(others, "\n## ")
	fields, marked, rows := regexp.MustCompile(`\([^)]*\)`), regexp.MustCompile("`([^`]*)`"), 0
	// What the first table marks as a line, a command, a report or the words of a
	// screen stands in one of the programs' texts, with anything where it has "…";
	// what it marks as a field and its value need not.
	aField, programs := regexp.MustCompile(`^"?[a-z_.]+"?: "?[\w-]+"?$`), programTexts(t, root)
	stands := func(words string) bool {
		return regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(words), "…", ".*")).MatchString(programs)
	}
	for _, row := range strings.Split(page, "\n") {
		if !strings.HasPrefix(row, "| **") {
			continue
		}
		cells, other := strings.Split(row, " | "), strings.Contains(others, row)
		if other {
			require.Len(t, cells, 4, row)
			rows++
		}
		has, lines := map[string]bool{}, []aLine{} // the fields of the row's lines, and these
		for _, is := range marked.FindAllStringSubmatch(fields.ReplaceAllString(cells[1], ""), -1) {
			known := false
			for words, line := range said {
				if strings.HasSuffix(is[1], words) {
					known = true
					maps.Copy(has, line.fields)
					lines = append(lines, line)
				}
			}
			switch {
			case !strings.Contains(is[1], " "):
			case other && !known:
				t.Errorf("%s has a row for %q, and no daemon says that at ERROR", triageTable, is[1])
			case strings.Contains(first, row) && !aField.MatchString(is[1]) && !stands(is[1]):
				t.Errorf("%s has a row for %q, and no program says that", triageTable, is[1])
			}
		}
		// Each daemon whose log the row names says one of its lines at the least,
		// and each line is one that a daemon named there says.
		named := slices.DeleteFunc(slices.Clone(daemons), func(daemon string) bool {
			return !regexp.MustCompile(`\b`+daemon+`\b`).MatchString(cells[2]) && !strings.Contains(cells[2], "each daemon's")
		})
		for _, daemon := range named {
			if len(lines) > 0 && !slices.ContainsFunc(lines, func(line aLine) bool { return line.by[daemon] }) {
				t.Errorf("%s: %s says none of the lines of the row: %s", triageTable, daemon, cells[1])
			}
		}
		for _, line := range lines {
			if len(named) > 0 && !slices.ContainsFunc(named, func(daemon string) bool { return line.by[daemon] }) {
				t.Errorf("%s: no daemon that the row names says the line of %s: %s", triageTable, line.at, cells[2])
			}
		}
		for _, field := range marked.FindAllStringSubmatch(strings.Join(fields.FindAllString(cells[1], -1), ""), -1) {
			if len(has) > 0 && !has[field[1]] {
				t.Errorf("%s: no line of the row has the field %q: %s", triageTable, field[1], cells[1])
			}
		}
	}
	require.Greater(t, rows, 20, "the rows of the other lines")
}

// madeOf are the directories of the packages of this module that the program in dir
// is made of.
func madeOf(t *testing.T, root, dir string) map[string]bool {
	t.Helper()
	made, next := map[string]bool{dir: true}, []string{dir}
	for len(next) > 0 {
		for _, f := range parsedIn(t, token.NewFileSet(), filepath.Join(root, next[0]), parser.ImportsOnly) {
			for _, i := range f.Imports {
				path, err := strconv.Unquote(i.Path.Value)
				require.NoError(t, err)
				if in, own := strings.CutPrefix(path, "github.com/vault-genome/vaultgenome-core/"); own && !made[in] {
					made[in], next = true, append(next, in)
				}
			}
		}
		next = next[1:]
	}
	return made
}

// parsedIn are the files of the package in dir but for its tests.
func parsedIn(t *testing.T, fset *token.FileSet, dir string, mode parser.Mode) (parsed []*ast.File) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)
	for _, path := range files {
		if !strings.HasSuffix(path, "_test.go") {
			f, err := parser.ParseFile(fset, path, nil, mode)
			require.NoError(t, err)
			parsed = append(parsed, f)
		}
	}
	return parsed
}

// programTexts are the texts that are written out in the programs' code, line by
// line, and the pages that they show.
func programTexts(t *testing.T, root string) string {
	t.Helper()
	var all []string
	for _, top := range []string{"cmd", "internal"} {
		require.NoError(t, filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
			case d.IsDir():
				all = slices.AppendSeq(all, maps.Keys(texts(parsedIn(t, token.NewFileSet(), path, 0)...)))
			case filepath.Ext(path) == ".html":
				var page []byte
				page, err = os.ReadFile(path)
				all = append(all, string(page))
			}
			return err
		}))
	}
	return strings.Join(all, "\n")
}

// What gives a log a line of level ERROR, or one as loud as its reason, and
// where among its arguments the words stand.
var saysErrors = map[string]int{"Error": 0, "ErrorContext": 1, "Log": 2, "LogAttrs": 2, "sayRing": 1, "says": 1, "fault": 0}

// errorLines are the lines of level ERROR that the package in dir can say, by
// their words. A line whose words are not written out where it is said is one of
// those above, or fails the rule: nobody could look for it here. Its fields are
// among the texts that stand behind its words, and in what says it for it.
func errorLines(t *testing.T, root, dir string) map[string]aLine {
	t.Helper()
	fset, consts, says := token.NewFileSet(), map[string]string{}, map[string]map[string]bool{}
	parsed := parsedIn(t, fset, dir, 0)
	for _, f := range parsed {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if len(n.Names) != len(n.Values) {
						break
					}
					if text, ok := written(n.Values[i], nil); ok {
						consts[name.Name] = text
					}
				}
			case *ast.FuncDecl:
				if _, passes := saysErrors[n.Name.Name]; passes && n.Type.Params.NumFields() > 0 { // the Error of an error has none
					says[n.Name.Name] = texts(n)
				}
			}
			return true
		})
	}
	said := map[string]aLine{}
	for _, f := range parsed {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				of, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				at, ok := saysErrors[of.Sel.Name]
				if !ok || len(call.Args) <= at || quieter(call, at) || of.Sel.Name == "fault" && f.Name.Name != "restorer" {
					return true
				}
				if on, ok := of.X.(*ast.Ident); ok && on.Name == "http" { // http.Error answers, and logs nothing
					return true
				}
				where := fset.Position(call.Pos())
				rel, err := filepath.Rel(root, where.Filename)
				require.NoError(t, err)
				place := filepath.ToSlash(rel) + ":" + strconv.Itoa(where.Line)
				if words, ok := written(call.Args[at], consts); ok {
					if words != "" { // of no words is what says that it is over (sayRing)
						line := aLine{at: place, fields: texts(call.Args[at+1:]...)}
						maps.Copy(line.fields, says[of.Sel.Name])
						maps.Copy(line.fields, said[words].fields)
						said[words] = line
					}
				} else if _, passes := saysErrors[fn.Name.Name]; !passes {
					t.Errorf("%s: a line of level ERROR whose words are not written out there", place)
				}
				return true
			})
		}
	}
	return said
}

// texts are the texts that are written out in each of these.
func texts[N ast.Node](in ...N) map[string]bool {
	out := map[string]bool{}
	for _, n := range in {
		ast.Inspect(n, func(n ast.Node) bool {
			if e, ok := n.(ast.Expr); ok {
				if text, ok := written(e, nil); ok {
					out[text] = true
				}
			}
			return true
		})
	}
	return out
}

// quieter reports whether a line whose level is given it is of a lower one than
// ERROR: it says so, or is a custodian's word, which is told at INFO or DEBUG.
func quieter(call *ast.CallExpr, at int) bool {
	if at != 2 {
		return false
	}
	level, ok := call.Args[1].(*ast.SelectorExpr)
	words, _ := written(call.Args[at], nil)
	return ok && level.Sel.Name != "LevelError" || words == "this custodian's word"
}

// written is a text as it is written out: whole, by the name of a constant, or
// the end of one that begins with another's words.
func written(e ast.Expr, consts map[string]string) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(e.Value)
		return text, err == nil && e.Kind == token.STRING
	case *ast.Ident:
		text, ok := consts[e.Name]
		return text, ok
	case *ast.BinaryExpr:
		return written(e.Y, consts)
	}
	return "", false
}
