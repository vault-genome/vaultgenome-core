// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A command that writes its own help names in it every flag it takes. A person
// who asks a command what it takes has no other place to learn it from:
// `acpctl genome seal -h` ended in [...] for five flags of its own, one of
// which the operator's guide told a person to use.

// commandHelp is one command that writes its own help: the flags it takes, and
// what its help says.
type commandHelp struct {
	name, at string
	flags    []string
	text     string
}

// unnamed is the flags the help does not name.
func (c commandHelp) unnamed() (left []string) {
	for _, f := range c.flags {
		if !regexp.MustCompile(`(^|[^\w-])--?` + regexp.QuoteMeta(f) + `($|[^\w-])`).MatchString(c.text) {
			left = append(left, f)
		}
	}
	return left
}

// commandsOfTheirOwnHelp reads the programs' package in dir. A command is a
// function that makes a flag set and gives it a Usage of its own; its flags are
// those it defines on the set, and those a function of the package defines that
// it hands the set to.
func commandsOfTheirOwnHelp(t *testing.T, dir string) (found []commandHelp) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset, bodies := token.NewFileSet(), map[string]*ast.FuncDecl{}
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil && fn.Recv == nil {
				bodies[fn.Name.Name] = fn
			}
		}
	}
	for _, fn := range bodies {
		c := commandHelp{at: fset.Position(fn.Pos()).String()}
		sets, own := map[string]bool{}, false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			a, ok := n.(*ast.AssignStmt)
			if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
				return true
			}
			if call, ok := a.Rhs[0].(*ast.CallExpr); ok && called(call) == "flag.NewFlagSet" {
				if set, ok := a.Lhs[0].(*ast.Ident); ok {
					sets[set.Name], c.name = true, literal(call.Args[0])
				}
			}
			if s, ok := a.Lhs[0].(*ast.SelectorExpr); ok && s.Sel.Name == "Usage" {
				if help, ok := a.Rhs[0].(*ast.FuncLit); ok {
					c.text, own = said(help, bodies)
				}
			}
			return true
		})
		if len(sets) == 0 || !own {
			continue
		}
		c.flags = flagsOn(fn, sets, bodies)
		found = append(found, c)
	}
	slices.SortFunc(found, func(a, b commandHelp) int { return strings.Compare(a.at, b.at) })
	return found
}

// said is every string of the help, those of the package's functions it calls
// among them, and whether the help is the command's own: one that prints the
// package's list of the flags names them all.
func said(help ast.Node, bodies map[string]*ast.FuncDecl) (text string, own bool) {
	var all strings.Builder
	own = true
	ast.Inspect(help, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				all.WriteString(literal(x) + "\n")
			}
		case *ast.SelectorExpr:
			own = own && x.Sel.Name != "PrintDefaults"
		case *ast.CallExpr:
			if fn, ok := x.Fun.(*ast.Ident); ok && bodies[fn.Name] != nil && bodies[fn.Name].Body != help {
				more, its := said(bodies[fn.Name].Body, bodies)
				all.WriteString(more)
				own = own && its
			}
		}
		return true
	})
	return all.String(), own
}

// flagsOn is the names of the flags fn defines on the sets, itself or by a
// function of the package it hands one of them to.
func flagsOn(fn *ast.FuncDecl, sets map[string]bool, bodies map[string]*ast.FuncDecl) (names []string) {
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if s, ok := call.Fun.(*ast.SelectorExpr); ok {
			if set, ok := s.X.(*ast.Ident); ok && sets[set.Name] && definesAFlag(s.Sel.Name) {
				for _, a := range call.Args {
					if name := literal(a); name != "" {
						names = append(names, name)
						break
					}
				}
			}
			return true
		}
		helper, ok := call.Fun.(*ast.Ident)
		if !ok || bodies[helper.Name] == nil || bodies[helper.Name] == fn {
			return true
		}
		for i, a := range call.Args {
			if set, ok := a.(*ast.Ident); ok && sets[set.Name] {
				if as := parameter(bodies[helper.Name], i); as != "" {
					names = append(names, flagsOn(bodies[helper.Name], map[string]bool{as: true}, bodies)...)
				}
			}
		}
		return true
	})
	return names
}

// definesAFlag says whether a method of a flag set of this name defines a flag.
func definesAFlag(method string) bool {
	kinds := []string{"Bool", "Duration", "Float64", "Int", "Int64", "String", "Uint", "Uint64"}
	return slices.Contains(kinds, method) || slices.Contains(kinds, strings.TrimSuffix(method, "Var")) ||
		slices.Contains([]string{"Var", "TextVar", "Func", "BoolFunc"}, method)
}

// parameter is the name of the parameter i of fn.
func parameter(fn *ast.FuncDecl, i int) string {
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			if i == 0 {
				return name.Name
			}
			i--
		}
	}
	return ""
}

func called(call *ast.CallExpr) string {
	if s, ok := call.Fun.(*ast.SelectorExpr); ok {
		if x, ok := s.X.(*ast.Ident); ok {
			return x.Name + "." + s.Sel.Name
		}
	}
	return ""
}

// literal is the string e spells; empty for anything else.
func literal(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	return s
}

func TestACommandsOwnHelpNamesEveryFlag(t *testing.T) {
	programs, err := filepath.Glob("../../cmd/*")
	if err != nil {
		t.Fatal(err)
	}
	commands, flags := 0, 0
	for _, dir := range programs {
		for _, c := range commandsOfTheirOwnHelp(t, dir) {
			commands++
			flags += len(c.flags)
			if left := c.unnamed(); len(left) > 0 {
				t.Errorf("%s: the help of %q does not name what it takes: --%s", c.at, c.name, strings.Join(left, ", --"))
			}
		}
	}
	// The rule reads what it is to hold: a reading that found nothing would
	// pass it.
	if commands < 10 || flags < 50 {
		t.Fatalf("read %d commands with a help of their own, and %d flags of theirs", commands, flags)
	}
}
