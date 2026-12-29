// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Every TLS of the product is 1.3, checks the other side, and leaves the
// agreement of the key to Go, whose first choice is the hybrid of ML-KEM-768
// and X25519 in the default build and in the one on the certified module
// alike. Until 2026-12-26 a page for banks said that the default build
// agreed it by X25519 alone: nothing held what is said of the channel to
// the code.

// setByOthers are the names that would take one of these away: the check of the
// certificate, the version, the key's agreement, the ciphers.
var setByOthers = []string{"InsecureSkipVerify", "MaxVersion", "CurvePreferences", "CipherSuites",
	"VersionSSL30", "VersionTLS10", "VersionTLS11", "VersionTLS12"}

// tlsFaults is what is wrong with the TLS a source file makes, and how many
// it makes. A name that is not ours is looked for everywhere in the file,
// for a config may be changed after it is made.
func tlsFaults(name string, src any) (faults []string, made int, err error) {
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, name, src, 0)
	if err != nil {
		return nil, 0, err
	}
	at := func(n ast.Node) string { return fmt.Sprintf("%s:%d", name, set.Position(n.Pos()).Line) }
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			if slices.Contains(setByOthers, n.Name) {
				faults = append(faults, at(n)+": names "+n.Name)
			}
		case *ast.CallExpr:
			if f, ok := n.Fun.(*ast.Ident); ok && f.Name == "new" && len(n.Args) == 1 && named(n.Args[0], "tls", "Config") {
				faults = append(faults, at(n)+": a tls.Config made with no MinVersion")
			}
		case *ast.ValueSpec:
			if named(n.Type, "tls", "Config") && len(n.Values) == 0 {
				faults = append(faults, at(n)+": a tls.Config made with no MinVersion")
			}
		case *ast.Field:
			if named(n.Type, "tls", "Config") {
				faults = append(faults, at(n)+": a tls.Config held by value, whose zero has no MinVersion")
			}
		case *ast.CompositeLit:
			if !named(n.Type, "tls", "Config") {
				return true
			}
			made++
			thirteen := false
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					key, _ := kv.Key.(*ast.Ident)
					thirteen = thirteen || key != nil && key.Name == "MinVersion" && named(kv.Value, "tls", "VersionTLS13")
				}
			}
			if !thirteen {
				faults = append(faults, at(n)+": a tls.Config whose MinVersion is not tls.VersionTLS13")
			}
		}
		return true
	})
	return faults, made, nil
}

// named reports whether an expression is pkg.name.
func named(e ast.Expr, pkg, name string) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != name {
		return false
	}
	x, ok := s.X.(*ast.Ident)
	return ok && x.Name == pkg
}

// The check finds each fault it is for.
func TestTLS_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	src := strings.Join([]string{
		"package x",
		"var good = &tls.Config{MinVersion: tls.VersionTLS13}",
		"var none = &tls.Config{}",
		"var old = &tls.Config{MinVersion: tls.VersionTLS12}",
		"var blind = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}",
		"func later() { good.CurvePreferences = nil }",
		"func lower() { good.MinVersion = tls.VersionTLS12 }",
		"var empty tls.Config",
		"var made = new(tls.Config)",
		"type held struct { c tls.Config; p *tls.Config }",
		"var ours *tls.Config",
		"var others = use(MaxVersion, CipherSuites, VersionSSL30, VersionTLS10, VersionTLS11)",
		"var high = &tls.Config{MaxVersion: tls.VersionTLS13}",
		"var other = http.Server{Addr: a}",
	}, "\n")
	want := []string{
		"x.go:3: a tls.Config whose MinVersion is not tls.VersionTLS13",
		"x.go:4: a tls.Config whose MinVersion is not tls.VersionTLS13",
		"x.go:4: names VersionTLS12",
		"x.go:5: names InsecureSkipVerify",
		"x.go:6: names CurvePreferences",
		"x.go:7: names VersionTLS12",
		"x.go:8: a tls.Config made with no MinVersion",
		"x.go:9: a tls.Config made with no MinVersion",
		"x.go:10: a tls.Config held by value, whose zero has no MinVersion",
		"x.go:12: names MaxVersion", "x.go:12: names CipherSuites", "x.go:12: names VersionSSL30", "x.go:12: names VersionTLS10", "x.go:12: names VersionTLS11",
		"x.go:13: a tls.Config whose MinVersion is not tls.VersionTLS13", "x.go:13: names MaxVersion",
	}
	got, made, err := tlsFaults("x.go", src)
	if err != nil || made != 5 || !slices.Equal(got, want) {
		t.Errorf("made %d, %v:\n got %q\nwant %q", made, err, got, want)
	}
}

func TestTLS_EveryConfigIsThirteenAndLeavesTheKeyToGo(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	made := 0
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(p) != ".go" || strings.HasSuffix(p, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			faults, n, err := tlsFaults(p, nil)
			made += n
			for _, f := range faults {
				t.Error(strings.Replace(f, p, filepath.ToSlash(rel), 1))
			}
			return err
		})
		if err != nil {
			t.Fatalf("read %s: %v", top, err)
		}
	}
	if made == 0 {
		t.Fatal("no tls.Config found in the product: the check read nothing")
	}
	t.Logf("%d TLS configurations of the product read", made)
}
