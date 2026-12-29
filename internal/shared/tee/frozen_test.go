// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestFrozen_InterfaceSurface holds tee.go to the names it exports and to the
// methods of its three interfaces (R-10, ADR 0001). Every family implements
// them and everything above this package calls them, so a method added or
// renamed is a change of all of these at once.
//
// It reads the source of tee.go and compares it, both ways, with the lists
// below: the exported types, constants, variables and functions, and the
// methods of each interface. The families have files of their own, which it
// does not read.
func TestFrozen_InterfaceSurface(t *testing.T) {
	t.Parallel()

	// Every exported name of tee.go, and no other. Changing the list takes a
	// decision of its own (ADR 0001).
	wantIdentifiers := []string{
		"Evidence",
		"Measurement",
		"MeasurementFromBytes",
		"MeasurementOf",
		"Nonce",
		"NonceMinBytes",
		"Producer",
		"Sealer",
		"Verifier",
	}

	// The methods of each interface. Both sides are sorted before they are
	// compared.
	wantMethods := map[string][]string{
		"Producer": {"Measurement", "Quote"},
		"Verifier": {"Verify"},
		"Sealer":   {"Seal", "Unseal"},
	}

	pkgDir := locateTeePkgDir(t)
	teeGo := filepath.Join(pkgDir, "tee.go")

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, teeGo, nil, parser.SkipObjectResolution)
	require.NoError(t, err, "parse tee.go")

	var gotIdentifiers []string
	gotMethods := map[string][]string{}

	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if !s.Name.IsExported() {
						continue
					}
					gotIdentifiers = append(gotIdentifiers, s.Name.Name)
					if iface, ok := s.Type.(*ast.InterfaceType); ok {
						for _, m := range iface.Methods.List {
							for _, name := range m.Names {
								if name.IsExported() {
									gotMethods[s.Name.Name] =
										append(gotMethods[s.Name.Name], name.Name)
								}
							}
						}
					}
				case *ast.ValueSpec:
					for _, name := range s.Names {
						if name.IsExported() {
							gotIdentifiers = append(gotIdentifiers, name.Name)
						}
					}
				}
			}
		case *ast.FuncDecl:
			// Functions only: the methods of Measurement are not on the
			// list.
			if d.Recv == nil && d.Name.IsExported() {
				gotIdentifiers = append(gotIdentifiers, d.Name.Name)
			}
		}
	}

	sort.Strings(gotIdentifiers)
	sort.Strings(wantIdentifiers)
	require.Equal(t, wantIdentifiers, gotIdentifiers,
		"the names tee.go exports are not those of this list (R-10): "+
			"a change of them is a decision of its own (ADR 0001)")

	for iface := range wantMethods {
		sort.Strings(wantMethods[iface])
	}
	for iface := range gotMethods {
		sort.Strings(gotMethods[iface])
	}
	require.Equal(t, wantMethods, gotMethods,
		"the methods of an interface of tee.go are not those of this list (R-10): "+
			"every family implements them, and a change of them is a decision of its own (ADR 0001)")
}

// locateTeePkgDir returns the directory of this package's source, found from
// the test's working directory.
func locateTeePkgDir(t *testing.T) string {
	t.Helper()
	cwd, err := os.Getwd()
	require.NoError(t, err)
	// `go test` runs in the package's directory. Started elsewhere in the
	// tree, the test looks for it from there upward.
	if _, err := os.Stat(filepath.Join(cwd, "tee.go")); err == nil {
		return cwd
	}
	dir := cwd
	for i := 0; i < 8; i++ {
		candidate := filepath.Join(dir, "internal", "shared", "tee", "tee.go")
		if _, err := os.Stat(candidate); err == nil {
			return filepath.Dir(candidate)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not locate /internal/shared/tee from %s", cwd)
	return ""
}
