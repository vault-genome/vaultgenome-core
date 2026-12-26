// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The machines of this system let go of a connection that carries nothing
// in an order, the asker first (internal/shared/idle): a server that lets
// go first, as its asker writes a request on it, ends the request with
// EOF. On 2026-12-23 the custodians on machines heard each other so: their
// server held an idle connection for the 10 s of its ReadTimeout, they
// asked each other every 10 s, and held a connection for 90 s. Nothing
// held a server or a transport to the order; this does, over the product
// (cmd, internal, pkg): every http.Server it makes holds an idle
// connection for idle.Server, and every http.Transport for idle.Asker, or
// holds none (DisableKeepAlives).

const idlePackage = "github.com/vault-genome/vaultgenome-core/internal/shared/idle"

// idleFaults is what of the Go file src, read as name, breaks the order,
// at its line, and how many servers and transports the file makes.
func idleFaults(fset *token.FileSet, name string, src []byte) (faults []string, made int, err error) {
	f, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		return nil, 0, err
	}
	httpName, idleName := "", ""
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, 0, err
		}
		local := path.Base(p)
		if imp.Name != nil {
			local = imp.Name.Name
		}
		switch p {
		case "net/http":
			httpName = local
		case idlePackage:
			idleName = local
		}
	}
	if httpName == "" {
		return nil, 0, nil
	}
	// madeOf is "Server" or "Transport" for the types of net/http the
	// order is for, and empty for any other.
	madeOf := func(e ast.Expr) string {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		if x, ok := s.X.(*ast.Ident); !ok || x.Name != httpName {
			return ""
		}
		if s.Sel.Name == "Server" || s.Sel.Name == "Transport" {
			return s.Sel.Name
		}
		return ""
	}
	isIdle := func(e ast.Expr, want string) bool {
		s, ok := e.(*ast.SelectorExpr)
		if !ok || idleName == "" {
			return false
		}
		x, ok := s.X.(*ast.Ident)
		return ok && x.Name == idleName && s.Sel.Name == want
	}
	fault := func(n ast.Node, what string) {
		faults = append(faults, fmt.Sprintf("%s:%d: %s", name, fset.Position(n.Pos()).Line, what))
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			kind := madeOf(n.Type)
			if kind == "" {
				return true
			}
			made++
			held := false
			for _, el := range n.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				switch {
				case kind == "Server" && key.Name == "IdleTimeout":
					held = isIdle(kv.Value, "Server")
				case kind == "Transport" && key.Name == "IdleConnTimeout":
					held = held || isIdle(kv.Value, "Asker")
				case kind == "Transport" && key.Name == "DisableKeepAlives":
					v, ok := kv.Value.(*ast.Ident)
					held = held || ok && v.Name == "true"
				}
			}
			switch {
			case held:
			case kind == "Server":
				fault(n, "an http.Server that does not hold an idle connection for idle.Server")
			default:
				fault(n, "an http.Transport that holds an idle connection for other than idle.Asker")
			}
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 {
				if kind := madeOf(n.Args[0]); kind != "" {
					made++
					fault(n, "an http."+kind+" made by new, its idle connection held with no limit")
				}
			}
		case *ast.ValueSpec:
			if kind := madeOf(n.Type); kind != "" && len(n.Values) == 0 {
				made++
				fault(n, "an http."+kind+" declared with nothing in it, its idle connection held with no limit")
			}
		}
		return true
	})
	return faults, made, nil
}

// Every server and every transport the product makes keeps the order.
func TestIdle_EveryServerAndTransportOfTheProductKeepsTheOrder(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	fset := token.NewFileSet()
	var faults []string
	made := 0
	for _, top := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			found, n, err := idleFaults(fset, filepath.ToSlash(rel), src)
			if err != nil {
				return err
			}
			faults = append(faults, found...)
			made += n
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", top, err)
		}
	}
	if made == 0 {
		t.Fatal("the walk found no server and no transport in the product: it read nothing")
	}
	if len(faults) > 0 {
		t.Errorf("of the %d servers and transports of the product, these do not keep the order of internal/shared/idle:\n%s", made, strings.Join(faults, "\n"))
	}
}

// The check finds each way a server or a transport breaks the order — an
// idle time not set, set otherwise, a server set to the asker's, a
// transport made by new or declared with nothing in it —, under whatever
// names the file imports net/http and the order by, and passes the ways
// the order is kept.
func TestIdle_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	src := `package x

import (
	"net/http"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
)

var (
	kept      = &http.Server{Handler: nil, IdleTimeout: idle.Server}
	keptToo   = &http.Transport{IdleConnTimeout: idle.Asker}
	holdsNone = &http.Transport{DisableKeepAlives: true}
	unset     = &http.Server{ReadTimeout: 10 * time.Second}
	otherwise = http.Server{IdleTimeout: time.Minute}
	asAsker   = &http.Server{IdleTimeout: idle.Asker}
	forEver   = &http.Transport{}
	longer    = &http.Transport{IdleConnTimeout: 90 * time.Second}
	keepsSome = &http.Transport{DisableKeepAlives: false}
	byNew     = new(http.Transport)
	client    = &http.Client{Timeout: time.Second}
)

var bare http.Server
`
	faults, made, err := idleFaults(token.NewFileSet(), "x.go", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"x.go:14: an http.Server that does not hold an idle connection for idle.Server",
		"x.go:15: an http.Server that does not hold an idle connection for idle.Server",
		"x.go:16: an http.Server that does not hold an idle connection for idle.Server",
		"x.go:17: an http.Transport that holds an idle connection for other than idle.Asker",
		"x.go:18: an http.Transport that holds an idle connection for other than idle.Asker",
		"x.go:19: an http.Transport that holds an idle connection for other than idle.Asker",
		"x.go:20: an http.Transport made by new, its idle connection held with no limit",
		"x.go:24: an http.Server declared with nothing in it, its idle connection held with no limit",
	}
	if !slices.Equal(faults, want) || made != 11 {
		t.Fatalf("the faults found, of %d made:\n%s\nwant, of 11:\n%s", made, strings.Join(faults, "\n"), strings.Join(want, "\n"))
	}

	named := `package y

import (
	nethttp "net/http"

	order "github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/other/idle"
)

var (
	kept  = &nethttp.Server{IdleTimeout: order.Server}
	other = &nethttp.Transport{IdleConnTimeout: idle.Asker}
)
`
	faults, made, err = idleFaults(token.NewFileSet(), "y.go", []byte(named))
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"y.go:12: an http.Transport that holds an idle connection for other than idle.Asker"}
	if !slices.Equal(faults, want) || made != 2 {
		t.Fatalf("under other names, the faults found, of %d made:\n%s", made, strings.Join(faults, "\n"))
	}

	if faults, made, err := idleFaults(token.NewFileSet(), "z.go", []byte("package z\n\nvar Server struct{ IdleTimeout int }\n")); err != nil || faults != nil || made != 0 {
		t.Fatalf("a file that does not import net/http: %v, %d, %v", faults, made, err)
	}
}
