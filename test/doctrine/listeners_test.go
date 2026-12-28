// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// A port that a program of the product opens has its row in the threat
// model: who calls it, and what guards it. A new one changes the threat
// surface, and such a change is reviewed with its decision
// (docs/security/threat_model.md, "Maintenance"). Until 2026-12-26 the page
// had no such table, and three decisions had opened ports with no review.

// opensAPort is a call that opens one, in each language of the product.
var opensAPort = map[string]*regexp.Regexp{
	".go": regexp.MustCompile(`\b(?:net|tls|syscall|unix)\.Listen[A-Za-z]*\(|\bnet\.ListenConfig\b|\bnet\.File(?:Listener|PacketConn)\(|\.ListenAndServe(?:TLS)?\(`),
	".py": regexp.MustCompile(`(?:HTTPServer|(?:TCP|UDP|Unix[A-Za-z]*)Server|\b(?:create|start)_(?:unix_)?server|\.listen)\(`),
}

// portsOpened says how many ports each file of the product opens.
func portsOpened(tree fs.FS) (map[string]int, error) {
	ports := map[string]int{}
	for _, top := range []string{"cmd", "internal", "workers"} {
		err := fs.WalkDir(tree, top, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir() && (d.Name() == "tests" || d.Name() == "testdata"):
				return fs.SkipDir
			case d.IsDir() || strings.HasSuffix(p, "_test.go") || opensAPort[path.Ext(p)] == nil:
				return nil
			}
			raw, err := fs.ReadFile(tree, p)
			if err != nil {
				return err
			}
			for line := range strings.Lines(string(raw)) {
				if code := strings.TrimSpace(line); !strings.HasPrefix(code, "//") && !strings.HasPrefix(code, "#") {
					if n := len(opensAPort[path.Ext(p)].FindAllString(code, -1)); n > 0 {
						ports[p] += n
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return ports, nil
}

// portSettings are the settings by which an operator gives a program a port,
// each with its place in the configuration: one file may open the ports of
// several, as the console's door does. A program's configuration begins at
// its type Config; the settings are the ones whose names begin with listen_.
func portSettings(tree fs.FS) ([]string, error) {
	type field struct{ name, of string }
	programs, err := fs.Glob(tree, "cmd/*")
	if err != nil {
		return nil, err
	}
	settings := map[string]bool{}
	for _, program := range programs {
		sources, err := fs.Glob(tree, program+"/*.go")
		if err != nil {
			return nil, err
		}
		types := map[string][]field{}
		for _, name := range sources {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			raw, err := fs.ReadFile(tree, name)
			if err != nil {
				return nil, err
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, raw, 0)
			if err != nil {
				return nil, err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				spec, ok := n.(*ast.TypeSpec)
				if !ok {
					return true
				}
				fields, ok := spec.Type.(*ast.StructType)
				if !ok {
					return true
				}
				for _, f := range fields.Fields.List {
					if f.Tag == nil {
						continue
					}
					set, _, _ := strings.Cut(reflect.StructTag(strings.Trim(f.Tag.Value, "`")).Get("json"), ",")
					of := f.Type
					if p, ok := of.(*ast.StarExpr); ok {
						of = p.X
					}
					kind, _ := of.(*ast.Ident)
					if kind == nil {
						kind = &ast.Ident{}
					}
					types[spec.Name.Name] = append(types[spec.Name.Name], field{set, kind.Name})
				}
				return true
			})
		}
		var walk func(of, at string)
		walk = func(of, at string) {
			for _, f := range types[of] {
				if strings.HasPrefix(f.name, "listen_") {
					settings[at+f.name] = true
				}
				if f.of != of {
					walk(f.of, at+f.name+".")
				}
			}
		}
		walk("Config", "")
	}
	return slices.Sorted(maps.Keys(settings)), nil
}

// portRows are the rows of the page's table.
func portRows(page string) (rows []string) {
	_, table, _ := strings.Cut(page, "\n### The listeners\n")
	table, _, _ = strings.Cut(table, "\n### ")
	for line := range strings.Lines(table) {
		if strings.HasPrefix(line, "| ") {
			rows = append(rows, strings.TrimSpace(line))
		}
	}
	return rows
}

// portFaults are the ports and their settings that have no row, and the rows
// that have no port. A row names the files in its last column.
func portFaults(opened map[string]int, settings, rows []string) (faults []string) {
	listed, named := map[string]int{}, map[string]bool{}
	for _, row := range rows {
		cells := strings.Split(strings.Trim(row, "|"), "|")
		for i, cell := range cells {
			for _, m := range codeSpan.FindAllStringSubmatch(cell, -1) {
				if i == len(cells)-1 {
					listed[m[1]]++
				} else {
					named[m[1]] = true
				}
			}
		}
	}
	for _, s := range settings {
		if !named[s] {
			faults = append(faults, fmt.Sprintf("the setting %s gives a program a port, and no row of the table names it", s))
		}
	}
	for _, file := range slices.Sorted(maps.Keys(opened)) {
		if opened[file] > listed[file] {
			faults = append(faults, fmt.Sprintf("%s opens a port at %d places, and %d rows of the table name it", file, opened[file], listed[file]))
		}
	}
	for _, file := range slices.Sorted(maps.Keys(listed)) {
		if opened[file] == 0 {
			faults = append(faults, fmt.Sprintf("a row names %s, which opens no port", file))
		}
	}
	return faults
}

func TestListeners_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	page := "# A page\n\n| before | `cmd/b.go` |\n\n### The listeners\n\n| Listener | Opened in |\n|---|---|\n" +
		"| one (`own.listen_address`), `cmd/b.go` | `cmd/a/main.go` |\n| its health (`listen_vsock_port`) | `internal/health.go`, `cmd/a/main.go` |\n| an old one | `cmd/gone.go`, `listen_b` |\n\n### Threats\n\n| x | `cmd/b.go` |\n"
	file := func(lines ...string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(strings.Join(lines, "\n") + "\n")}
	}
	opened, err := portsOpened(fstest.MapFS{
		"cmd/a/main.go":          file(`ln, err := net.Listen("tcp", a)`, `var x net.Listener`, `	// net.Listen( is said here`, `h, err := net.Listen("tcp", h)`),
		"cmd/a/main_test.go":     file(`net.Listen("tcp", a)`),
		"cmd/a/README.md":        file(`net.Listen("tcp", a)`),
		"cmd/b.go":               file(`err := srv.ListenAndServeTLS(c, k)`),
		"internal/health.go":     file(`lc := net.ListenConfig{}`),
		"internal/testdata/a.go": file(`net.Listen("tcp", a)`),
		"internal/raw.go": file(`if err := syscall.Listen(fd, 1); err != nil {`, `err := unix.Listen(fd, 1)`, `ln, err := tls.Listen("tcp", a, c)`, `var lc net.ListenConfig`,
			`c, err := net.ListenPacket("udp", a)`, `ln, err := net.FileListener(f)`, `c, err := net.FilePacketConn(f)`, `err := http.ListenAndServe(a, h)`),
		"workers/w.py": file(`from http.server import ThreadingHTTPServer`, `httpd = ThreadingHTTPServer((host, port), Handler)`, `    # s.listen() is said here`, `s.listen()`,
			`s = socketserver.TCPServer(a, H)`, `s = socketserver.UDPServer(a, H)`, `s = socketserver.UnixStreamServer(a, H)`,
			`s = socket.create_server(a)`, `s = await asyncio.start_server(h, a)`, `s = await asyncio.start_unix_server(h, a)`),
		"workers/tests/w.py": file(`HTTPServer((host, port), Handler)`),
	})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := portSettings(fstest.MapFS{
		"cmd/a/config.go": file("package main", "type Config struct {", "	Own  *Door  `json:\"own\"`", "	Held Inner `json:\"held,omitempty\"`", "	Port uint32 `json:\"listen_vsock_port,omitempty\"`", "	Self *Config `json:\"self\"`",
			"	untagged Door", "	Many []string `json:\"many\"`", "}", "type Inner struct {", "	Door Door `json:\"door\"`", "}", "type nobodys struct {", "	Door Door `json:\"other\"`", "}"),
		"cmd/a/door.go":      file("package main", "type Door struct {", "	Listen string `json:\"listen_address,omitempty\"`", "	Say string `json:\"say\"`", "}"),
		"cmd/a/door_test.go": file("package main", "type Config struct {", "	T string `json:\"listen_test\"`", "}"),
		"cmd/b/main.go":      file("package main", "type Config struct {", "	B string `json:\"listen_b\"`", "}"),
		"cmd/README.md":      file("no program"),
	})
	if err != nil || !slices.Equal(settings, []string{"held.door.listen_address", "listen_b", "listen_vsock_port", "own.listen_address"}) {
		t.Fatalf("the settings: %q, %v", settings, err)
	}
	want := []string{
		"the setting held.door.listen_address gives a program a port, and no row of the table names it",
		"the setting listen_b gives a program a port, and no row of the table names it",
		"cmd/b.go opens a port at 1 places, and 0 rows of the table name it",
		"internal/raw.go opens a port at 8 places, and 0 rows of the table name it",
		"workers/w.py opens a port at 8 places, and 0 rows of the table name it",
		"a row names cmd/gone.go, which opens no port",
		"a row names listen_b, which opens no port",
	}
	if got := portFaults(opened, settings, portRows(page)); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	page = strings.Replace(page, ", `cmd/a/main.go`", "", 1)
	if got := portFaults(opened, settings, portRows(page)); len(got) != len(want)+1 || got[2] != "cmd/a/main.go opens a port at 2 places, and 1 rows of the table name it" {
		t.Fatalf("a second port in one file is not asked for: %q", got)
	}
}

func TestListeners_EveryPortIsInTheThreatModel(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "docs", "security", "threat_model.md"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := portsOpened(os.DirFS(root))
	if err != nil {
		t.Fatalf("read the product: %v", err)
	}
	settings, err := portSettings(os.DirFS(root))
	if err != nil {
		t.Fatalf("read the configurations: %v", err)
	}
	if len(opened) == 0 || len(settings) == 0 {
		t.Fatalf("%d files that open a port and %d settings of one: the check read nothing", len(opened), len(settings))
	}
	for _, f := range portFaults(opened, settings, portRows(string(raw))) {
		t.Errorf("docs/security/threat_model.md, \"The listeners\": %s", f)
	}
}
