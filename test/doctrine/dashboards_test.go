// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A dashboard asks for numbers by name, and a name that no daemon gives draws
// an empty panel and says nothing. The test holds every number that a
// dashboard or an operator's page asks for, and each label it is asked by, to
// the code that counts it; and the operator's list of them
// (docs/operator/04_observability.md) to all that the daemons count.

// numbers are the names the daemons give their numbers, each with the labels
// that it is counted under.
type numbers map[string][]string

// countedIn reads the numbers of one package: those it makes (NewCounter,
// NewGauge, NewGaugeFunc and NewHistogram of internal/observability/metrics),
// and where it counts them. idle are those that it makes, keeps and never
// counts; one that it hands on is counted elsewhere, and a NewGaugeFunc is read
// from its function.
func countedIn(files []*ast.File) (found numbers, idle []string) {
	found = numbers{}
	kept := map[string]string{} // the field or the variable a number is kept in
	var histograms []string
	made := func(e ast.Expr) string {
		call, ok := e.(*ast.CallExpr)
		if !ok || !slices.Contains([]string{"NewCounter", "NewGauge", "NewGaugeFunc", "NewHistogram"}, lastName(call.Fun)) || len(call.Args) == 0 {
			return ""
		}
		return literal(call.Args[0])
	}
	each := func(see func(n ast.Node)) {
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool { see(n); return true })
		}
	}
	each(func(n ast.Node) {
		switch n := n.(type) {
		case *ast.CallExpr:
			if name := made(n); name != "" {
				found[name] = nil
				if lastName(n.Fun) == "NewHistogram" {
					histograms = append(histograms, name)
				}
			}
		case *ast.KeyValueExpr:
			if name := made(n.Value); name != "" {
				kept[lastName(n.Key)] = name
			}
		case *ast.AssignStmt:
			for i, e := range n.Rhs {
				if name := made(e); name != "" {
					kept[lastName(n.Lhs[i])] = name
				}
			}
		}
	})
	counts := map[string]bool{}
	each(func(n ast.Node) {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return
		}
		fn, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !slices.Contains([]string{"Inc", "Add", "Set", "Observe"}, fn.Sel.Name) {
			return
		}
		name, ok := kept[lastName(fn.X)]
		if !ok {
			return
		}
		counts[name] = true
		for _, arg := range call.Args {
			if label := labelOf(arg); label != "" && !slices.Contains(found[name], label) {
				found[name] = append(found[name], label)
			}
		}
	})
	for _, name := range kept {
		if !counts[name] {
			idle = append(idle, name)
		}
	}
	for _, name := range histograms { // which is asked for by its parts
		found[name+"_bucket"] = append(slices.Clone(found[name]), "le")
		found[name+"_sum"], found[name+"_count"] = found[name], found[name]
	}
	return found, idle
}

// lastName is the name an expression ends in: m.jobs is jobs.
func lastName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}

// labelOf is the name of the label that an argument spells out.
func labelOf(arg ast.Expr) string {
	lit, ok := arg.(*ast.CompositeLit)
	if !ok {
		return ""
	}
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok && lastName(kv.Key) == "Name" {
			return literal(kv.Value)
		}
	}
	return ""
}

var (
	promRange = regexp.MustCompile(`\[[^\]]*\]`)
	promGroup = regexp.MustCompile(`\b(?:by|without)\s*\(([^)]*)\)`)
	promName  = regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(\{[^}]*\})?\s*(\(?)`)
	promLabel = regexp.MustCompile(`[a-zA-Z_][a-zA-Z0-9_]*`)
	inText    = regexp.MustCompile("\\b((?:sagvd|acp_compute|vg_tee)_[a-z_]+)(\\{[^}`]*\\})?")
)

// labelsIn are the names in a list of labels, with their values or without.
func labelsIn(list string) (names []string) {
	for one := range strings.SplitSeq(strings.Trim(list, "{}"), ",") {
		if name := promLabel.FindString(one); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// faultsOf holds what is asked in the language of Prometheus to the numbers
// there are: each name, with the labels it is selected and grouped by, and with
// also, those the answer is written under.
func (n numbers) faultsOf(expr string, also []string) (faults []string) {
	expr = promRange.ReplaceAllString(expr, "")
	for _, g := range promGroup.FindAllStringSubmatch(expr, -1) {
		also = append(also, labelsIn(g[1])...)
	}
	for _, m := range promName.FindAllStringSubmatch(promGroup.ReplaceAllString(expr, " "), -1) {
		if m[3] == "" { // or it is a function
			faults = append(faults, n.lacks(m[1], append(labelsIn(m[2]), also...))...)
		}
	}
	return faults
}

// lacks says what is wrong with a name and the labels it is asked by. A name
// that ends in _ stands for all that begin so.
func (n numbers) lacks(name string, labels []string) (faults []string) {
	if strings.HasSuffix(name, "_") {
		for given := range n {
			if strings.HasPrefix(given, name) {
				return nil
			}
		}
	}
	has, ok := n[name]
	if !ok {
		return []string{"nothing counts " + name}
	}
	for _, l := range labels {
		if !slices.Contains(has, l) {
			faults = append(faults, fmt.Sprintf("%s has no label %s", name, l))
		}
	}
	return faults
}

// questions gives each question of a dashboard, with the labels that its answer
// is written under.
func questions(panel any, each func(expr string, legend []string)) {
	switch panel := panel.(type) {
	case []any:
		for _, p := range panel {
			questions(p, each)
		}
	case map[string]any:
		if expr, ok := panel["expr"].(string); ok {
			legend, _ := panel["legendFormat"].(string)
			var labels []string
			for _, l := range regexp.MustCompile(`\{\{([^}]*)\}\}`).FindAllStringSubmatch(legend, -1) {
				labels = append(labels, l[1])
			}
			each(expr, labels)
		}
		for _, p := range panel {
			questions(p, each)
		}
	}
}

func TestNumbers_WhatIsAskedForIsCounted(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	given := numbers{"up": {"job", "instance"}} // which Prometheus keeps itself
	var faults []string
	walk := func(top, suffix string, each func(path string) error) {
		t.Helper()
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, suffix) || strings.HasSuffix(path, "_test.go") {
				return err
			}
			return each(path)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	packages := map[string][]*ast.File{}
	for _, top := range []string{"cmd", "internal"} {
		walk(top, ".go", func(path string) error {
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			packages[filepath.Dir(path)] = append(packages[filepath.Dir(path)], f)
			return err
		})
	}
	for _, files := range packages {
		found, idle := countedIn(files)
		maps.Copy(given, found)
		for _, name := range idle {
			faults = append(faults, name+" is given a name, and nothing counts it")
		}
	}

	asked := 0
	walk("deploy/grafana", ".json", func(path string) error {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var board any
		if err := json.Unmarshal(raw, &board); err != nil {
			return err
		}
		questions(board, func(expr string, legend []string) {
			asked++
			for _, fault := range given.faultsOf(expr, legend) {
				faults = append(faults, filepath.Base(path)+": "+fault)
			}
		})
		return nil
	})
	if asked == 0 {
		t.Fatal("the dashboards ask for nothing: they were not read")
	}
	for _, top := range []string{"docs/operator", "docs/reference", "deploy"} {
		walk(top, ".md", func(path string) error {
			page, err := os.ReadFile(path)
			for _, m := range inText.FindAllStringSubmatch(string(page), -1) {
				for _, fault := range given.lacks(m[1], labelsIn(m[2])) {
					faults = append(faults, filepath.Base(path)+": "+fault)
				}
			}
			return err
		})
	}
	list, err := os.ReadFile(filepath.Join(root, "docs/operator/04_observability.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name := range given {
		if part := regexp.MustCompile(`_(bucket|sum|count)$`); name != "up" && !strings.Contains(string(list), name) && !part.MatchString(name) {
			faults = append(faults, "04_observability.md does not have "+name)
		}
	}
	slices.Sort(faults)
	if faults = slices.Compact(faults); len(faults) > 0 {
		t.Errorf("numbers that are asked for and not counted, or counted and not told of:\n%s", strings.Join(faults, "\n"))
	}
}

// The check sees each number a package counts, with its labels, and each way
// that a question can miss it.
func TestNumbers_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	f, err := parser.ParseFile(token.NewFileSet(), "p.go", `package p
func f(r registry) {
	m := &all{jobs: r.NewCounter("p_jobs_total", "Jobs."), took: r.NewHistogram("p_took_seconds", "How long.", nil), idle: r.NewGauge("p_idle", "Never set.")}
	m.depth = r.NewGauge("p_depth", "Waiting.")
	m.jobs.Inc(metrics.Label{Name: "outcome", Value: "fail"})
	m.jobs.Add(2, Label{Name: "kind", Value: "a"}, Label{Name: "outcome", Value: "b"})
	m.took.Observe(1, metrics.Label{Name: "role", Value: "verify"})
	m.depth.Set(3)
	q.sweeps(r.NewCounter("p_swept_total", "Handed on."))
	r.NewGaugeFunc("p_waiting", "Read when asked for.", func() float64 { return float64(q.depth()) })
}`, 0)
	if err != nil {
		t.Fatal(err)
	}
	found, idle := countedIn([]*ast.File{f})
	want := numbers{
		"p_jobs_total": {"outcome", "kind"}, "p_depth": nil, "p_idle": nil, "p_swept_total": nil, "p_waiting": nil, "p_took_seconds": {"role"},
		"p_took_seconds_bucket": {"role", "le"}, "p_took_seconds_sum": {"role"}, "p_took_seconds_count": {"role"},
	}
	if !maps.EqualFunc(found, want, slices.Equal) || !slices.Equal(idle, []string{"p_idle"}) {
		t.Fatalf("the numbers of the package: %v; idle: %v", found, idle)
	}
	for expr, want := range map[string][]string{
		`sum by (outcome) (rate(p_jobs_total{kind="a"}[5m]))`:                           nil,
		`histogram_quantile(0.99, sum by (role, le) (rate(p_took_seconds_bucket[5m])))`: nil,
		`(time() - p_depth) > 5`:                  nil,
		`rate(p_jobs[5m])`:                        {"nothing counts p_jobs"},
		`sum by (phase) (rate(p_jobs_total[5m]))`: {"p_jobs_total has no label phase"},
		`p_took_seconds{le="1"} / p_job_total`:    {"p_took_seconds has no label le", "nothing counts p_job_total"},
	} {
		if got := found.faultsOf(expr, nil); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", expr, got, want)
		}
	}
	if got := found.faultsOf("p_depth", []string{"worker"}); !slices.Equal(got, []string{"p_depth has no label worker"}) {
		t.Errorf("an answer written under a label that there is none of: %q", got)
	}
	if got := append(found.lacks("p_took_", nil), found.lacks("p_gone_", nil)...); !slices.Equal(got, []string{"nothing counts p_gone_"}) {
		t.Errorf("two families of numbers: %q", got)
	}
	var asked []string
	questions(map[string]any{"panels": []any{map[string]any{"targets": []any{map[string]any{"expr": "p_depth", "legendFormat": "{{role}} of {{outcome}}"}}}}}, func(expr string, legend []string) {
		asked = append(asked, expr+" "+strings.Join(legend, ","))
	})
	if !slices.Equal(asked, []string{"p_depth role,outcome"}) {
		t.Errorf("what the dashboard asks: %q", asked)
	}
}
