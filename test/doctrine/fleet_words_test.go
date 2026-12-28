// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The screen of a fleet says in a word how the fleet is, and how each custodian
// is. A state that the program knows and the screen has no word for is drawn as
// nothing, and a word that the operator's page does not explain leaves whoever
// reads it alone: a custodian's words stood on no page until 2026-12-27.

// statesOf is what the constants of that type are worth, in a file.
func statesOf(file *ast.File, kind string) (states []string) {
	for _, d := range file.Decls {
		decl, ok := d.(*ast.GenDecl)
		if !ok || decl.Tok != token.CONST {
			continue
		}
		for _, s := range decl.Specs {
			if named, ok := s.(*ast.ValueSpec); ok && len(named.Values) == 1 {
				if is, ok := named.Type.(*ast.Ident); ok && is.Name == kind {
					states = append(states, literal(named.Values[0]))
				}
			}
		}
	}
	return states
}

var wordRE = regexp.MustCompile(`([a-z_]+):"([^"]*)"`)

// wordsIn is the table of words that stands in the page behind those characters.
func wordsIn(page, behind string) map[string]string {
	_, rest, _ := strings.Cut(page, behind)
	table, _, _ := strings.Cut(rest, "}")
	words := map[string]string{}
	for _, m := range wordRE.FindAllStringSubmatch(table, -1) {
		words[m[1]] = strings.TrimSpace(m[2])
	}
	return words
}

var saidRE = regexp.MustCompile(`"([A-Z][A-Za-z ]*)"`)

// saidIn is every word that the page gives a custodian that answers, the first
// of them where it has nothing else to say of it.
func saidIn(page string) (words []string) {
	_, rest, _ := strings.Cut(page, "let word=")
	body, _, _ := strings.Cut(rest, "return[")
	for _, m := range saidRE.FindAllStringSubmatch(body, -1) {
		words = append(words, m[1])
	}
	return words
}

var numberRE = regexp.MustCompile(`\s*[0-9]+$`)

// explained is the words that a table of an operator's page explains: in its
// first column, one or several to a row. A word that has a number after it
// stands there with one.
func explained(doc, head string) (words []string) {
	_, rest, _ := strings.Cut(doc, head)
	table, _, _ := strings.Cut(rest, "\n\n")
	for _, row := range strings.Split(table, "\n") {
		cells := strings.Split(row, " | ")
		if len(cells) < 3 {
			continue
		}
		for _, word := range strings.Split(strings.TrimPrefix(cells[0], "| "), ", ") {
			words = append(words, numberRE.ReplaceAllString(word, ""))
		}
	}
	return words
}

// wordless is what is wrong with the words of a screen.
func wordless(states []string, words map[string]string, rows []string) (faults []string) {
	for _, state := range states {
		if words[state] == "" {
			faults = append(faults, "the screen has no word for the state "+state)
		}
	}
	for _, state := range slices.Sorted(maps.Keys(words)) {
		if !slices.Contains(states, state) {
			faults = append(faults, "the screen has a word for "+state+", which is no state")
		}
		if !slices.Contains(rows, words[state]) {
			faults = append(faults, "no page of the operator explains the word "+words[state])
		}
	}
	return faults
}

const (
	fleetWords     = "const WORD={"
	fleetRows      = "| The screen says |"
	custodianWords = "const bad={"
	custodianRows  = "| Under a custodian |"
)

func TestFleetWords_EveryStateHasOneThatIsExplained(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(locateModuleRoot(t), "internal/console/fleet.go"), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	page, doc := readText(t, "cmd/vgconsole/ui/fleet.html"), readText(t, "docs/operator/10_console.md")
	for _, screen := range []struct {
		kind, words, rows string
		least             int
	}{
		{"FleetState", fleetWords, fleetRows, 16},
		{"MachineState", custodianWords, custodianRows, 10},
	} {
		states, words, rows := statesOf(file, screen.kind), wordsIn(page, screen.words), explained(doc, screen.rows)
		if screen.kind == "MachineState" { // one that answers has no word in the table
			said := saidIn(page)
			if len(said) < 4 {
				t.Fatalf("the page gives a custodian that answers the words %q: more than that", said)
			}
			words["answers"] = said[0]
			for _, word := range said[1:] {
				if !slices.Contains(rows, word) {
					t.Error("no page of the operator explains the word " + word)
				}
			}
		}
		if len(states) < screen.least {
			t.Errorf("%d states of the type %s: that many are not read", len(states), screen.kind)
		}
		for _, fault := range wordless(states, words, rows) {
			t.Error(fault)
		}
	}
}

func TestFleetWords_AMissingOneIsSeen(t *testing.T) {
	page := `const WORD={asking:"Connecting",closed:"No access",gone:"Gone"};x={asking:"Not this one"}`
	doc := "| The screen says | What it means | What to do |\n| - | - | - |\n| Connecting | … | … |\n| Policy 8, No access | … | … |\n\n| Gone | … | … |\n"
	words, rows := wordsIn(page, fleetWords), explained(doc, fleetRows)
	if want := map[string]string{"asking": "Connecting", "closed": "No access", "gone": "Gone"}; !maps.Equal(words, want) {
		t.Fatalf("the words read are %v", words)
	}
	for _, want := range []string{"Connecting", "Policy", "No access"} {
		if !slices.Contains(rows, want) {
			t.Fatalf("the rows read are %q", rows)
		}
	}
	got := wordless([]string{"asking", "closed", "split"}, words, rows)
	want := []string{"the screen has no word for the state split", "the screen has a word for gone, which is no state", "no page of the operator explains the word Gone"}
	if !slices.Equal(got, want) {
		t.Fatalf("found %q", got)
	}
}
