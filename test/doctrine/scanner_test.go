// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The code scanner has rules of our own (scripts/semgrep/rules.yml), and the
// control catalogue names them as evidence. Until 2026-12-27 what they found
// stopped nothing, and two of the nine found nothing in code that broke them.

var (
	ruleID    = regexp.MustCompile(`(?m)^  - id: (\S+)$`)
	ruleBreak = regexp.MustCompile(`(?m)^\s*// ruleid: (\S+)$`)
	ruleWrite = regexp.MustCompile(`(?m)^      - pattern: (\S+)\(\.\.\.\)$`)
	ruleLeave = regexp.MustCompile(`(?m)^        - "(\S+/)\*\*"$`)
	ruleNamed = regexp.MustCompile("[Ss]emgrep(?: rule)?\\s+(?:// )?`?(vg-[a-z-]+)")
)

// scannerRules is what rules.yml says of each rule, by its ID.
func scannerRules(t *testing.T) map[string]string {
	t.Helper()
	text := readText(t, "scripts/semgrep/rules.yml")
	rules, at := map[string]string{}, ruleID.FindAllStringSubmatchIndex(text, -1)
	for i, m := range at {
		end := len(text)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		rules[text[m[2]:m[3]]] = text[m[1]:end]
	}
	require.NotEmpty(t, rules)
	return rules
}

func readText(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), path))
	require.NoError(t, err)
	return string(raw)
}

// What our rules find stops a change: the job that the branch asks for runs
// them, and nothing in it takes a step's failure for an answer.
func TestScanner_WhatOurRulesFindStopsAChange(t *testing.T) {
	job := readText(t, ".github/workflows/semgrep.yml")
	assert.Contains(t, job, "\n    name: semgrep-go\n", "the branch asks for the job by this name")
	const ask = "\n        run: semgrep scan --metrics=off "
	assert.Contains(t, job, ask+"--test --config scripts/semgrep/rules.yml scripts/semgrep/rules.go\n")
	assert.Contains(t, job, ask+"--error --strict --config scripts/semgrep/rules.yml --exclude scripts/semgrep\n")
	for _, lets := range []string{"continue-on-error", "|| ", " if:"} {
		assert.NotContains(t, job, lets, "a step's failure is the job's")
	}
}

// Each rule is asked about a line that breaks it, and none is asked about that
// is not there.
func TestScanner_EachRuleIsAskedAboutWhatBreaksIt(t *testing.T) {
	broken := map[string]bool{}
	for _, m := range ruleBreak.FindAllStringSubmatch(readText(t, "scripts/semgrep/rules.go"), -1) {
		broken[m[1]] = true
	}
	assert.Equal(t, slices.Sorted(maps.Keys(scannerRules(t))), slices.Sorted(maps.Keys(broken)))
}

// The rule on writing is the invariant's: of the same calls, but in the same
// packages.
func TestScanner_WhoWritesIsWhoTheInvariantNames(t *testing.T) {
	rule := scannerRules(t)["vg-no-raw-write"]
	first := func(all [][]string) []string {
		var out []string
		for _, m := range all {
			out = append(out, m[1])
		}
		return out
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(forbiddenWriteSelectors)), first(ruleWrite.FindAllStringSubmatch(rule, -1)))
	assert.ElementsMatch(t, allowedWriteSinkPrefixes, first(ruleLeave.FindAllStringSubmatch(rule, -1)))
}

// A page or a comment that names a rule names one that is there.
func TestScanner_ARuleThatIsNamedIsThere(t *testing.T) {
	rules, named := scannerRules(t), map[string]bool{}
	for _, path := range []string{"docs/compliance/controls.md", "docs/compliance/banking.md", "internal/shared/errors/doc.go"} {
		here := ruleNamed.FindAllStringSubmatch(readText(t, path), -1)
		assert.NotEmpty(t, here, "%s names no rule", path)
		for _, m := range here {
			assert.Contains(t, rules, m[1], "%s names it", path)
			named[m[1]] = true
		}
	}
	assert.Len(t, named, 4)
}
