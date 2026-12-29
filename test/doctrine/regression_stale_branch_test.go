// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

// The tests of the scripts that hold the tree to docs/doctrine.
//
// TestInvariant_01 … TestInvariant_11 show that the tree upholds every
// invariant. The tests here show that a script catches a tree that does
// not.
//
// They guard against silent drift: a branch cut from a tree that lacked
// a rule, or had a weaker one, breaks that rule and is rebased. A script
// whose expression is wrong, whose walk misses a kind of file, or whose
// list of exceptions is too wide lets it through and names nothing.
//
// For each script a small tree that breaks the rule is made. The script
// must end with a non-zero exit code and name the violation. A clean
// tree must pass.
//
//   - scripts/terminology_check.sh: a .go file with a name of
//     docs/doctrine/terminology.md §4 fails; a clean one passes.
//   - scripts/license_header_check.sh: a .go file without the SPDX
//     header fails; one that carries it passes.
//
// The checks of the dependencies (dep-allowlist, dep-depth) read `go mod
// graph`, which needs a module that compiles. They are not tested here.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Test_Regression_TerminologyScriptCatchesStaleTerm creates a temp tree
// containing a single .go file that uses the deprecated project name
// "genome_vault" in prose, invokes the terminology check script against
// that tree, and asserts that the script exits non-zero and names the
// offending pattern.
func Test_Regression_TerminologyScriptCatchesStaleTerm(t *testing.T) {
	t.Parallel()
	modRoot := locateModuleRoot(t)
	script := filepath.Join(modRoot, "scripts", "terminology_check.sh")

	staleTree := t.TempDir()
	// A .go file with "genome_vault", one of the names that
	// docs/doctrine/terminology.md §4 does not allow.
	stalePath := filepath.Join(staleTree, "stale.go")
	staleContent := `// SPDX-License-Identifier: AGPL-3.0-or-later
package stale

// The genome_vault module used to live here.
// This comment is DELIBERATELY WRONG for the regression harness — it
// uses the deprecated project name "genome_vault" which is banned by
// docs/doctrine/terminology.md §4.
`
	if err := os.WriteFile(stalePath, []byte(staleContent), 0o644); err != nil {
		t.Fatalf("write stale file: %v", err)
	}

	out, err := runScript(t, script, staleTree)
	if err == nil {
		t.Fatalf("terminology_check.sh returned green on a stale tree — regression harness failed\noutput:\n%s", out)
	}
	if !strings.Contains(out, "terminology_check: FAIL") {
		t.Fatalf("terminology_check.sh failed but did not emit the 'FAIL' verdict line\noutput:\n%s", out)
	}
	if !strings.Contains(out, "genome_vault") {
		t.Fatalf("terminology_check.sh failed but did not name the offending term\noutput:\n%s", out)
	}
}

// Test_Regression_TerminologyScriptPassesCleanTree creates a temp tree
// containing a single .go file with only canonical terms and asserts
// that the terminology script returns green: too wide an expression
// would fail a clean tree as well.
func Test_Regression_TerminologyScriptPassesCleanTree(t *testing.T) {
	t.Parallel()
	modRoot := locateModuleRoot(t)
	script := filepath.Join(modRoot, "scripts", "terminology_check.sh")

	cleanTree := t.TempDir()
	cleanPath := filepath.Join(cleanTree, "clean.go")
	cleanContent := `// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
package clean

// The Vault mints a SessionObject and drives Staged Disclosure through
// StagedSequencer. The ReleaseDecision binds the AuditEventID of the
// authorising audit event. Every term here is canonical per
// docs/doctrine/terminology.md.
`
	if err := os.WriteFile(cleanPath, []byte(cleanContent), 0o644); err != nil {
		t.Fatalf("write clean file: %v", err)
	}

	out, err := runScript(t, script, cleanTree)
	if err != nil {
		t.Fatalf("terminology_check.sh returned non-zero on a clean tree — regression harness failed\noutput:\n%s\nerr: %v", out, err)
	}
	if !strings.Contains(out, "terminology_check: PASS") {
		t.Fatalf("terminology_check.sh returned zero but did not emit the 'PASS' verdict line\noutput:\n%s", out)
	}
}

// Test_Regression_LicenseHeaderScriptCatchesMissingHeader creates a
// temp tree containing a single .go file without the SPDX header,
// invokes the license header check script, and asserts that it exits
// non-zero and names the offending file path.
func Test_Regression_LicenseHeaderScriptCatchesMissingHeader(t *testing.T) {
	t.Parallel()
	modRoot := locateModuleRoot(t)
	script := filepath.Join(modRoot, "scripts", "license_header_check.sh")

	staleTree := t.TempDir()
	stalePath := filepath.Join(staleTree, "stale.go")
	// DELIBERATELY OMITS the SPDX header that every .go file must carry
	// per docs/doctrine/ci-security-policy.md §7.
	staleContent := `package stale

// No SPDX header above. This file is DELIBERATELY WRONG for the
// regression harness.

func HelloDoctrine() string { return "doctrine" }
`
	if err := os.WriteFile(stalePath, []byte(staleContent), 0o644); err != nil {
		t.Fatalf("write stale file: %v", err)
	}

	out, err := runScript(t, script, staleTree)
	if err == nil {
		t.Fatalf("license_header_check.sh returned green on a tree with a missing header — regression harness failed\noutput:\n%s", out)
	}
	if !strings.Contains(out, "license_header_check: FAIL") {
		t.Fatalf("license_header_check.sh failed but did not emit the 'FAIL' verdict line\noutput:\n%s", out)
	}
	if !strings.Contains(out, "stale.go") {
		t.Fatalf("license_header_check.sh failed but did not name the offending file\noutput:\n%s", out)
	}
}

// Test_Regression_LicenseHeaderScriptPassesCleanTree creates a temp
// tree containing a single correctly-headered .go file and asserts
// that the license header script returns green.
func Test_Regression_LicenseHeaderScriptPassesCleanTree(t *testing.T) {
	t.Parallel()
	modRoot := locateModuleRoot(t)
	script := filepath.Join(modRoot, "scripts", "license_header_check.sh")

	cleanTree := t.TempDir()
	cleanPath := filepath.Join(cleanTree, "clean.go")
	cleanContent := `// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package clean

func HelloDoctrine() string { return "doctrine" }
`
	if err := os.WriteFile(cleanPath, []byte(cleanContent), 0o644); err != nil {
		t.Fatalf("write clean file: %v", err)
	}

	out, err := runScript(t, script, cleanTree)
	if err != nil {
		t.Fatalf("license_header_check.sh returned non-zero on a clean tree — regression harness failed\noutput:\n%s\nerr: %v", out, err)
	}
	if !strings.Contains(out, "license_header_check: PASS") {
		t.Fatalf("license_header_check.sh returned zero but did not emit the 'PASS' verdict line\noutput:\n%s", out)
	}
}

// Test_Regression_TerminologyScriptCatchesEachPattern walks every
// deprecated-term pattern enumerated in docs/doctrine/terminology.md §4
// (as mirrored in terminology_check.sh) and asserts that a minimal
// file carrying that term trips the script. This defends against
// someone silently dropping a pattern from the script's PATTERNS array.
func Test_Regression_TerminologyScriptCatchesEachPattern(t *testing.T) {
	t.Parallel()
	modRoot := locateModuleRoot(t)
	script := filepath.Join(modRoot, "scripts", "terminology_check.sh")

	// Probes. Each probe is a minimal sentence that exercises one §4
	// pattern. The set MUST stay in sync with terminology_check.sh
	// PATTERNS. A name leaves both only after docs/doctrine/terminology.md
	// §4 has dropped it.
	probes := []struct {
		name    string
		content string
	}{
		{"NSV", "// the NSV component is deprecated"},
		{"neural_seed", "// see the neural_seed reference"},
		{"NeuralSeedVault", "// NeuralSeedVault is the old name"},
		{"neural_seed_vault", "// the neural_seed_vault module"},
		{"genome_vault", "// the genome_vault service"},
		// The vocabulary terms of terminology.md §5 (restore/restoration/
		// backup/"decrypt and load"/"model file"/"weights file") are
		// advisory house style, not gated — see §5 — so they are not
		// probed here. Only the §4 project-name bans are enforced.
	}

	for _, probe := range probes {
		probe := probe
		t.Run(probe.name, func(t *testing.T) {
			tree := t.TempDir()
			path := filepath.Join(tree, "probe.go")
			contents := "// SPDX-License-Identifier: AGPL-3.0-or-later\npackage probe\n\n" + probe.content + "\n"
			if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
				t.Fatalf("write probe file: %v", err)
			}
			out, err := runScript(t, script, tree)
			if err == nil {
				t.Fatalf("pattern %q did not trip terminology_check.sh\noutput:\n%s", probe.name, out)
			}
			if !strings.Contains(out, "terminology_check: FAIL") {
				t.Fatalf("pattern %q tripped non-zero exit but no FAIL verdict line\noutput:\n%s", probe.name, out)
			}
		})
	}
}
