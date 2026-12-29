// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The register of the claims is made of rows. A claim's row has its anchor,
// by which the pages of the tree and the project's site link it, and leads to
// the claim's own page beside the records. The claims are numbered without a
// gap: a number is never given to another, and none is left out without a
// word.

const claimsRegister = "VERIFIABLE-CLAIMS.md"

var claimRow = regexp.MustCompile(`^\| *(?:<a id="([^"]*)"></a>)?\[?C([0-9]+)\]?(?:\(([^)\s]*)\))? *\|`)

// claimPage is the page of a claim beside the records.
func claimPage(n int) string {
	return fmt.Sprintf("%s/blob/main/claims/C%02d.md", recordsRepository, n)
}

// registerFaults is what is wrong with the register, and how many claims it
// has.
func registerFaults(text string) (faults []string, claims int) {
	rows, last := map[int]int{}, 0
	prose(text, func(at int, line string) {
		m := claimRow.FindStringSubmatch(line)
		if m == nil {
			return
		}
		n, err := strconv.Atoi(m[2])
		if err != nil {
			faults = append(faults, fmt.Sprintf("line %d: C%s: %v", at, m[2], err))
			return
		}
		if first, ok := rows[n]; ok {
			faults = append(faults, fmt.Sprintf("line %d: C%d, already at line %d", at, n, first))
			return
		}
		rows[n], last = at, max(last, n)
		if want := fmt.Sprintf("c%d", n); m[1] != want {
			faults = append(faults, fmt.Sprintf("line %d: C%d has the anchor %q, not %q", at, n, m[1], want))
		}
		if want := claimPage(n); m[3] != want {
			faults = append(faults, fmt.Sprintf("line %d: C%d leads to %q, not to its page", at, n, m[3]))
		}
	})
	for n := 1; n <= last; n++ {
		if rows[n] == 0 {
			faults = append(faults, fmt.Sprintf("C%d has no row", n))
		}
	}
	return faults, len(rows)
}

// The check finds each fault it is for, and passes what it must pass: a
// sound row, a row that is no claim's, a block of code.
func TestClaims_TheCheckFindsEachFault(t *testing.T) {
	t.Parallel()
	row := func(anchor string, n int, page string) string {
		return fmt.Sprintf("| <a id=%q></a>[C%d](%s) | what is claimed | what was measured |", anchor, n, page)
	}
	register := strings.Join([]string{
		"| | Claim | Measured |",
		"| - | - | - |",
		row("c1", 1, claimPage(1)),
		row("c3", 2, claimPage(2)),
		row("c3", 3, claimPage(4)),
		row("c1", 1, claimPage(1)),
		"| C5 | no anchor and no page | |",
		"| CPU | no claim | |",
		"```",
		"| C9 | in a block of code | |",
		"```",
		row("c12", 12, claimPage(12)),
	}, "\n")
	want := []string{
		`line 4: C2 has the anchor "c3", not "c2"`,
		`line 5: C3 leads to "` + claimPage(4) + `", not to its page`,
		"line 6: C1, already at line 3",
		`line 7: C5 has the anchor "", not "c5"`,
		`line 7: C5 leads to "", not to its page`,
		"C4 has no row", "C6 has no row", "C7 has no row", "C8 has no row", "C9 has no row", "C10 has no row", "C11 has no row",
	}
	got, claims := registerFaults(register)
	if !slices.Equal(got, want) {
		t.Errorf("the register's faults:\n got %q\nwant %q", got, want)
	}
	if claims != 5 {
		t.Errorf("the check read %d claims of the register, which has 5", claims)
	}
}

// The register itself. That its links lead somewhere in the records is held
// where the records are at hand (scripts/check-evidence-links.py).
func TestClaims_EveryClaimHasItsRow(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), claimsRegister))
	if err != nil {
		t.Fatalf("read the register: %v", err)
	}
	faults, claims := registerFaults(string(raw))
	if claims == 0 {
		t.Fatal("the register has no claim: the check read nothing")
	}
	t.Logf("%d claims", claims)
	if len(faults) > 0 {
		t.Errorf("%d faults of the register:\n%s", len(faults), strings.Join(faults, "\n"))
	}
}
