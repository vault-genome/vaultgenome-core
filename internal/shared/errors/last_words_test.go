// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// What a program wrote last stands in the error, however much came before it and
// in whatever pieces: whole lines of it, and no part of one that the cut went
// through.
func TestLastWords(t *testing.T) {
	wrote := func(pieces ...string) string {
		var w shared_errors.LastWords
		for _, piece := range pieces {
			if n, err := w.Write([]byte(piece)); n != len(piece) || err != nil {
				t.Fatalf("%d of %d bytes were taken: %v", n, len(piece), err)
			}
		}
		return w.String()
	}
	a := func(n int) string { return strings.Repeat("a", n) }
	long, lines := strings.Repeat("progress ", 9000), strings.Repeat("progress\n", 9000)
	for name, tc := range map[string]struct{ got, want string }{
		"nothing":                            {wrote(), ""},
		"a line":                             {wrote("it ", "failed\n"), "it failed"},
		"lines that fit":                     {wrote(" one\n", a(392), "\nit \n\n"), "one\n" + a(392) + "\nit"},
		"one more than fits":                 {wrote("one\n", a(394), "\nit\n"), "…" + a(394) + "\nit"},
		"one more, after two":                {wrote("one\ntwo\n", a(398), "\nit\n"), "…it"},
		"as many as fit, after an empty one": {wrote("\n", a(199), "\n", a(200), "\n"), a(199) + "\n" + a(200)},
		"as many as fit, after a short one":  {wrote("a\n", a(400), "\n"), "…" + a(400)},
		"as many as fit, after one":          {wrote("one\n", a(397), "\nit\n"), "…" + a(397) + "\nit"},
		"a line that fits, after one":        {wrote("one\n", a(400), "\n"), "…" + a(400)},
		"a line that does not":               {wrote("one\ntwo\n", a(1200), "\n"), "…" + a(1200)},
		"the only one, that does not":        {wrote("it is long: ", a(1988)), "it is long: " + a(1988)},
		"one longer than what is kept":       {wrote("one\n it is long: ", a(1990)), "…is long: " + a(1990)},
		"and that begins with a blank":       {wrote(" ", a(1990), " it failed"), "…it failed"},
		"one of a single word":               {wrote(a(2001)), "…"},
		"a line that is written over":        {wrote("10 %\r", a(396), "\r100 %\nit failed\n"), "…100 %\nit failed"},
		"a system that ends a line so":       {wrote(a(500), "\r\nit failed\r\n"), "…it failed"},
		"a lot of a line before it":          {wrote(long + "\nit failed"), "…it failed"},
		"a lot before it, at once":           {wrote(lines + "it failed"), "…" + strings.Repeat("progress\n", 43) + "it failed"},
		"a lot before it, piece by piece":    {wrote(strings.SplitAfter(lines+"it failed", "r")...), "…" + strings.Repeat("progress\n", 43) + "it failed"},
		"a lot of blanks after it":           {wrote("it failed", strings.Repeat("\n", 1992)), "…failed"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %q, want %q", name, tc.got, tc.want)
		}
	}

	// Wherever the cut falls, nobody at the other end is told where the file is.
	for n := range 450 {
		var w shared_errors.LastWords
		_, _ = fmt.Fprintf(&w, "%s\n  File \"/var/lib/its models/worker/genome/vg_genome/door.py\", line 39, in build\n%s", strings.Repeat("=", 2000), strings.Repeat(".", n))
		told := shared_errors.ForPeer(errors.New("the door failed: " + w.String()))
		if strings.Contains(told, "models") || strings.Contains(told, "genome/") || strings.Contains(told, "var") {
			t.Fatalf("with %d bytes after it: %q", n, told)
		}
	}
}
