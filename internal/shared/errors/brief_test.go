// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// What is too long for whoever is told loses its middle: how it begins and how it
// ends stand there, with no character cut in two.
func TestBrief(t *testing.T) {
	for _, tc := range []struct{ said, want string }{
		{"", ""},
		{strings.Repeat("b", 90), strings.Repeat("b", 90)},
		{strings.Repeat("b", 91), strings.Repeat("b", 55) + " … " + strings.Repeat("b", 30)},
		{strings.Repeat("b", 900) + strings.Repeat("e", 900), strings.Repeat("b", 55) + " … " + strings.Repeat("e", 30)},
	} {
		if got := shared_errors.Brief(tc.said, 90); got != tc.want {
			t.Errorf("%d bytes: %q; want %q", len(tc.said), got, tc.want)
		}
	}
	for n := range 3 { // wherever the two cuts fall in a character of three bytes
		got := shared_errors.Brief(strings.Repeat("r", n)+strings.Repeat("—", 100)+strings.Repeat("e", n), 90)
		if !utf8.ValidString(got) || len(got) > 90 || len(got) < 86 || strings.Count(got, " … ") != 1 {
			t.Errorf("with %d bytes before and after: %d bytes, %q", n, len(got), got)
		}
	}
}
