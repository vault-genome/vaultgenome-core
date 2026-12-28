// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package ids

import (
	"strings"
	"testing"
)

// An ID off the wire is 1 to MaxWireLen bytes of UTF-8 text with no
// control character: what the generators make and what an operator names
// pass, and nothing else (finding A8-6).
func TestCheckWire(t *testing.T) {
	for _, ok := range []string{"xcc-req-0123456789abcdef0123456789abcdef", "dec-1", "custodian-2 signing", "ключ-1", strings.Repeat("a", MaxWireLen)} {
		if err := CheckWire(ok); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	for name, bad := range map[string]string{
		"empty":             "",
		"one byte too long": strings.Repeat("a", MaxWireLen+1),
		"a new line":        "req-1\nforged: line",
		"a carriage return": "req-1\r",
		"a nul":             "req\x00",
		"an escape":         "req-\x1b[2J",
		"a C1 control":      "req-\u0085",
		"not UTF-8":         "req-\xff",
		"a megabyte":        strings.Repeat("x", 1<<20),
	} {
		if err := CheckWire(bad); err == nil {
			t.Fatalf("%s: taken", name)
		}
	}
}
