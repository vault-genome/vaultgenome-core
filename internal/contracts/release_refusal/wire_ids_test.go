// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package release_refusal

import (
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// What names a refusal comes off the wire, and is held to what an ID is
// before anything of it is kept or logged: one of MaxWireLen bytes is
// taken, one longer or with a control character is refused (finding A8-6).
func TestReleaseRefusal_AnIDOffTheWireIsHeldToItsForm(t *testing.T) {
	for v, says := range map[string]string{
		strings.Repeat("a", ids.MaxWireLen):   "",
		strings.Repeat("a", ids.MaxWireLen+1): "refusal_id: an ID of 257 bytes; one is at most 256",
		"id-1\nforged: line":                  "refusal_id: an ID with a control character",
	} {
		tok := validFixture()
		tok.RefusalID = ids.DecisionID(v)
		err := tok.Validate()
		switch {
		case says == "" && err != nil:
			t.Fatalf("an ID of %d bytes: %v", len(v), err)
		case says != "" && (err == nil || !strings.Contains(err.Error(), says)):
			t.Fatalf("%q: got %v, want %q", v[:min(len(v), 20)], err, says)
		}
	}
}
