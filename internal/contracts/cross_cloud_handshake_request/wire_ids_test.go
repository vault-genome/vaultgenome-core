// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package cross_cloud_handshake_request

import (
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// What names a handshake request comes off the wire, and is held to what an ID is
// before anything of it is kept or logged: one of MaxWireLen bytes is
// taken, one longer or with a control character is refused (finding A8-6).
func TestCrossCloudHandshakeRequest_AnIDOffTheWireIsHeldToItsForm(t *testing.T) {
	for v, says := range map[string]string{
		strings.Repeat("a", ids.MaxWireLen):   "",
		strings.Repeat("a", ids.MaxWireLen+1): "request_id: an ID of 257 bytes; one is at most 256",
		"id-1\nforged: line":                  "request_id: an ID with a control character",
	} {
		tok := validFixture()
		tok.RequestID = ids.RequestID(v)
		err := tok.Validate()
		switch {
		case says == "" && err != nil:
			t.Fatalf("an ID of %d bytes: %v", len(v), err)
		case says != "" && (err == nil || !strings.Contains(err.Error(), says)):
			t.Fatalf("%q: got %v, want %q", v[:min(len(v), 20)], err, says)
		}
	}
}
