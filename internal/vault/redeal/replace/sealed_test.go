// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What the sentinel dealt to the set a re-dealing leaves, as that set
// (Sealed.dealtTo; replaces.go): to the machines of its new set in their
// places, and by the re-dealing under its policy or as the own set of a
// policy after it. Of everything else — another set, or those machines as
// another set — nothing.
func TestSealed_WhatTheSentinelDealtToTheSetARedealingLeavesAsThatSet(t *testing.T) {
	r := statement.Redealing{PolicySerial: serial, PolicySHA256: strings.Repeat("ab", 32), Rank: 1,
		From: []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}},
		To:   []statement.Seat{{Place: 1, ID: "reserve-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	unlike := slices.Clone(r.To)
	unlike[2].ID = "another machine"
	for _, c := range []struct {
		what string
		s    Sealed
		want bool
	}{
		{"by the re-dealing, under its policy", Sealed{To: r.To, InForce: r.ID(), PolicySerial: serial}, true},
		{"as the own set of the policy after it", Sealed{To: r.To, PolicySerial: serial + 1}, true},
		{"as the own set of a policy after that", Sealed{To: r.To, PolicySerial: serial + 2}, true},
		{"the set the re-dealing deals anew, its policy's own", Sealed{To: r.From, PolicySerial: serial}, false},
		{"another machine in the last place, by the re-dealing", Sealed{To: unlike, InForce: r.ID(), PolicySerial: serial}, false},
		{"another machine in the last place, as the own set of the policy after it", Sealed{To: unlike, PolicySerial: serial + 1}, false},
		{"a place fewer, by the re-dealing", Sealed{To: r.To[:2], InForce: r.ID(), PolicySerial: serial}, false},
		{"its machines before it, as its policy's own set", Sealed{To: r.To, PolicySerial: serial}, false},
		{"its machines, as the own set of a policy before it", Sealed{To: r.To, PolicySerial: serial - 1}, false},
		{"its machines, by another re-dealing", Sealed{To: r.To, InForce: strings.Repeat("7", 64), PolicySerial: serial}, false},
		{"its machines, by it under the policy after it", Sealed{To: r.To, InForce: r.ID(), PolicySerial: serial + 1}, false},
		{"its machines, by it under a policy before it", Sealed{To: r.To, InForce: r.ID(), PolicySerial: serial - 1}, false},
		{"nothing named", Sealed{}, false},
	} {
		if got := c.s.dealtTo(r); got != c.want {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}
