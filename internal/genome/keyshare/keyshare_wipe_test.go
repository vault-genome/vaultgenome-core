// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import "testing"

// A share's values are erased by Wipe (finding A8-10): whoever combined a
// key from shares holds them no longer than the key's combining.
func TestAShareIsWiped(t *testing.T) {
	sh := Share{Index: 3}
	sh.s[0], sh.t[limbs-1] = 7, 9
	sh.Wipe()
	if sh.s != (elem{}) || sh.t != (elem{}) || sh.Index != 3 {
		t.Fatalf("after Wipe: %+v", sh)
	}
}
