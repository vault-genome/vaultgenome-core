// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import "testing"

// What another machine gave stays on one line of this machine's log: a
// line break inside it is a space there, so that whoever sent it puts no
// record of its own into the log.
func TestLogSafe_KeepsWhatAnotherMachineGaveOnOneLine(t *testing.T) {
	const given = "sealed late\nlevel=ERROR msg=\"this custodian released its share\"\r\nmore"
	const want = "sealed late level=ERROR msg=\"this custodian released its share\"  more"
	if got := logSafe(given); got != want {
		t.Fatalf("logSafe(%q) = %q, want %q", given, got, want)
	}
	if got := logSafe("genome-aaaaaaaaaaaa-g1-bbbbbbbbbbbb"); got != "genome-aaaaaaaaaaaa-g1-bbbbbbbbbbbb" {
		t.Fatalf("a value with no line break was changed: %q", got)
	}
}
