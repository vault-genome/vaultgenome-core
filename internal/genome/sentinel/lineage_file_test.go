// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A lineage written into a copy of the outbox (ADR 0042, decision 9) is
// read back as it was written, under the name of its policy's serial and
// in place of what was there; one past the bound of a lineage is not
// written, and the copy keeps what it kept. A copy that keeps none reads
// as none.
func TestALineageIsWrittenWhereItIsRead(t *testing.T) {
	dir := t.TempDir()
	if raw, err := ReadLineage(dir, 7); raw != nil || err != nil {
		t.Fatalf("a copy that keeps no lineage reads %d bytes, %v", len(raw), err)
	}
	for _, raw := range [][]byte{[]byte("the first lineage"), []byte("a later lineage, in place of the first")} {
		if err := WriteLineage(dir, 7, raw); err != nil {
			t.Fatal(err)
		}
		got, err := ReadLineage(dir, 7)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("read back %q, %v; written %q", got, err, raw)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, LineageFile(7))); err != nil {
		t.Fatalf("the lineage of serial 7 is not under its name: %v", err)
	}
	if raw, err := ReadLineage(dir, 8); raw != nil || err != nil {
		t.Fatalf("the lineage of another serial reads %d bytes, %v", len(raw), err)
	}
	err := WriteLineage(dir, 7, make([]byte, MaxLineageBytes+1))
	if err == nil || !strings.Contains(err.Error(), "one is at most") {
		t.Fatalf("a lineage past the bound: %v", err)
	}
	if got, _ := ReadLineage(dir, 7); !bytes.Equal(got, []byte("a later lineage, in place of the first")) {
		t.Fatalf("after a lineage past the bound, the copy reads %q", got)
	}
}
