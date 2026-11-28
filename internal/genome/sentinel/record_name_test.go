// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The record of a generation has one name. A copy of the record of
// generation 1 under another spelling of that number —
// gen-0000001.seal.json — is another file that says generation 1: it is
// set aside, and the chain is read as it is. Before this was built the
// two were taken for two records of one generation and the chain ended
// there for whoever read it: one file put into a copy of an outbox cut
// every later generation off.
func TestReadChain_ARecordHasOneName(t *testing.T) {
	r := newRig(t)
	s := r.sentinel()
	for i := range 3 {
		write(t, filepath.Join(r.state, "adapter.safetensors"), "weights "+string(rune('a'+i)))
		r.tickFor(s, 3*time.Second)
	}
	if n := len(r.chain()); n != 3 {
		t.Fatalf("a chain of %d generations", n)
	}
	raw := mustRead(t, filepath.Join(r.outbox, RecordName(1)))
	for _, odd := range []string{"gen-0000001.seal.json", "gen-00000000000000000001.seal.json"} {
		must(t, os.WriteFile(filepath.Join(r.outbox, odd), raw, 0o644))
		chain, rejected, err := ReadChain(r.outbox, r.pub)
		must(t, err)
		if len(chain) != 3 || len(rejected) != 1 || rejected[0].File != odd || !strings.Contains(rejected[0].Reason, "is not the name of the record of generation 1: that is "+RecordName(1)) {
			t.Fatalf("with %s beside the chain: %d generations, set aside %+v", odd, len(chain), rejected)
		}
		// The sentinel does not add to an outbox that holds a file which is
		// none of its chain, as before.
		if _, err := New(r.config()); err == nil || !strings.Contains(err.Error(), "holds records that are not this sentinel's chain") {
			t.Fatalf("a start with %s in the outbox: %v", odd, err)
		}
		must(t, os.Remove(filepath.Join(r.outbox, odd)))
	}
	if _, err := New(r.config()); err != nil {
		t.Fatalf("a start with the outbox as it was: %v", err)
	}
}
