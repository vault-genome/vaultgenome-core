// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The runbook of a fleet has the operator remove the sealed files of old
// states and leave what is beside them. The sentinel that runs goes on, and
// one started again in that outbox goes on from its last generation.
func TestSentinel_GoesOnWhereOldSealedFilesWereRemoved(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	for _, content := range []string{"weights v2", "weights v3", "weights v4"} {
		r.sealNext(s, content)
	}
	for _, rec := range r.chain()[:2] {
		must(t, os.Remove(filepath.Join(r.outbox, rec.Bundle)))
	}
	last := r.sealNext(s, "weights v5")
	if s, err = New(r.custody(2, pubs)); err != nil {
		t.Fatalf("started again without the sealed files of generations 0 and 1: %v", err)
	}
	s.AskCustodians(context.Background()) // it seals once it has asked them
	next := r.sealNext(s, "weights v6")
	if next.Generation != 4 || next.ParentBundleSHA256 != last.BundleSHA256 {
		t.Fatalf("the generation after %d (%s) is %d over %s", last.Generation, last.BundleSHA256, next.Generation, next.ParentBundleSHA256)
	}
	for _, rec := range r.chain()[:2] {
		if _, err := os.Lstat(filepath.Join(r.outbox, rec.Bundle)); !os.IsNotExist(err) {
			t.Errorf("the sealed file of generation %d is there again: %v", rec.Generation, err)
		}
	}
}
