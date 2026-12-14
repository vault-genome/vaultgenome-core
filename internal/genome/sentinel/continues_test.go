// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
)

// A sentinel that goes on after a failover (CustodyConfig.Continues) holds
// every word it takes to the generation its chain goes on from (ADR 0042,
// decision 11): on an empty outbox, the bundle it is given as its parent;
// started again in its own outbox, what its first record names as its
// parent. With neither it does not start. One that does not go on holds a
// word to no restore.
func TestSentinel_ThatGoesOnHoldsWordsToWhatItGoesOnFrom(t *testing.T) {
	// The primary's chain, and the bundle of its generation 0.
	prim := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(prim.custody(2, pubs))
	must(t, err)
	prim.tickFor(s, 3*time.Second)
	if len(prim.chain()) != 1 {
		t.Fatalf("the primary's chain %+v", prim.chain())
	}
	parent, err := bundle.Identify(filepath.Join(prim.outbox, BundleName(0)))
	must(t, err)
	want := RestoredGeneration{Generation: 0, BundleSHA256: parent.SHA256}

	// The standby's sentinel, on an outbox of its own.
	r := newRig(t)
	cfg := r.custody(2, pubs)
	cfg.Custody.Continues, cfg.Parent = true, &parent
	s, err = New(cfg)
	must(t, err)
	if s.restored == nil || *s.restored != want || s.check(0, cfg.Custody.Custodians[0]).Restored != s.restored {
		t.Fatalf("on an empty outbox it goes on from %+v; want %+v", s.restored, want)
	}
	// The words it holds are those that name what it goes on from: the
	// ring's hand counts them before the model starts (WordsHeld).
	c1 := r.custodians[1]
	r.say(c1, s.ID(), nil, nil)
	s.AskCustodians(context.Background())
	if n := s.WordsHeld(); n != 0 {
		t.Fatalf("a word that names no restore is counted: %d held", n)
	}
	named := c1.word(s.ID(), nil, nil)
	named.Restored = &want
	r.book().put(c1.endpoint(), c1.said(named))
	s.AskCustodians(context.Background())
	if n := s.WordsHeld(); n != 1 {
		t.Fatalf("the word that names the restore: %d held", n)
	}
	// What the standby trains next is its first generation.
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights trained on the standby")
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	if len(chain) != 1 || chain[0].Generation != 1 || chain[0].ParentBundleSHA256 != parent.SHA256 {
		t.Fatalf("the standby's chain %+v", chain)
	}
	// Started again in its own outbox: by its first record.
	cfg = r.custody(2, pubs)
	cfg.Custody.Continues = true
	s, err = New(cfg)
	must(t, err)
	if s.restored == nil || *s.restored != want {
		t.Fatalf("started again it goes on from %+v; want %+v", s.restored, want)
	}
	// With neither, it does not start.
	empty := newRig(t)
	cfg = empty.custody(2, pubs)
	cfg.Custody.Continues = true
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "goes on from a generation restored") {
		t.Fatalf("on an empty outbox with no parent: %v", err)
	}
	// One that does not go on.
	s, err = New(prim.custody(2, pubs))
	must(t, err)
	// And one with no custodians holds no word.
	escrowed, err := New(newRig(t).config())
	must(t, err)
	if n := escrowed.WordsHeld(); n != 0 {
		t.Fatalf("a sentinel with no custodians holds %d words", n)
	}
	if s.restored != nil || s.check(0, prim.custody(2, pubs).Custody.Custodians[0]).Restored != nil {
		t.Fatalf("the primary's sentinel holds words to %+v", s.restored)
	}
}
