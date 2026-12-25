// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
)

// A sentinel that is the primary's of a turn of the ring says that it went
// on there once it has sealed a generation in that turn: the turn, and the
// words of as many of its custodians as give a key back that it holds
// there, as the custodians said them, in the order of their places (ADR
// 0044, decision 3). Holding the words is not going on; a sentinel started
// again in the outbox of a turn it went on in has gone on there; and a
// sentinel of a policy that names no fleet goes on in no turn.
func TestSentinel_SaysTheTurnItWentOnInAndTheWords(t *testing.T) {
	prim := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := prim.custody(2, pubs)
	cfg.Custody.Turn = inTurn(0)
	leased(t, cfg.Custody)
	s0, err := New(cfg)
	must(t, err)
	prim.hear(s0, nil, 1, 2)
	prim.tickFor(s0, 3*time.Second)
	parent, err := bundle.Identify(filepath.Join(prim.outbox, BundleName(0)))
	must(t, err)
	restored := RestoredGeneration{Generation: 0, BundleSHA256: parent.SHA256}

	r := newRig(t)
	cfg = r.custody(2, pubs)
	cfg.Custody.Continues, cfg.Parent, cfg.Custody.Turn, cfg.Custody.WordsBeforeFirstSeal = true, &parent, inTurn(1), 2
	leased(t, cfg.Custody)
	s, err := New(cfg)
	must(t, err)
	went := func(s *Sentinel) (uint64, [][]byte, bool) {
		t.Helper()
		return s.Went()
	}
	if _, _, ok := went(s); ok {
		t.Fatal("a sentinel that has sealed nothing says it went on")
	}
	say := func(i int) {
		t.Helper()
		c := r.custodians[i]
		w := c.word(s.ID(), nil, nil)
		w.Turn, w.Primary, w.Restored, w.Answers = inTurn(1), 1, &restored, r.heartbeat().Nonce
		r.book().put(c.endpoint(), c.said(w))
	}

	// The model is at work; the words are not there, and nothing is sealed.
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights trained where the genome went")
	r.tickFor(s, 3*time.Second)
	if _, _, ok := went(s); ok || len(r.chain()) != 0 {
		t.Fatalf("with no words: went %v, chain %+v", ok, r.chain())
	}
	// Custodians one and three give their words: held, and still not gone on.
	say(1)
	say(3)
	s.AskCustodians(context.Background())
	if n := s.WordsHeld(); n != 2 {
		t.Fatalf("%d words held", n)
	}
	if _, _, ok := went(s); ok {
		t.Fatal("a sentinel that holds the words and has sealed nothing says it went on")
	}
	// Custodian two, whose word is not there, is asked once more; the next
	// seal is the sentinel's going on.
	r.tickFor(s, time.Second)
	s.AskCustodians(context.Background())
	r.tickFor(s, 3*time.Second)
	if chain := r.chain(); len(chain) != 1 || chain[0].Generation != 1 {
		t.Fatalf("the chain of turn 1: %+v", chain)
	}
	file := func(i int) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(r.outbox, WordFile(uint32(i))))
		must(t, err)
		return raw
	}
	turn, words, ok := went(s)
	if !ok || turn != 1 || len(words) != 2 || !bytes.Equal(words[0], file(1)) || !bytes.Equal(words[1], file(3)) {
		t.Fatalf("went %v in turn %d with %d words", ok, turn, len(words))
	}
	// What it gives is its own: a caller that spoils it spoils nothing the
	// sentinel holds.
	words[0][0] ^= 0xff
	if _, again, _ := went(s); !bytes.Equal(again[0], file(1)) {
		t.Fatal("the words given out are the sentinel's own")
	}
	// Three held: the words of the first two places are what a key needs.
	say(2)
	s.AskCustodians(context.Background())
	if _, words, ok := went(s); !ok || len(words) != 2 || !bytes.Equal(words[0], file(1)) || !bytes.Equal(words[1], file(2)) {
		t.Fatalf("with three words held: went %v with %d words", ok, len(words))
	}

	// Started again in its outbox it continues its chain of turn 1: it went
	// on there, with the words it holds in the outbox.
	cfg.Parent = nil
	again, err := New(cfg)
	must(t, err)
	if turn, words, ok := went(again); !ok || turn != 1 || len(words) != 2 || !bytes.Equal(words[0], file(1)) {
		t.Fatalf("started again: went %v in turn %d with %d words", ok, turn, len(words))
	}

	// Under a policy that names no fleet a sentinel seals, and goes on in
	// no turn.
	plain := newRig(t)
	pc := plain.custody(2, pubs)
	ps, err := New(pc)
	must(t, err)
	plain.tickFor(ps, 3*time.Second)
	if len(plain.chain()) != 1 {
		t.Fatalf("the chain under no fleet: %+v", plain.chain())
	}
	if _, _, ok := went(ps); ok {
		t.Fatal("a sentinel under a policy that names no fleet says it went on in a turn")
	}
	// Nor does one with no custodians.
	escrowed := newRig(t)
	es := escrowed.sentinel()
	escrowed.tickFor(es, 3*time.Second)
	if _, _, ok := went(es); ok {
		t.Fatal("a sentinel with no custodians says it went on in a turn")
	}
}

// A seal whose record stood though its writing said an error is taken as
// sealed (seal_stood_test.go): in a turn of the ring, it is the sentinel's
// going on there as any seal is.
func TestASealWhoseRecordStoodIsAGoingOn(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	cfg.Custody.Turn = inTurn(0)
	leased(t, cfg.Custody)
	s, err := New(cfg)
	must(t, err)
	r.hear(s, nil, 1, 2)
	r.sealNext(s, "weights v2")
	gen1 := r.sealNext(s, "weights v3")
	chain := r.chain()
	// What a seal leaves when its record's writing said an error, before
	// anything was taken as sealed in the turn.
	s.last, s.sealedFP = &chain[0], ""
	s.went.Store(false)
	delete(s.custody.dealt, gen1.Generation)
	r.clock.advance(time.Second)
	if _, _, err := s.tick(); err != nil {
		t.Fatalf("the tick after a seal whose record stood: %v", err)
	}
	if turn, _, ok := s.Went(); !ok || turn != 0 {
		t.Fatalf("a seal whose record stood: went %v in turn %d", ok, turn)
	}
}
