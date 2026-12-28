// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// goingOn is the server's configuration under the operator's next policy of
// the ring c's policy began, taken up in the turn given.
func goingOn(c Config, from uint64) Config {
	c.Began = sentinel.PolicyName{Serial: c.PolicySerial, SHA256: c.PolicySHA256}
	c.PolicySerial, c.PolicySHA256, c.From = c.PolicySerial+1, strings.Repeat("cd", 32), from
	return c
}

// Under the operator's next policy the server the ring is on takes it up in
// the turn the policy names: the hand runs that turn's sentinel in the outbox
// it has, with no parent, and leaves the model as it is — also where the
// restore that brought the genome here, under the policy before, stands. Once
// a later move comes here under the next policy, the hand goes on from that.
func TestHand_TakesTheRingUpInTheTurnThePolicyNames(t *testing.T) {
	view := &shown{turn: 2, primary: 2}
	before, made, _ := withHand(t, view, 2)
	tree, _, _ := genomeOfTurn(t, before, 1, "genome-key-1", "the genome that came here in turn 1", time.Now().Add(-time.Hour))
	c := goingOn(before, 2)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	if last, known := s.lastTurn(); !known || last != 1 {
		t.Fatalf("the latest turn a key was assembled in here, under the policy before: %d, %v", last, known)
	}
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 2 || sns[0].outbox != c.ChainDir(2, 2) || sns[0].parent != nil {
		t.Fatalf("the sentinels made: %+v", sns)
	}
	if raw, err := os.ReadFile(filepath.Join(c.Hand.ModelDir, "adapter.bin")); err != nil || string(raw) != "as provisioned" {
		t.Fatalf("the model once the ring was taken up: %q, %v", raw, err)
	}
	if _, err := os.Stat(tree); err != nil {
		t.Fatalf("the tree restored under the policy before: %v", err)
	}

	// The ring moves on, and comes back in turn 4: the hand of turn 5.
	state := t.TempDir()
	must(t, os.WriteFile(filepath.Join(state, "adapter.bin"), []byte("the genome of turn 4"), 0o600))
	restoredHere(t, c, 4, "genome-key-4", state, sealIn(t, state, c.ChainDir(3, 4), before.SentinelKey))
	must(t, s.tend())
	if sns = made.all(); len(sns) != 2 || sns[1].turn != 5 || sns[1].parent == nil {
		t.Fatalf("the sentinels made once a move of turn 4 came here: %+v", sns)
	}
}

// A server the ring is not on under the next policy runs nothing of the turns
// before: not the turn a restore led to that is over, and not the turn the
// ring is in, which another server went on in.
func TestHand_UnderTheNextPolicyRunsNoTurnThatIsOver(t *testing.T) {
	for _, turn := range []uint64{0, 1} {
		before, made, _ := withHand(t, &shown{turn: 2, primary: 3}, 3)
		genomeOfTurn(t, before, turn, "genome-key-1", "a genome moved here", time.Now().Add(time.Hour))
		s, err := New(goingOn(before, 2))
		must(t, err)
		must(t, s.tend())
		if n := len(made.all()); n != 0 {
			t.Errorf("a restore of turn %d: %d sentinels made in turn 2 on another server", turn, n)
		}
		if role, _, _ := s.Role(); role != sentinel.RoleStandingBy {
			t.Errorf("a restore of turn %d: the server says %q", turn, role)
		}
		s.Close()
	}

	// Nor the turn the policy takes the ring up in, on the server it names,
	// where the ring went on meanwhile under the policy before and came back
	// here: the hand goes on from what that move brought.
	before, made, _ := withHand(t, &shown{turn: 2, primary: 2}, 2)
	genomeOfTurn(t, before, 3, "genome-key-3", "a genome moved here meanwhile", time.Now().Add(time.Hour))
	s, err := New(goingOn(before, 2))
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	if sns := made.all(); len(sns) != 1 || sns[0].turn != 4 || sns[0].parent == nil {
		t.Errorf("after a move the operator did not know of: %+v", sns)
	}
}

// A move the policy before left in its middle does not stay on the server it
// went to: at the end of the decision its key came under the restore is
// closed under the next policy as it is under one, and what it gave is
// destroyed. A restore of another ring, which the servers held before this
// one began, is none of this ring's, and is not touched.
func TestServer_UnderTheNextPolicyClosesWhatThePolicyBeforeLeft(t *testing.T) {
	before, made, _ := withHand(t, &shown{turn: 2, primary: 1}, 1)
	left, _, _ := genomeOfTurn(t, before, 2, "genome-key-2", "a genome whose move did not go on", time.Now().Add(-time.Second))
	another := before
	another.PolicySerial, another.PolicySHA256 = before.PolicySerial-1, strings.Repeat("ef", 32)
	kept, _, _ := genomeOfTurn(t, another, 3, "genome-key-3", "a genome of another ring", time.Now().Add(-time.Second))
	s, err := New(goingOn(before, 2))
	must(t, err)
	if last, known := s.lastTurn(); !known || last != 2 {
		t.Fatalf("the latest turn a key was assembled in here: %d, %v", last, known)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	eventually(t, "what the policy before left closed", func() bool { _, err := os.Stat(left); return errors.Is(err, os.ErrNotExist) })
	cancel()
	<-done
	if n := len(made.all()); n != 0 {
		t.Fatalf("%d sentinels made of a restore whose decision had ended", n)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("a restore of another ring: %v", err)
	}
}
