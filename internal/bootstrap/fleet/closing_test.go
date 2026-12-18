// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// genomeOfTurn seals a genome in server 1's chain of a turn, and puts its
// restore here as a move of that turn, its decision ending at ends. It
// returns the tree restored, the genome's state and its bundle.
func genomeOfTurn(t *testing.T, c Config, turn uint64, kid, content string, ends time.Time) (tree, state, bundlePath string) {
	t.Helper()
	state = t.TempDir()
	must(t, os.WriteFile(filepath.Join(state, "adapter.bin"), []byte(content), 0o600))
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	bundlePath = sealIn(t, state, c.ChainDir(1, turn), key)
	tree = restoredHere(t, c, turn, kid, state, bundlePath)
	must(t, restorer.WriteEnds(filepath.Dir(tree), kid, ends))
	return tree, state, bundlePath
}

// A restore whose move did not go on here — this server's sentinel of the
// turn after it sealed nothing by the end of the decision its key came
// under — is closed at that end (ADR 0045, decision 7): the hand of that
// turn is stopped, and the turn's outbox, the model's copy of the genome
// restored and the restored tree are destroyed; the hand takes the restore
// no more, the server stands by, and the turn still counts as one a key
// was assembled here in. Before the end nothing goes, and closing again
// does nothing. The key restored again in that turn is run again.
func TestHand_ARestoreWhoseMoveDidNotGoOnIsClosedAtItsDecisionsEnd(t *testing.T) {
	c, made, _ := withHand(t, &shown{primary: 1}, 1)
	tree, state, bundlePath := genomeOfTurn(t, c, 0, "genome-key-1", "the genome of turn 0", time.Now().Add(time.Hour))
	dir := filepath.Dir(tree)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 1 {
		t.Fatalf("the sentinels made: %+v", sns)
	}
	<-sns[0].ran
	outbox := c.ChainDir(2, 1)
	must(t, os.MkdirAll(outbox, 0o700))
	_, err = sentinel.Arm(sentinel.Config{Outbox: outbox, Key: c.SentinelKey})
	must(t, err)
	receiptPath := filepath.Join(dir, "genome-key-1.receipt.json")

	must(t, s.closeNotGoneOn())
	for _, kept := range []string{tree, c.Hand.ModelDir, outbox, receiptPath} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("before the end of the decision, %s: %v", kept, err)
		}
	}

	must(t, restorer.WriteEnds(dir, "genome-key-1", time.Now().Add(-time.Second)))
	must(t, s.closeNotGoneOn())
	select {
	case <-sns[0].ended:
	default:
		t.Fatal("the hand of turn 1 runs on after the restore it ran on was closed")
	}
	for _, gone := range []string{tree, c.Hand.ModelDir, outbox, receiptPath} {
		if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("at the end of the decision, %s: %v", gone, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "genome-key-1.receipt-closed.json")); err != nil {
		t.Fatalf("the receipt of the restore closed: %v", err)
	}
	if role, _, _ := s.Role(); role != sentinel.RoleStandingBy {
		t.Fatalf("the server, its restore closed, is %s", role)
	}
	if _, ok, err := restorer.LatestRingRestore(c.PolicySerial, dir); err != nil || ok {
		t.Fatalf("a restore closed is gone on from: %v, %v", ok, err)
	}
	if _, _, held := s.Restorer().Receipt("genome-key-1"); held {
		t.Fatal("the restorer of turn 0 serves the restore closed")
	}
	if last, known, err := restorer.LastRingTurn(c.PolicySerial, dir); err != nil || !known || last != 0 {
		t.Fatalf("the last turn a key was assembled in here: %d, %v, %v", last, known, err)
	}
	must(t, s.tend())
	must(t, s.closeNotGoneOn())
	if n := len(made.all()); n != 1 {
		t.Fatalf("%d sentinels made after the restore was closed", n)
	}

	// The key restored again in turn 0, under a decision open: the hand
	// runs turn 1 again.
	restoredHere(t, c, 0, "genome-key-1", state, bundlePath)
	must(t, restorer.WriteEnds(dir, "genome-key-1", time.Now().Add(time.Hour)))
	must(t, s.tend())
	if sns := made.all(); len(sns) != 2 || sns[1].turn != 1 {
		t.Fatalf("the hand after the key was restored again: %+v", sns)
	}
}

// A restore whose move went on here — this server's sentinel of the turn
// after it sealed — is not closed at the end of its decision: what that
// sentinel runs on is its custodians' words' to keep or end. A model that
// is not the genome a restore closed gave stays. A restore that keeps no
// end of its decision here is not closed, and that is said once.
func TestHand_ARestoreWhoseMoveWentOnIsNotClosed(t *testing.T) {
	c, _, _ := withHand(t, &shown{primary: 1}, 1)
	book := &logBook{}
	c.Logger = slog.New(slog.NewTextHandler(book, nil))
	past := time.Now().Add(-time.Second)
	wentOn, _, _ := genomeOfTurn(t, c, 0, "genome-key-1", "the genome of turn 0", past)
	sealIn(t, wentOn, c.ChainDir(2, 1), c.SentinelKey)
	notOn, _, _ := genomeOfTurn(t, c, 2, "genome-key-2", "the genome of turn 2", past)
	must(t, os.MkdirAll(c.ChainDir(2, 3), 0o700))
	unkept, _, _ := genomeOfTurn(t, c, 4, "genome-key-4", "the genome of turn 4", past)
	must(t, os.Remove(filepath.Join(filepath.Dir(unkept), "genome-key-4.ends.json")))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	for range 2 {
		must(t, s.closeNotGoneOn())
	}

	if _, err := os.Stat(wentOn); err != nil {
		t.Fatalf("the tree of a restore whose move went on: %v", err)
	}
	if got, ok, err := restorer.LatestRingRestore(c.PolicySerial, filepath.Dir(wentOn)); err != nil || !ok || got.KeyID != "genome-key-1" {
		t.Fatalf("a restore whose move went on: %+v, %v, %v", got, ok, err)
	}
	for _, gone := range []string{notOn, c.ChainDir(2, 3)} {
		if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a restore whose move did not go on, %s: %v", gone, err)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(c.Hand.ModelDir, "adapter.bin")); err != nil || string(raw) != "as provisioned" {
		t.Fatalf("a model that is not the genome restored: %q, %v", raw, err)
	}
	if _, err := os.Stat(unkept); err != nil {
		t.Fatalf("the tree of a restore that keeps no end: %v", err)
	}
	if n := book.count("keeps no end of the decision its key came under"); n != 1 {
		t.Fatalf("a restore that keeps no end is said %d times", n)
	}
}

// The hand of a turn whose sentinel went on runs on when the decision of
// the restore it went on from ends.
func TestHand_TheHandOfATurnThatWentOnRunsOnAtItsDecisionsEnd(t *testing.T) {
	c, made, _ := withHand(t, &shown{primary: 1}, 1)
	tree, _, _ := genomeOfTurn(t, c, 0, "genome-key-1", "the genome of turn 0", time.Now().Add(-time.Second))
	sealIn(t, tree, c.ChainDir(2, 1), c.SentinelKey)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 1 || sns[0].parent != nil {
		t.Fatalf("the sentinels made: %+v", sns)
	}
	<-sns[0].ran
	must(t, s.closeNotGoneOn())
	select {
	case <-sns[0].ended:
		t.Fatal("the hand of a turn that went on was stopped at the end of its restore's decision")
	default:
	}
	if _, err := os.Stat(tree); err != nil {
		t.Fatalf("the tree of a restore whose move went on: %v", err)
	}
}

// Run closes a restore whose move did not go on here once its decision
// ended, before it runs the hand.
func TestServer_RunClosesARestoreWhoseMoveDidNotGoOn(t *testing.T) {
	c, made, _ := withHand(t, &shown{primary: 1}, 1)
	tree, _, _ := genomeOfTurn(t, c, 0, "genome-key-1", "the genome of turn 0", time.Now().Add(-time.Second))
	s, err := New(c)
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	eventually(t, "the restore closed", func() bool { _, err := os.Stat(tree); return errors.Is(err, os.ErrNotExist) })
	cancel()
	<-done
	if n := len(made.all()); n != 0 {
		t.Fatalf("%d sentinels made of a restore whose decision had ended", n)
	}
}
