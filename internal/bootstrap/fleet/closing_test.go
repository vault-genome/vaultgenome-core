// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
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
	var record receipt.Closed
	raw, err := os.ReadFile(filepath.Join(dir, "genome-key-1.closed.json"))
	must(t, err)
	must(t, json.Unmarshal(raw, &record))
	if want := ", and this server's sentinel of turn 1 sealed nothing: the move of turn 0 did not go on here"; !strings.HasSuffix(record.Reason, want) {
		t.Fatalf("why it was closed: %q; want %q at its end", record.Reason, want)
	}
	if role, _, _ := s.Role(); role != sentinel.RoleStandingBy {
		t.Fatalf("the server, its restore closed, is %s", role)
	}
	if _, ok, err := restorer.LatestRingRestore(c.ofTheRing, dir); err != nil || ok {
		t.Fatalf("a restore closed is gone on from: %v, %v", ok, err)
	}
	if _, _, held := s.Restorer().Receipt("genome-key-1"); held {
		t.Fatal("the restorer of turn 0 serves the restore closed")
	}
	if last, known, err := restorer.LastRingTurn(c.ofTheRing, dir); err != nil || !known || last != 0 {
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
	if got, ok, err := restorer.LatestRingRestore(c.ofTheRing, filepath.Dir(wentOn)); err != nil || !ok || got.KeyID != "genome-key-1" {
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
	// Of the one whose move went on nothing is said, whatever became of its end.
	ends := wentOn + ".ends.json"
	for name, spoil := range map[string]func(string) error{"is gone": os.Remove, "does not read": func(path string) error { return os.WriteFile(path, []byte("no end"), 0o600) }} {
		must(t, spoil(ends))
		if err := s.closeNotGoneOn(); err != nil {
			t.Fatalf("a restore whose move went on, and whose end %s: %v", name, err)
		}
		must(t, restorer.WriteEnds(filepath.Dir(wentOn), "genome-key-1", past))
	}
	if n := book.count("keeps no end of the decision its key came under"); n != 1 {
		t.Fatalf("that a restore whose move went on keeps no end is said %d times", n-1)
	}
	if _, err := os.Stat(wentOn); err != nil {
		t.Fatalf("the tree of a restore whose move went on: %v", err)
	}
}

// The hand of a turn whose sentinel went on runs on when the decision of
// the restore it went on from ends, and where the server cannot read just
// then whether it did.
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
	if os.Geteuid() != 0 { // root reads a directory whatever its mode
		must(t, os.Chmod(c.ChainDir(2, 1), 0o300))
		err := s.closeNotGoneOn()
		must(t, os.Chmod(c.ChainDir(2, 1), 0o700))
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("an outbox that does not read: %v", err)
		}
	}
	select {
	case <-sns[0].ended:
		t.Fatal("the hand of a turn that went on was stopped at the end of its restore's decision")
	default:
	}
	if _, err := os.Stat(tree); err != nil {
		t.Fatalf("the tree of a restore whose move went on: %v", err)
	}
}

// The end of an earlier turn's decision closes that turn's restore alone:
// the hand of a later turn runs on, and the model it runs on stays.
func TestHand_ALaterTurnsHandRunsOnWhenAnEarlierRestoreIsClosed(t *testing.T) {
	view := &shown{primary: 1}
	view.set(2, 1)
	c, made, _ := withHand(t, view, 1)
	earlier, _, _ := genomeOfTurn(t, c, 0, "genome-key-1", "the genome of turn 0", time.Now().Add(time.Hour))
	genomeOfTurn(t, c, 2, "genome-key-2", "the genome of turn 2", time.Now().Add(time.Hour))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 3 {
		t.Fatalf("the sentinels made: %+v", sns)
	}
	<-sns[0].ran
	must(t, restorer.WriteEnds(filepath.Dir(earlier), "genome-key-1", time.Now().Add(-time.Second)))
	must(t, s.closeNotGoneOn())
	if _, err := os.Stat(earlier); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the restore of turn 0, its decision ended: %v", err)
	}
	select {
	case <-sns[0].ended:
		t.Fatal("the hand of turn 3 was stopped as the restore of turn 0 was closed")
	default:
	}
	if raw, err := os.ReadFile(filepath.Join(c.Hand.ModelDir, "adapter.bin")); err != nil || string(raw) != "the genome of turn 2" {
		t.Fatalf("the model the hand of turn 3 runs on: %q, %v", raw, err)
	}
	must(t, s.tend())
	if n := len(made.all()); n != 1 || !s.lastTry().running() {
		t.Fatalf("%d sentinels made; the hand of turn 3 runs: %v", n, s.lastTry().running())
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

// A turn that is over, and whose directory cannot be listed any more, holds up
// nothing of a turn after it: the server starts, knows the latest turn, runs
// the hand of the turn it is in, closes what did not go on in the others, and
// tells of the receipts there. What it could not look into it says.
func TestServer_ATurnBeforeThatDoesNotReadHoldsUpNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads directories whatever their mode")
	}
	const kid0, kid2 = "genome-0123456789ab-g0-0123456789ab", "genome-0123456789ab-g2-0123456789ab"
	view := &shown{turn: 2, primary: 1}
	c, made, _ := withHand(t, view, 1)
	ended := time.Now().Add(-time.Second)
	lost, _, _ := genomeOfTurn(t, c, 0, kid0, "the genome of turn 0", ended)
	over, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", ended)
	genomeOfTurn(t, c, 2, kid2, "the genome of turn 2", time.Now().Add(time.Hour))
	closed := filepath.Dir(lost)
	must(t, os.Chmod(closed, 0))
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })

	s, err := New(c)
	must(t, err)
	defer s.Close()
	if last, known := s.lastTurn(); !known || last != 2 {
		t.Fatalf("the latest turn a key was assembled in here: %d, %v", last, known)
	}
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 3 {
		t.Fatalf("the sentinels made: %+v", sns)
	}
	<-sns[0].ran
	if err := s.closeNotGoneOn(); !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), closed) {
		t.Fatalf("the look for what did not go on: %v", err)
	}
	if _, err := os.Stat(over); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the restore of turn 1, whose decision has ended: %v", err)
	}
	if signed, stands, err := s.earlier(3, kid2); err != nil || !stands || len(signed.Receipt) == 0 {
		t.Fatalf("the receipt of turn 2's restore: %v, %v", stands, err)
	}
	if _, stands, err := s.earlier(3, kid0); stands || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("a receipt that may be in the turn that does not read: %v, %v", stands, err)
	}
	view.set(4, 3)
	must(t, s.tend())
	if on := sns[0].stoodDown(); on == nil || on.Turn != 4 || on.Server != 3 {
		t.Fatalf("the ring went on, and the sentinel of turn 3 was told %+v", on)
	}
}

// Where it is the latest turn that does not read, no turn before it is taken
// for the latest: a server does not start, and no hand is run by it. One that
// runs is told all the same that the ring went on. A turn before the one that
// the policy takes the ring up in is not looked into for the hand's.
func TestServer_TheLatestTurnThatDoesNotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads directories whatever their mode")
	}
	const kid0 = "genome-0123456789ab-g0-0123456789ab"
	view := &shown{turn: 1, primary: 1}
	c, made, _ := withHand(t, view, 2)
	genomeOfTurn(t, c, 0, kid0, "the genome of turn 0", time.Now().Add(time.Hour))
	latest, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", time.Now().Add(time.Hour))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	sn := made.all()[0]
	<-sn.ran
	closed := filepath.Dir(latest)
	must(t, os.Chmod(closed, 0))
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })

	if _, err := New(c); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("a server started with it: %v", err)
	}
	view.set(3, 3)
	if err := s.tend(); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the hand: %v", err)
	}
	if sn.stoodDown() == nil {
		t.Fatal("the ring went on, and the sentinel was not told to stand down")
	}
	if signed, stands, err := s.earlier(2, kid0); err != nil || !stands || len(signed.Receipt) == 0 {
		t.Fatalf("a receipt of the turn before it: %v, %v", stands, err)
	}
	s.cfg.From = 2
	if turn, from, runs, err := s.handTurn(); err != nil || !runs || from != nil || turn != 2 {
		t.Fatalf("the hand under a policy that takes the ring up in turn 2: turn %d, from %+v, %v, %v", turn, from, runs, err)
	}
}

// What cannot be closed keeps nothing else open: not a restore whose end does
// not read, and not a receipt that does not.
func TestServer_OneThatCannotBeClosedKeepsNoOtherOpen(t *testing.T) {
	c, _, _ := withHand(t, &shown{turn: 2, primary: 1}, 1)
	ended := time.Now().Add(-time.Second)
	first, _, _ := genomeOfTurn(t, c, 0, "genome-key-0", "the genome of turn 0", ended)
	stays, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", ended)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, os.WriteFile(stays+".ends.json", []byte("{"), 0o600))
	must(t, os.WriteFile(filepath.Join(filepath.Dir(first), "genome-a.receipt.json"), []byte("{"), 0o600))
	err = s.closeNotGoneOn()
	if err == nil || !strings.Contains(err.Error(), "the end of the decision of key genome-key-1") || !strings.Contains(err.Error(), "genome-a.receipt.json") {
		t.Fatalf("what could not be closed: %v", err)
	}
	if _, err := os.Stat(first); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the restore of turn 0, whose decision has ended: %v", err)
	}
	if _, err := os.Stat(stays); err != nil {
		t.Fatalf("the restore whose end does not read: %v", err)
	}
}

// What stands in the way of a look is said once, and not at every look; and
// that it is over.
func TestServer_SaysOnceWhatStandsInItsWay(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads directories whatever their mode")
	}
	view := &shown{turn: 1, primary: 1}
	c, _, _ := withHand(t, view, 1)
	book, looks := &logBook{}, atomic.Int64{}
	c.Logger = slog.New(slog.NewTextHandler(book, nil))
	c.View = func() (uint64, uint32) { looks.Add(1); return view.at() }
	tree, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", time.Now().Add(-time.Second))
	s, err := New(c)
	must(t, err)
	closed := filepath.Dir(tree)
	must(t, os.Chmod(closed, 0))
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	aside := c.Hand.ModelDir + ".ring-was"
	must(t, os.Mkdir(aside, 0o700))
	must(t, os.WriteFile(filepath.Join(aside, "one.bin"), nil, 0o600))
	must(t, os.Chmod(aside, 0o500))
	t.Cleanup(func() { _ = os.Chmod(aside, 0o700) })
	view.set(5, 9) // no server of the fleet
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	more := func() {
		t.Helper()
		from := looks.Load()
		eventually(t, "more looks", func() bool { return looks.Load() > from+20 })
	}
	more()
	lines := []string{"the move of the turn the view shows cannot be taken", "what a restore gave here whose move did not go on cannot be destroyed",
		"which turn the ring's hand is to run cannot be read here: what runs goes on, and nothing else starts",
		"a model that was here before a move cannot be removed: it stays beside the model's directory"}
	for _, line := range lines {
		if n := book.count(line); n != 1 {
			t.Errorf("%q is said %d times", line, n)
		}
	}
	must(t, os.Chmod(closed, 0o700))
	must(t, os.Chmod(aside, 0o700))
	view.set(5, 3)
	for _, line := range lines {
		over := `level=INFO msg="this is over" what="` + line + `"`
		eventually(t, "that it is over", func() bool { return book.count(over) > 0 })
		more()
		if n := book.count(over); n != 1 {
			t.Errorf("that it is over that %s is said %d times", line, n)
		}
	}
	// What the server removes there it names, once it is gone.
	if n := book.count(`level=INFO msg="a model that was here before a move is removed" dir=` + aside); n != 1 {
		t.Errorf("that the model from before is removed is said %d times", n)
	}
}

// A model that runs goes on where a turn after it does not read, and the log says
// so, and not that it cannot run. Of a hand that could not be made it says that,
// once: nothing stands in the way then that could be over.
func TestHand_WhatTheLogSaysOfOneThatRunsAndOfOneThatDoesNot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads directories whatever their mode")
	}
	const cannot, unread = `msg="the ring's hand cannot run the turn this server is in"`, `"which turn the ring's hand is to run cannot be read here: what runs goes on, and nothing else starts"`
	// between has something done as the server asks what the view shows, and reads
	// nothing: what is shut in the middle of a look is met by two names.
	run := func(t *testing.T, c Config) (s *Server, book *logBook, more func(), between func(do func() error)) {
		t.Helper()
		looks, view, asks := atomic.Int64{}, c.View, make(chan func())
		book = &logBook{}
		c.Logger = slog.New(slog.NewTextHandler(book, nil))
		c.View = func() (uint64, uint32) {
			select {
			case do := <-asks:
				do()
			default:
			}
			looks.Add(1)
			return view()
		}
		s, err := New(c)
		must(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { s.Run(ctx); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		return s, book, func() {
				t.Helper()
				from := looks.Load()
				eventually(t, "more looks", func() bool { return looks.Load() > from+20 })
			}, func(do func() error) {
				t.Helper()
				did := make(chan error)
				asks <- func() { did <- do() }
				must(t, <-did)
			}
	}
	says := func(t *testing.T, book *logBook, line string, want int) {
		t.Helper()
		if n := book.count(line); n != want {
			t.Fatalf("%s is said %d times; want %d", line, n, want)
		}
	}

	t.Run("one that runs", func(t *testing.T) {
		c, made, _ := withHand(t, &shown{turn: 2, primary: 2}, 1)
		genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", time.Now().Add(time.Hour))
		s, book, more, between := run(t, c)
		eventually(t, "the hand of turn 2", func() bool { return s.lastTry().running() })
		shut := s.RestoreDir(1)
		t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
		between(func() error { return os.Chmod(shut, 0) })
		more()
		says(t, book, "level=ERROR msg="+unread, 1)
		between(func() error { return os.Chmod(shut, 0o700) })
		more()
		says(t, book, `level=INFO msg="this is over" what=`+unread, 1)
		says(t, book, cannot, 0)
		if n := len(made.all()); n != 1 || !s.lastTry().running() {
			t.Fatalf("%d sentinels made, and the hand of turn 2 runs: %v", n, s.lastTry().running())
		}
	})
	t.Run("one that could not be made", func(t *testing.T) {
		c, _, _ := withHand(t, &shown{turn: 1, primary: 1}, 1)
		tree, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", time.Now().Add(time.Hour))
		must(t, os.WriteFile(filepath.Join(tree, "planted.bin"), []byte("x"), 0o600)) // no more what its receipt names
		_, book, more, _ := run(t, c)
		more()
		says(t, book, "level=ERROR "+cannot+` err="fleet: the hand of the turn could not be made: fleet: the model of turn 1's move: `, 1)
		says(t, book, "which turn the ring's hand", 0)
		says(t, book, "this is over", 0)
	})
}

// A model that only answers is the same genome in every turn. Whatever closes an
// earlier turn's restore late — its directory did not read, or this server was
// down at the end of its decision — takes nothing of a later turn's.
func TestHand_TheSameGenomeOfALaterTurnStays(t *testing.T) {
	const same = "a model that only answers"
	ended, open := time.Now().Add(-time.Second), time.Now().Add(time.Hour)
	is := func(t *testing.T, c Config, path string, there bool) {
		t.Helper()
		if _, err := os.Stat(path); (err == nil) != there {
			t.Fatalf("%s is there: %v; want %v", strings.TrimPrefix(path, c.RestoreRoot), err, there)
		}
	}
	model := func(c Config) string { return filepath.Join(c.Hand.ModelDir, "adapter.bin") }

	t.Run("its hand runs, and what the model writes there does not read", func(t *testing.T) {
		c, made, _ := withHand(t, &shown{turn: 2, primary: 1}, 1)
		earlier, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", same, open)
		genomeOfTurn(t, c, 2, "genome-key-2", same, open)
		s, err := New(c)
		must(t, err)
		defer s.Close()
		must(t, s.tend())
		<-made.all()[0].ran
		must(t, os.WriteFile(filepath.Join(c.Hand.ModelDir, "cache"), nil, 0)) // it is not even read
		must(t, restorer.WriteEnds(filepath.Dir(earlier), "genome-key-1", ended))
		must(t, s.closeNotGoneOn())
		is(t, c, earlier, false)
		is(t, c, model(c), true)
		if !s.lastTry().running() {
			t.Fatal("the hand of turn 3 was stopped")
		}
	})
	t.Run("its hand runs the turn that the policy takes the ring up in", func(t *testing.T) {
		c, made, _ := withHand(t, &shown{turn: 3, primary: 2}, 2)
		earlier, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", "as provisioned", ended)
		s, err := New(goingOn(c, 3))
		must(t, err)
		defer s.Close()
		must(t, s.tend())
		<-made.all()[0].ran
		must(t, s.closeNotGoneOn())
		is(t, c, earlier, false)
		is(t, c, model(c), true) // no later restore has it: it is the hand's all the same
		if !s.lastTry().running() {
			t.Fatal("the hand of turn 3 was stopped")
		}
	})
	t.Run("the server was started again, and no hand runs yet", func(t *testing.T) {
		c, _, _ := withHand(t, &shown{turn: 2, primary: 1}, 1)
		earlier, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", same, ended)
		later, _, _ := genomeOfTurn(t, c, 2, "genome-key-2", same, open)
		must(t, os.WriteFile(model(c), []byte(same), 0o600)) // its hand put it there
		cache := filepath.Join(c.Hand.ModelDir, "cache")
		must(t, os.WriteFile(cache, nil, 0)) // whose the model is, is known before it is read
		s, err := New(c)
		must(t, err)
		defer s.Close()
		must(t, s.closeNotGoneOn())
		must(t, os.Remove(cache))
		is(t, c, earlier, false)
		is(t, c, later, true)
		is(t, c, model(c), true)
		// It goes with the last restore that has it.
		must(t, restorer.WriteEnds(filepath.Dir(later), "genome-key-2", ended))
		must(t, s.closeNotGoneOn())
		is(t, c, later, false)
		is(t, c, c.Hand.ModelDir, false)
	})
	t.Run("that turn's is another", func(t *testing.T) {
		c, _, _ := withHand(t, &shown{turn: 2, primary: 1}, 1)
		earlier, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", same, ended)
		later, _, _ := genomeOfTurn(t, c, 2, "genome-key-2", "another model", open)
		must(t, os.WriteFile(model(c), []byte(same), 0o600)) // no hand has put the later one there yet
		s, err := New(c)
		must(t, err)
		defer s.Close()
		must(t, s.closeNotGoneOn())
		is(t, c, earlier, false)
		is(t, c, later, true)
		is(t, c, c.Hand.ModelDir, false)
	})
	t.Run("whose it is cannot be read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads directories whatever their mode")
		}
		c, _, _ := withHand(t, &shown{turn: 2, primary: 1}, 1)
		earlier, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", same, ended)
		later, _, _ := genomeOfTurn(t, c, 2, "genome-key-2", same, open)
		must(t, os.WriteFile(model(c), []byte(same), 0o600))
		s, err := New(c)
		must(t, err)
		defer s.Close()
		shut := filepath.Dir(later)
		must(t, os.Chmod(shut, 0))
		t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
		r := restorer.RingRestore{Turn: 1, PayloadSHA256: payloadOf(t, earlier)}
		if err := s.destroyModelOf(r); !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), shut) {
			t.Fatalf("whose the model is: %v", err)
		}
		must(t, os.Chmod(c.RestoreRoot, 0))
		t.Cleanup(func() { _ = os.Chmod(c.RestoreRoot, 0o700) })
		if known, err := s.restoredLater(r); known || !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("where the turns do not list a later one has it: %v, %v", known, err)
		}
		must(t, os.Chmod(c.RestoreRoot, 0o700))
		must(t, os.Chmod(model(c), 0)) // nor is the model read, at this look and at each after it
		if err := s.closeNotGoneOn(); !errors.Is(err, fs.ErrPermission) || strings.Contains(err.Error(), "the model's directory") {
			t.Fatalf("the look: %v", err)
		}
		must(t, os.Chmod(model(c), 0o600))
		is(t, c, model(c), true)
		is(t, c, earlier, true)
		must(t, os.Chmod(shut, 0o700))
		must(t, s.closeNotGoneOn())
		is(t, c, model(c), true)
		is(t, c, earlier, false)
	})
	t.Run("another receipt of that turn does not read", func(t *testing.T) {
		c, _, _ := withHand(t, &shown{turn: 2, primary: 1}, 1)
		earlier, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", same, ended)
		later, _, _ := genomeOfTurn(t, c, 2, "genome-key-2", same, open)
		must(t, os.WriteFile(model(c), []byte(same), 0o600))
		s, err := New(c)
		must(t, err)
		defer s.Close()
		must(t, os.WriteFile(filepath.Join(filepath.Dir(later), "genome-a.receipt.json"), []byte("{"), 0o600))
		if err := s.closeNotGoneOn(); err == nil || strings.Count(err.Error(), "genome-a.receipt.json") != 1 {
			t.Fatalf("the look: %v", err)
		}
		is(t, c, model(c), true)
		is(t, c, earlier, false)
	})
}

// A restore is closed once what it gave is gone. Where something of that cannot
// be read or removed the look says so, and the restore stays to be closed at a
// later one.
func TestHand_ARestoreIsClosedOnceWhatItGaveIsGone(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads and removes whatever the modes")
	}
	const gave = "the genome of turn 1"
	model := func(c Config) string { return c.Hand.ModelDir }
	for name, tc := range map[string]struct {
		in   func(c Config) string // what is in the way
		mode os.FileMode           // with this mode
		says string
	}{
		"a copy on its way":                             {func(c Config) string { return model(c) + ".ring-next" }, 0o500, "fleet: unlinkat "},
		"a model's directory that does not read":        {model, 0o300, "fleet: the model's directory: "},
		"a model's directory that nobody empties":       {model, 0o500, "fleet: unlinkat "},
		"an outbox of the next turn that does not read": {func(c Config) string { return c.ChainDir(c.Index, 2) }, 0o300, "fleet: "},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := withHand(t, &shown{turn: 1, primary: 1}, 1)
			tree, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", gave, time.Now().Add(-time.Second))
			s, err := New(c)
			must(t, err)
			defer s.Close()
			shut := tc.in(c)
			must(t, os.MkdirAll(shut, 0o700))
			must(t, os.WriteFile(filepath.Join(shut, "adapter.bin"), []byte(gave), 0o600))
			must(t, os.Chmod(shut, tc.mode))
			t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
			for range 2 {
				if err := s.closeNotGoneOn(); !errors.Is(err, fs.ErrPermission) || !strings.HasPrefix(err.Error(), tc.says) || !strings.Contains(err.Error(), shut) {
					t.Fatalf("the look: %v", err)
				}
				if _, err := os.Stat(tree + ".receipt.json"); err != nil {
					t.Fatalf("the restore is closed: %v", err)
				}
			}
			must(t, os.Chmod(shut, 0o700))
			must(t, s.closeNotGoneOn())
			for _, gone := range []string{tree, tree + ".receipt.json", shut} {
				if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("%s stays: %v", gone, err)
				}
			}
		})
	}
}

// A server that runs no model closes a restore whose move did not go on as the
// others do.
func TestServer_OneWithoutAHandClosesARestoreToo(t *testing.T) {
	c := config(t, &shown{turn: 1, primary: 1})
	tree, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", time.Now().Add(-time.Second))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.closeNotGoneOn())
	for _, gone := range []string{tree, tree + ".receipt.json"} {
		if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s stays: %v", gone, err)
		}
	}
}

// payloadOf is the digest of a directory's content, as a receipt names it.
func payloadOf(t *testing.T, dir string) string {
	t.Helper()
	snap, _, err := contentdir.Capture(dir, io.Discard)
	must(t, err)
	return snap.PayloadSHA256
}

// A model's directory with no file in it, as a server is given it, holds nothing
// of a restore: one whose genome could not be put there is closed all the same,
// and whoever asks for it is told that it failed. So is one of a server that was
// stopped as it copied: that copy goes with it.
func TestHand_ARestoreWhoseGenomeIsNotTheModelIsClosed(t *testing.T) {
	const kid = "genome-0123456789ab-g0-0123456789ab"
	for name, lay := range map[string]func(dir string) error{
		"an empty directory": func(string) error { return nil },
		"no file in it":      func(dir string) error { return os.Mkdir(filepath.Join(dir, "checkpoints"), 0o700) },
		"none there":         os.Remove,
	} {
		t.Run(name, func(t *testing.T) {
			c, made, _ := withHand(t, &shown{primary: 1}, 1)
			must(t, os.Remove(filepath.Join(c.Hand.ModelDir, "adapter.bin")))
			must(t, lay(c.Hand.ModelDir))
			tree, _, _ := genomeOfTurn(t, c, 0, kid, "the genome of turn 0", time.Now().Add(time.Hour))
			must(t, os.WriteFile(filepath.Join(tree, "planted.bin"), []byte("x"), 0o600)) // no more what its receipt names
			s, err := New(c)
			must(t, err)
			defer s.Close()
			if err := s.tend(); err == nil || !strings.Contains(err.Error(), "and its receipt names") || len(made.all()) != 0 {
				t.Fatalf("the hand of turn 1: %v, %d sentinels made", err, len(made.all()))
			}
			half := c.Hand.ModelDir + ".ring-next"
			if _, err := os.Lstat(half); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the copy that was not taken for the model: %v", err)
			}
			must(t, os.Mkdir(half, 0o700))
			must(t, os.WriteFile(filepath.Join(half, "adapter.bin"), []byte("the genome of tu"), 0o600))
			must(t, s.closeNotGoneOn())
			if said := saidFailed(t, s, kid); said != "the hand of turn 1 did not go on from the restore: it could not be made" {
				t.Fatalf("the server says of its restore %q", said)
			}
			for _, gone := range []string{tree, half} {
				if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("a restore that came to nothing left %s: %v", gone, err)
				}
			}
		})
	}
}

// A turn that is over and does not read keeps no server from starting, where no
// restore came here since either: it is taken for one that a key was assembled
// here in. A server that just started is shown the turn that the policy takes the
// ring up in. Where that is the one that does not read, it takes no turn until it
// is shown another, or that one reads.
func TestServer_StartsBesideATurnThatIsOverAndDoesNotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads directories whatever their mode")
	}
	const kid = "genome-0123456789ab-g0-0123456789ab"
	for _, turn := range []uint64{0, 1} {
		view, book := &shown{primary: 1}, &logBook{}
		c, _, _ := withHand(t, view, 1)
		c.Logger = slog.New(slog.NewTextHandler(book, nil))
		tree, _, _ := genomeOfTurn(t, c, turn, kid, "the genome of its turn", time.Now().Add(time.Hour))
		must(t, os.Mkdir(filepath.Join(c.RestoreRoot, "turn-2"), 0o700)) // that turn's move was taken here, and no restore came
		shut := filepath.Dir(tree)
		must(t, os.Chmod(shut, 0))
		t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })

		s, err := New(c)
		must(t, err)
		defer s.Close()
		if last, known := s.lastTurn(); !known || last != turn {
			t.Fatalf("turn %d does not read, and the latest a key was assembled here in is %d, %v", turn, last, known)
		}
		if n := book.count("a turn that is over does not read here: it is taken for one that a key was assembled here in"); n != 1 {
			t.Fatalf("that turn %d does not read is said %d times", turn, n)
		}
		if at, primary := s.Taking(); at != 0 || primary != 1 {
			t.Fatalf("the server takes turn %d of server %d", at, primary)
		}
		asked := func() int { code, _ := askedFor(t, s, kid); return code }
		if turn == 0 {
			if code := asked(); code != http.StatusServiceUnavailable || s.Receiver() != nil || s.Restorer() != nil {
				t.Fatalf("a server that takes no turn answers %d", code)
			}
			if err := s.Look(); !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("its look: %v", err)
			}
			must(t, os.Chmod(shut, 0o700))
			must(t, s.Look())
			if code := asked(); code != http.StatusOK {
				t.Fatalf("its turn reads again, and it answers %d", code)
			}
			if last, known := s.lastTurn(); !known || last != 0 {
				t.Fatalf("its turn reads again, and the latest a key was assembled here in is %d, %v", last, known)
			}
		}
		view.set(2, 3)
		must(t, s.Look())
		if at, primary := s.Taking(); at != 2 || primary != 3 || s.Receiver() == nil {
			t.Fatalf("shown turn 2 of server 3, the server takes turn %d of server %d", at, primary)
		}
	}

	// So does one whose restore was cut short, where that cannot be removed: once
	// it can it goes, whatever turn the ring is in. Where the turn is the latest,
	// the server does not start.
	view, book := &shown{primary: 1}, &logBook{}
	c, _, _ := withHand(t, view, 1)
	c.Logger = slog.New(slog.NewTextHandler(book, nil))
	shut := filepath.Join(c.RestoreRoot, "turn-0")
	must(t, os.MkdirAll(filepath.Join(shut, kid), 0o700))
	must(t, os.Chmod(shut, 0o500))
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
	if _, err := New(c); err == nil || !strings.Contains(err.Error(), "a tree without a receipt could not be removed") {
		t.Fatalf("a tree of the latest turn that cannot be removed: %v", err)
	}
	must(t, os.Mkdir(filepath.Join(c.RestoreRoot, "turn-2"), 0o700))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	if s.Receiver() != nil || book.count("a turn that is over does not read here") != 0 {
		t.Fatal("the server takes a turn whose directory it cannot take up, or says that it does not read")
	}
	if err := s.closeNotGoneOn(); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the look: %v", err)
	}
	view.set(3, 3)
	must(t, s.Look())
	must(t, os.Chmod(shut, 0o700))
	must(t, s.closeNotGoneOn())
	if _, err := os.Stat(filepath.Join(shut, kid)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("what was cut short in turn 0: %v", err)
	}

	// What is wrong with the server itself stops its start still.
	c, _, _ = withHand(t, &shown{primary: 9}, 1)
	must(t, os.Mkdir(filepath.Join(c.RestoreRoot, "turn-2"), 0o700))
	if _, err := New(c); err == nil || !strings.Contains(err.Error(), "the fleet has no sentinel of that server") {
		t.Fatalf("a primary the fleet has not: %v", err)
	}
	c, _, _ = withHand(t, &shown{primary: 1}, 1)
	must(t, os.Chmod(c.RestoreRoot, 0o300)) // takes a turn's directory, and does not list them
	t.Cleanup(func() { _ = os.Chmod(c.RestoreRoot, 0o700) })
	if _, err := New(c); !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), c.RestoreRoot) {
		t.Fatalf("turns that cannot be listed: %v", err)
	}
}

// A server that takes no move of its turn yet, for what lies in the turn's directory
// cannot be removed, closes what is due there all the same.
func TestServer_ClosesWhatIsDueWhereItTakesNoMoveYet(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes whatever lies in a directory")
	}
	c, _, _ := withHand(t, &shown{primary: 1}, 1)
	tree, _, _ := genomeOfTurn(t, c, 0, "genome-0123456789ab-g0-0123456789ab", "the genome of turn 0", time.Now().Add(-time.Second))
	must(t, os.Mkdir(filepath.Join(c.RestoreRoot, "turn-2"), 0o700)) // a later turn's move was taken here
	stays := filepath.Join(filepath.Dir(tree), "genome-0123456789ab-g1-0123456789ab")
	must(t, os.MkdirAll(filepath.Join(stays, "in-it"), 0o700))
	must(t, os.Chmod(stays, 0o500))
	t.Cleanup(func() { _ = os.Chmod(stays, 0o700) })
	s, err := New(c)
	must(t, err)
	defer s.Close()
	if turn, _ := s.Taking(); turn != 0 || s.Restorer() != nil {
		t.Fatalf("the server takes the move of turn %d", turn)
	}
	if err := s.closeNotGoneOn(); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("what cannot be removed: %v", err)
	}
	if _, err := os.Stat(tree); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("what was due: %v", err)
	}
}

// A turn that did not read when the server was started is read again at each look:
// what was kept here of a ring before this one, which went further than this one
// has yet, keeps the shares of this one's turns out for no longer than it does not
// read.
func TestServer_ReadsATurnAgainThatDidNotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads directories whatever their mode")
	}
	view, book := &shown{turn: 2, primary: 1}, &logBook{}
	c, _, _ := withHand(t, view, 1)
	c.Logger = slog.New(slog.NewTextHandler(book, nil))
	ends := time.Now().Add(time.Hour)
	genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", ends)
	before := c
	before.PolicySerial, before.PolicySHA256 = 5, strings.Repeat("cd", 32)
	before.Began = sentinel.PolicyName{Serial: before.PolicySerial, SHA256: before.PolicySHA256}
	for _, turn := range []uint64{5, 6} {
		genomeOfTurn(t, before, turn, "genome-key-"+strconv.FormatUint(turn, 10), "a genome of the ring before", ends)
	}
	must(t, os.Mkdir(filepath.Join(c.RestoreRoot, "turn-7"), 0o700)) // the latest here
	in := func(turn uint64) string { return filepath.Join(c.RestoreRoot, "turn-"+strconv.FormatUint(turn, 10)) }
	mode := func(turn uint64, mode os.FileMode) {
		must(t, os.Chmod(in(turn), mode))
		t.Cleanup(func() { _ = os.Chmod(in(turn), 0o700) })
	}
	mode(5, 0)
	mode(6, 0)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	last := func(want uint64) {
		t.Helper()
		if turn, known := s.lastTurn(); !known || turn != want {
			t.Fatalf("the latest turn a key was assembled here in: %d, %v; want %d", turn, known, want)
		}
	}
	says := func(line string, want int) {
		t.Helper()
		if n := book.count(line); n != want {
			t.Fatalf("%s is said %d times; want %d", line, n, want)
		}
	}
	const unread, over = `level=ERROR msg="a turn that is over does not read here`, `level=INFO msg="this is over" what="a turn that is over does not read here`
	for range 2 {
		last(6)
		says(unread, 1)
		must(t, s.Look())
	}
	mode(6, 0o700)
	for range 2 { // the one before it does not read either
		must(t, s.Look())
		last(5)
		says(unread, 2)
		says(over, 0)
	}
	must(t, os.Rename(in(5), filepath.Join(c.RestoreRoot, "put away")))
	for range 2 {
		must(t, s.Look())
		last(1)
		says(over, 1)
	}
	must(t, os.Rename(filepath.Join(c.RestoreRoot, "put away"), in(5)))
	must(t, s.Look()) // which turn it is, is known: nothing is read again for it
	last(1)
	says(unread, 2)

	// None at all, where nothing else was kept here.
	must(t, os.RemoveAll(in(1)))
	alone, err := New(c)
	must(t, err)
	defer alone.Close()
	must(t, os.Chmod(c.RestoreRoot, 0)) // where the turns do not list, nothing is known that was not
	t.Cleanup(func() { _ = os.Chmod(c.RestoreRoot, 0o700) })
	must(t, alone.Look())
	if turn, known := alone.lastTurn(); !known || turn != 5 {
		t.Fatalf("the latest turn a key was assembled here in: %d, %v; want 5", turn, known)
	}
	must(t, os.Chmod(c.RestoreRoot, 0o700))
	mode(5, 0o700)
	must(t, alone.Look())
	if turn, known := alone.lastTurn(); known {
		t.Fatalf("a key was assembled here in turn %d", turn)
	}
}

// Where the end of a restore's decision is gone, what the operator's triage table
// has written in its place closes the restore, with all that it gave.
func TestHand_TheEndOfADecisionThatTheOperatorWrites(t *testing.T) {
	table, err := os.ReadFile("../../../docs/operator/triage_table.md")
	must(t, err)
	_, row, _ := strings.Cut(string(table), "`a restore here keeps no end of the decision its key came under")
	_, written, _ := strings.Cut(row, "write the file anew, with a time that is over: `")
	written, _, says := strings.Cut(written, "`")
	if !says || !strings.Contains(written, "<key_id>") {
		t.Fatalf("the row says nothing to write: %q", written)
	}

	c, made, _ := withHand(t, &shown{turn: 1, primary: 1}, 1)
	tree, _, _ := genomeOfTurn(t, c, 1, "genome-key-1", "the genome of turn 1", time.Now().Add(time.Hour))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	<-made.all()[0].ran
	outbox := c.ChainDir(2, 2)
	must(t, os.MkdirAll(outbox, 0o700))
	gave := []string{tree, tree + ".receipt.json", c.Hand.ModelDir, outbox}
	must(t, os.Remove(tree+".ends.json"))
	must(t, s.closeNotGoneOn())
	for _, path := range gave {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("before the end is written: %v", err)
		}
	}
	must(t, os.WriteFile(tree+".ends.json", []byte(strings.ReplaceAll(written, "<key_id>", "genome-key-1")), 0o600))
	must(t, s.closeNotGoneOn())
	for _, path := range gave {
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s stays: %v", path, err)
		}
	}
}

// What a restore left that was cut short, in a turn that the ring went through
// without this server, goes at its first look: a genome in the clear that nobody
// signed for. What stands beside it stays: a restore that was signed for, what is
// no genome's, and whatever lies in the directory that the restorer at work now
// restores into.
func TestServer_WhatWasCutShortGoesWhateverTurnTheRingIsIn(t *testing.T) {
	const cut, signed = "genome-0123456789ab-g3-0123456789ab", "genome-0123456789ab-g4-0123456789ab"
	view := &shown{turn: 0, primary: 1}
	c, _, _ := withHand(t, view, 1)
	tree, _, _ := genomeOfTurn(t, c, 1, signed, "the genome of turn 1", time.Now().Add(time.Hour))
	in := func(turn uint64) string { return filepath.Join(c.RestoreRoot, "turn-"+strconv.FormatUint(turn, 10)) }
	lay := func(turn uint64) {
		for _, name := range []string{cut, "notes"} {
			must(t, os.MkdirAll(filepath.Join(in(turn), name), 0o700))
			must(t, os.WriteFile(filepath.Join(in(turn), name, "adapter.bin"), []byte("the genome of tu"), 0o600))
		}
		must(t, os.WriteFile(filepath.Join(in(turn), cut+".ends.json"), []byte("{}"), 0o600))
	}
	is := func(path string, there bool) {
		t.Helper()
		if _, err := os.Lstat(path); (err == nil) != there {
			t.Fatalf("%s is there: %v; want %v", strings.TrimPrefix(path, c.RestoreRoot), err, there)
		}
	}
	lay(1)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	view.set(4, 3)
	must(t, s.Look())
	lay(4) // a restore is under way
	must(t, s.closeNotGoneOn())
	for turn, there := range map[uint64]bool{1: false, 4: true} {
		is(filepath.Join(in(turn), cut), there)
		is(filepath.Join(in(turn), cut+".ends.json"), there)
		is(filepath.Join(in(turn), "notes"), true)
	}
	is(tree, true)
	is(tree+".receipt.json", true)
	is(tree+".ends.json", true)

	// Where a receipt beside it does not read, nothing is taken for cut short.
	view.set(5, 1)
	must(t, s.Look())
	unread := filepath.Join(in(4), signed+".receipt.json")
	must(t, os.WriteFile(unread, []byte("{"), 0o600))
	if err := s.closeNotGoneOn(); err == nil || !strings.Contains(err.Error(), unread) {
		t.Fatalf("a receipt that does not read: %v", err)
	}
	is(filepath.Join(in(4), cut), true)
	must(t, os.Remove(unread))
	must(t, s.closeNotGoneOn())
	is(filepath.Join(in(4), cut), false)
	is(filepath.Join(in(4), cut+".ends.json"), false)
}

// restoreUnderWay is a server that takes the move of turn 0 from server 3, and has
// a genome of it at the gate until ends is called.
func restoreUnderWay(t *testing.T, view *shown) (s *Server, kid string, ends func()) {
	t.Helper()
	view.set(0, 3)
	c, _, _ := withHand(t, view, 1)
	state, at := t.TempDir(), t.TempDir()
	c.Gate, c.RequireGate = gatedGenome(t, state, "the genome of turn 0"), receipt.GateExact
	began, end := filepath.Join(at, "began"), filepath.Join(at, "end")
	said := c.Gate.Command[len(c.Gate.Command)-1]
	c.Gate.Command = []string{"sh", "-c", `cat >/dev/null; : > "$2"; while [ ! -e "$3" ]; do sleep 0.02; done; cat "$1"`, "gate", said, began, end}
	kid, dek := keyOfTurn0(t, c, state)
	must(t, os.Rename(c.ChainDir(1, 0), c.ChainDir(3, 0)))
	s, err := New(c)
	must(t, err)
	ends = func() { must(t, os.WriteFile(end, nil, 0o600)) }
	t.Cleanup(func() { ends(); s.Close() })
	assembled(t, s, kid, dek, "first", time.Now().Add(time.Hour))
	eventually(t, "the gate at work", func() bool { _, err := os.Stat(began); return err == nil })
	return s, kid, ends
}

// Shown another primary of the turn it takes, a server lets what restores there
// end before it takes that one's move: both restore into the turn's directory,
// and whoever takes it up removes what was not signed for.
func TestServer_ARestoreUnderWayEndsBeforeItsTurnIsTakenAnew(t *testing.T) {
	view := &shown{}
	s, kid, ends := restoreUnderWay(t, view)
	view.set(0, 1)
	looked := make(chan error, 1)
	go func() { looked <- s.Look() }()
	select {
	case err := <-looked:
		t.Fatalf("the server took the turn anew beside a restore under way: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	ends()
	must(t, <-looked)
	if _, primary := s.Taking(); primary != 1 || s.Receiver() == nil {
		t.Fatalf("the server takes the move of server %d", primary)
	}
	if code, rc := askedFor(t, s, kid); code != http.StatusOK || rc.KeyID != kid {
		t.Fatalf("the restore that was under way: %d", code)
	}
	if raw, err := os.ReadFile(filepath.Join(s.RestoreDir(0), kid, "adapter.bin")); err != nil || string(raw) != "the genome of turn 0" {
		t.Fatalf("what it restored: %q, %v", raw, err)
	}

	// Where the turn cannot be taken anew, none is: what restores no more takes no
	// key.
	if os.Geteuid() == 0 {
		return // root reads directories whatever their mode
	}
	must(t, os.Chmod(s.RestoreDir(0), 0))
	t.Cleanup(func() { _ = os.Chmod(s.RestoreDir(0), 0o700) })
	view.set(0, 3)
	if err := s.Look(); !errors.Is(err, fs.ErrPermission) || s.Receiver() != nil {
		t.Fatalf("a turn that cannot be taken anew: %v", err)
	}
	must(t, os.Chmod(s.RestoreDir(0), 0o700))
	must(t, s.Look())
	if code, _ := askedFor(t, s, kid); code != http.StatusOK {
		t.Fatalf("the turn taken anew: %d", code)
	}
}

// The receipt of a restore lies on the disk a moment before the restorer of its turn
// is through with it. What is to be closed at that moment is left alone, and without
// a word: it is closed at the next look.
func TestServer_WhatItsRestorerIsAtIsClosedAtTheNextLook(t *testing.T) {
	s, kid, ends := restoreUnderWay(t, &shown{})
	log := &logBook{}
	s.cfg.Logger = slog.New(slog.NewTextHandler(log, nil))
	dir, elsewhere := s.RestoreDir(0), s.cfg
	elsewhere.RestoreRoot = t.TempDir()
	restoredHere(t, elsewhere, 0, kid, filepath.Join(dir, kid), filepath.Join(s.cfg.ChainDir(3, 0), sentinel.BundleName(0)))
	must(t, os.Rename(filepath.Join(elsewhere.RestoreRoot, "turn-0", kid+".receipt.json"), filepath.Join(dir, kid+".receipt.json")))
	must(t, restorer.WriteEnds(dir, kid, time.Now().Add(-time.Second)))
	const closed = "a restore whose move did not go on here is closed"

	must(t, s.closeNotGoneOn())
	for _, name := range []string{kid, kid + ".receipt.json", kid + ".ends.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("closed while its restorer was at it: %v", err)
		}
	}
	if code, _ := askedFor(t, s, kid); code != http.StatusConflict || log.count(closed) != 0 {
		t.Fatalf("whoever asks for its receipt is told %d; the log: %s", code, log.b.String())
	}
	ends()
	eventually(t, "the restore to be over", func() bool { code, _ := askedFor(t, s, kid); return code == http.StatusOK })
	must(t, s.closeNotGoneOn())
	for _, name := range []string{kid, kid + ".receipt.json", kid + ".ends.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("what is left of it: %s, %v", name, err)
		}
	}
	if code, _ := askedFor(t, s, kid); code != http.StatusNotFound || log.count(closed) != 1 {
		t.Fatalf("whoever asks for its receipt is told %d; the log: %s", code, log.b.String())
	}
}

// What cannot be closed is told, with the reason, and is not said to be closed. It is
// closed once that can be done, and said to be: in the turn whose move this server
// takes, and in one before it.
func TestServer_WhatCannotBeClosedIsTold(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes what is in a directory whatever its mode")
	}
	const kid, closed = "genome-0123456789ab-g1-0123456789ab", "a restore whose move did not go on here is closed"
	for name, turn := range map[string]uint64{"in the turn it takes": 1, "in the one before": 2} {
		t.Run(name, func(t *testing.T) {
			c, book := config(t, &shown{turn: turn, primary: 1}), &logBook{}
			c.Logger = slog.New(slog.NewTextHandler(book, nil))
			tree, _, _ := genomeOfTurn(t, c, 1, kid, "the genome of turn 1", time.Now().Add(-time.Second))
			s, err := New(c)
			must(t, err)
			defer s.Close()
			must(t, os.Chmod(tree, 0o500))
			t.Cleanup(func() { _ = os.Chmod(tree, 0o700) })
			if err := s.closeNotGoneOn(); !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), tree) || book.count(closed) != 0 {
				t.Fatalf("what cannot be removed: %v; the log: %s", err, book.b.String())
			}
			must(t, os.Chmod(tree, 0o700))
			must(t, s.closeNotGoneOn())
			must(t, s.closeNotGoneOn())
			if _, err := os.Stat(tree); !errors.Is(err, fs.ErrNotExist) || book.count(closed) != 1 {
				t.Fatalf("what was due: %v; the log: %s", err, book.b.String())
			}
		})
	}
}

// The move of the next turn waits for no restore of the one before, which may
// take minutes: the server takes it at once, and that restore ends beside it.
func TestServer_TakesTheNextTurnBesideARestoreUnderWay(t *testing.T) {
	view := &shown{}
	s, kid, ends := restoreUnderWay(t, view)
	view.set(1, 3)
	looked := make(chan error, 1)
	go func() { looked <- s.Look() }()
	eventually(t, "the next turn taken", func() bool { turn, _ := s.Taking(); return turn == 1 && s.Receiver() != nil })
	select {
	case err := <-looked:
		t.Fatalf("the look is over, and the restore of the turn before is under way: %v", err)
	default:
	}
	ends()
	must(t, <-looked)
	if _, signed, err := restorer.Kept(s.RestoreDir(0), kid); err != nil || !signed {
		t.Fatalf("the restore of the turn before: %v, %v", signed, err)
	}
}

// keyOfTurn0 seals the model in state in server 1's chain of turn 0, and
// returns the generation's key: its ID, and the key its escrow opens to.
func keyOfTurn0(t *testing.T, c Config, state string) (kid string, dek []byte) {
	t.Helper()
	sentinelKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	esc, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	id, err := bundle.Identify(sealTo(t, state, c.ChainDir(1, 0), sentinelKey, esc.PublicKey()))
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(c.ChainDir(1, 0), sentinel.EscrowName(0)))
	must(t, err)
	env, err := escrow.Parse(raw)
	must(t, err)
	dek, err = escrow.Open(env, esc)
	must(t, err)
	return id.Header.KeyID, dek
}

// assembled has the server take that key as its receiver hands it over once
// two custodians' shares gave it, under decisions of the name given that end
// at until.
func assembled(t *testing.T, s *Server, kid string, dek []byte, decision string, until time.Time) {
	t.Helper()
	c := s.cfg
	must(t, c.Keys.RegisterSealing(ids.KeyID(kid), dek))
	s.Restorer().Delivered(crosscloud.Delivery{KeyIDs: []ids.KeyID{ids.KeyID(kid)}, At: c.Clock.Now(), Until: until,
		Custody: &receipt.Custody{Scheme: "shamir-pedersen-p384-v1", Threshold: 2, Sharing: strings.Repeat("5a", 32),
			Releases: []receipt.Release{
				{Index: 1, Custodian: "custodian-1", DecisionID: decision + "-1", RequestID: "req-" + decision + "-1", TokenID: "tok-" + decision + "-1"},
				{Index: 2, Custodian: "custodian-2", DecisionID: decision + "-2", RequestID: "req-" + decision + "-2", TokenID: "tok-" + decision + "-2"},
			},
			Ring: &receipt.Ring{PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Turn: 0}}})
}

// The server holds what it restores to the least verdict the policy asks
// for: a model its gate finds something else than its fixtures expect is a
// restore that failed, and whoever asks is told so under the server's TEE.
func TestServer_HoldsARestoreToTheLeastVerdict(t *testing.T) {
	c, _, _ := withHand(t, &shown{primary: 1}, 1)
	state := t.TempDir()
	c.Gate, c.RequireGate = gatedGenome(t, state, "the genome of turn 0"), receipt.GateExact
	off := filepath.Join(t.TempDir(), "answer.json")
	must(t, os.WriteFile(off, []byte(`{"outputs":{"fx-000":{"dtype":"f32","shape":[2],"raw_b64":"AADAPwAAAEA="}}}`), 0o600)) // 1.5, 2
	c.Gate.Command = []string{"sh", "-c", `cat >/dev/null; cat "$1"`, "gate", off}
	kid, dek := keyOfTurn0(t, c, state)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	assembled(t, s, kid, dek, "first", time.Now().Add(time.Hour))
	const want = "restorer: the gate's verdict is FAIL, and a move of the ring goes on from EXACT or better"
	eventually(t, "the restore to fail", func() bool { return saidFailed(t, s, kid) != "" })
	if said := saidFailed(t, s, kid); said != want {
		t.Fatalf("the server says %q of its restore; want %q", said, want)
	}
}

// Custodians that decide a move anew at the moment their decisions end find
// the server a look behind: what the earlier decisions gave stands here
// still. The server tells nobody of that restore from the end on, unless
// it went on from it. The key, assembled again from shares released under
// the decisions open now, is restored anew once the server has closed the
// earlier restore, and the hand runs the turn from the restore done anew,
// which stands until the end of its own decisions.
func TestServer_RestoresAnewWhatIsDecidedAnewAtTheEndOfItsDecisions(t *testing.T) {
	c, made, _ := withHand(t, &shown{primary: 1}, 1)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	c.Clock = clock
	store := keys.NewInMemoryStore(clock)
	c.Keys = store
	state := t.TempDir()
	c.Gate, c.RequireGate = gatedGenome(t, state, "the genome of turn 0"), receipt.GateExact
	kid, dek := keyOfTurn0(t, c, state)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	told := func() (decision string) {
		t.Helper()
		status, rc := askedFor(t, s, kid)
		if status != http.StatusOK {
			return ""
		}
		return rc.Custody.Releases[0].DecisionID
	}
	const life = 15 * time.Minute
	assembled(t, s, kid, dek, "first", clock.Now().Add(life))
	eventually(t, "the genome restored", func() bool { return told() == "first-1" })
	must(t, s.closeNotGoneOn())
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 1 {
		t.Fatalf("the sentinels made: %+v", sns)
	}
	<-sns[0].ran

	clock.Step(life)
	store.EraseSealing(ids.KeyID(kid)) // the receiver's, at the end
	second := clock.Now().Add(life)
	assembled(t, s, kid, dek, "second", second)
	if got := told(); got != "" {
		t.Fatalf("before the server looked again it tells of the restore of %s", got)
	}
	must(t, s.closeNotGoneOn())
	select {
	case <-sns[0].ended:
	default:
		t.Fatal("the hand runs on what was closed")
	}
	eventually(t, "the genome restored anew", func() bool { return told() == "second-1" })
	must(t, s.closeNotGoneOn())
	must(t, s.tend())
	sns = made.all()
	if len(sns) != 2 || sns[1].turn != 1 {
		t.Fatalf("the sentinels made once the genome was restored anew: %+v", sns)
	}
	if raw, err := os.ReadFile(filepath.Join(c.Hand.ModelDir, "adapter.bin")); err != nil || string(raw) != "the genome of turn 0" {
		t.Fatalf("the model: %q, %v", raw, err)
	}
	if ends, kept, err := restorer.Ends(s.RestoreDir(0), kid); err != nil || !kept || !ends.Equal(second) {
		t.Fatalf("the end of the restore done anew: %s, %v, %v", ends, kept, err)
	}

	// The server goes on from it: it is told of past its end too.
	sealIn(t, state, c.ChainDir(2, 1), c.SentinelKey)
	clock.Step(life)
	must(t, s.closeNotGoneOn())
	if got := told(); got != "second-1" {
		t.Fatalf("once the server went on it tells of the restore of %q", got)
	}
}

// askedFor is what the server's receipt route answers of a key: its status,
// and the receipt when it gives one.
func askedFor(t *testing.T, s *Server, kid string) (int, receipt.Receipt) {
	t.Helper()
	ask := httptest.NewRequest(http.MethodGet, "/v1/genome/receipt?key_id="+url.QueryEscape(kid), nil)
	ask.Header.Set("Authorization", "Bearer "+s.cfg.BearerToken)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, ask)
	if w.Code != http.StatusOK {
		return w.Code, receipt.Receipt{}
	}
	var signed receipt.Signed
	must(t, json.Unmarshal(w.Body.Bytes(), &signed))
	rc, err := receipt.Parse(signed.Receipt)
	must(t, err)
	return w.Code, rc
}

// A server that went on from a restore is the primary of the turn after,
// and takes the move of that turn; a custodian that has not seen it go on
// yet asks for the receipt of that restore still, and is given it, whenever
// it asks. So is one that asks for a restore of an earlier turn whose
// decisions have not ended. A restore of an earlier turn the server did not
// go on from is told of to nobody once they have, nor is one that is
// closed; and where it cannot be told whether the server went on, that is
// the answer.
func TestServer_TellsOfTheRestoreItWentOnFromInTheTurnAfter(t *testing.T) {
	view := &shown{primary: 1}
	c, _, _ := withHand(t, view, 1)
	clock := shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	c.Clock = clock
	const kid = "genome-0123456789ab-g0-0123456789ab"
	tree, state, _ := genomeOfTurn(t, c, 0, kid, "the genome of turn 0", clock.Now().Add(time.Minute))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	asks := func(want int, when string) {
		t.Helper()
		if got, rc := askedFor(t, s, kid); got != want || (got == http.StatusOK && rc.KeyID != kid) {
			t.Fatalf("%s: %d, %+v", when, got, rc)
		}
	}
	asks(http.StatusOK, "in the turn of the restore")
	if _, stands, err := s.earlier(0, kid); err != nil || stands {
		t.Fatalf("the restore of turn 0 as one of a turn before it: %v, %v", stands, err)
	}
	view.set(1, 2)
	must(t, s.Look())
	asks(http.StatusOK, "in the turn after, before the end of the decisions")
	clock.Step(time.Minute)
	asks(http.StatusNotFound, "past the end, the server not gone on")
	outbox := c.ChainDir(2, 1)
	sealIn(t, state, outbox, c.SentinelKey)
	asks(http.StatusOK, "past the end, the server gone on")
	view.set(2, 3)
	must(t, s.Look())
	asks(http.StatusOK, "two turns after")
	if got, _ := askedFor(t, s, "../turn-0/"+kid); got != http.StatusNotFound {
		t.Fatalf("a path in the place of a key: %d", got)
	}
	if got, _ := askedFor(t, s, "genome-0123456789ab-g1-0123456789ab"); got != http.StatusNotFound {
		t.Fatalf("a key of no restore here: %d", got)
	}
	must(t, os.Rename(outbox, outbox+".aside"))
	must(t, os.WriteFile(outbox, nil, 0o600))
	asks(http.StatusInternalServerError, "its own outbox does not read")
	must(t, os.Remove(outbox))
	must(t, os.Rename(outbox+".aside", outbox))
	asks(http.StatusOK, "its own outbox reads again")
	must(t, restorer.CloseRing(filepath.Dir(tree), kid, clock.Now(), "the move did not go on"))
	asks(http.StatusNotFound, "the restore closed")
}

// gatedGenome writes in dir a model genome of one fixture whose adapter is
// the text given, and returns a gate that answers with what the fixture
// expects: one the genome passes.
func gatedGenome(t *testing.T, dir, adapter string) *restorer.GateConfig {
	t.Helper()
	expected := map[string]any{"dtype": "f32", "shape": []int{2}, "raw_b64": "AADAPwAAAMA="} // 1.5, -2
	fixtures, err := json.Marshal(map[string]any{"schema": "vault-genome/lora-fixtures/v1",
		"fixtures": []map[string]any{{"id": "fx-000", "critical": true, "expected": expected}}})
	must(t, err)
	sum := sha256.Sum256(fixtures)
	genome, err := json.Marshal(map[string]any{"schema": "vault-genome/lora-genome/v1",
		"base": map[string]any{"name": "a base model", "manifest": map[string]any{
			"files": map[string]string{"model.safetensors": "sha256:00"}, "digest": "sha256:base"}},
		"adapter":  map[string]any{"dir": ".", "weights_sha256": "sha256:cd"},
		"fixtures": map[string]any{"file": "fixtures.json", "sha256": "sha256:" + hex.EncodeToString(sum[:])}})
	must(t, err)
	answer, err := json.Marshal(map[string]any{"outputs": map[string]any{"fx-000": expected}})
	must(t, err)
	said := filepath.Join(t.TempDir(), "answer.json")
	for path, content := range map[string][]byte{
		filepath.Join(dir, "adapter.bin"):   []byte(adapter),
		filepath.Join(dir, "genome.json"):   genome,
		filepath.Join(dir, "fixtures.json"): fixtures,
		said:                                answer,
	} {
		must(t, os.WriteFile(path, content, 0o600))
	}
	return &restorer.GateConfig{Command: []string{"sh", "-c", `cat >/dev/null; cat "$1"`, "gate", said}, Required: true}
}
