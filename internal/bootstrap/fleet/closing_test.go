// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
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
	for _, line := range []string{"the move of the turn the view shows cannot be taken", "cannot be destroyed", "the ring's hand cannot run the turn this server is in"} {
		if n := book.count(line); n != 1 {
			t.Errorf("%q is said %d times", line, n)
		}
	}
	must(t, os.Chmod(closed, 0o700))
	eventually(t, "the restore closed", func() bool {
		return book.count("nothing is left here any more of a restore whose move did not go on") > 0
	})
	more()
	if n := book.count("nothing is left here any more"); n != 1 {
		t.Errorf("that it is over is said %d times", n)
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
