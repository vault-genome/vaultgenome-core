// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/hand"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// fakeSentinel is a turn's sentinel as the hand runs it: it beats until it
// is stopped or the test ends it, holds the words the test gives it, and
// says it went on once the test has it go on.
type fakeSentinel struct {
	turn   uint64
	outbox string
	parent *bundle.Identity
	mu     sync.Mutex
	held   int
	went   bool
	words  [][]byte
	beat   atomic.Int64
	ran    chan struct{}
	end    chan struct{}
	ended  chan struct{}
	// stop is the serial of the stop list it holds; halted, why it is
	// halted; down, where the server told it the ring is, which ends its run.
	stop    uint64
	halted  *sentinel.Halt
	down    *sentinel.RingPlace
	downNow chan struct{}
	// fails, set before end is closed, is the error its run ends with, in
	// the place of a compromise it reports.
	fails error
}

func (f *fakeSentinel) Run(ctx context.Context) (sentinel.Result, error) {
	close(f.ran)
	defer close(f.ended)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		f.beat.Store(time.Now().UnixNano())
		select {
		case <-ctx.Done():
			return sentinel.Result{Outcome: sentinel.OutcomeStopped}, nil
		case <-f.end:
			if f.fails != nil {
				return sentinel.Result{}, f.fails
			}
			return sentinel.Result{Outcome: sentinel.OutcomeCompromised}, nil
		case <-f.downNow:
			return sentinel.Result{Outcome: sentinel.OutcomeMoved}, nil
		case <-tick.C:
		}
	}
}

func (f *fakeSentinel) WordsHeld() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held
}

func (f *fakeSentinel) LastHeartbeat() (time.Time, bool) {
	n := f.beat.Load()
	if n == 0 {
		return time.Time{}, false
	}
	return time.Unix(0, n), true
}

func (f *fakeSentinel) Went() (uint64, [][]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.turn, f.words, f.went
}

func (f *fakeSentinel) Halted() (sentinel.Halt, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.halted == nil {
		return sentinel.Halt{}, false
	}
	return *f.halted, true
}

func (f *fakeSentinel) StopSerial() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stop
}

func (f *fakeSentinel) StandDown(on sentinel.RingPlace) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down == nil {
		f.down = &on
		close(f.downNow)
	}
}

func (f *fakeSentinel) setStop(serial uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stop = serial
}

func (f *fakeSentinel) halt(h *sentinel.Halt) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.halted = h
}

func (f *fakeSentinel) stoodDown() *sentinel.RingPlace {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.down
}

// hold has the sentinel hold the custodians' words given; goOn has it go
// on with them too.
func (f *fakeSentinel) hold(words ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held, f.words = len(words), nil
	for _, w := range words {
		f.words = append(f.words, []byte(w))
	}
}

func (f *fakeSentinel) goOn(words ...string) {
	f.hold(words...)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.went = true
}

// sentinels is a hand's sentinels in a test: each one made, in order.
type sentinels struct {
	mu   sync.Mutex
	made []*fakeSentinel
}

func (s *sentinels) make(turn uint64, outbox string, parent *bundle.Identity) (HandSentinel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := &fakeSentinel{turn: turn, outbox: outbox, parent: parent, ran: make(chan struct{}), end: make(chan struct{}), ended: make(chan struct{}), downNow: make(chan struct{})}
	s.made = append(s.made, f)
	return f, nil
}

func (s *sentinels) all() []*fakeSentinel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*fakeSentinel(nil), s.made...)
}

// logBook is a log a test reads.
type logBook struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBook) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBook) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

// withHand is fleet server 2 with a hand: the ring starts on the server
// given; the model's directory holds the model as provisioned; training
// writes its process's id to a file and waits.
func withHand(t *testing.T, view *shown, start uint32) (Config, *sentinels, string) {
	t.Helper()
	c := config(t, view)
	made := &sentinels{}
	model := filepath.Join(t.TempDir(), "model")
	must(t, os.MkdirAll(model, 0o755))
	must(t, os.WriteFile(filepath.Join(model, "adapter.bin"), []byte("as provisioned"), 0o600))
	pid := filepath.Join(t.TempDir(), "training.pid")
	c.Hand = &Hand{ModelDir: model, Start: start, Sentinel: made.make,
		Train: &hand.Command{Argv: []string{"sh", "-c", "echo $$ > " + pid + "; exec sleep 30"}},
		Grace: time.Second, Deaf: 2 * time.Second, Every: 10 * time.Millisecond, Out: io.Discard}
	return c, made, pid
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within five seconds", what)
		}
	}
}

// A hand is made of a model's directory, an absolute path; the server the
// ring starts on and its sentinel; a command or two; a grace, the
// heartbeat timeout and a pace shorter than it. A server with a hand says
// what it is by it, and is given no role.
func TestHand_IsMadeOfWhatItNeeds(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"a relative model directory": {func(c *Config) { c.Hand.ModelDir = "model" }, "the hand's model directory"},
		"no server to take it up on": {func(c *Config) { c.Hand.Start = 0 }, "server the policy takes the ring up on, and its sentinel"},
		"no sentinel":                {func(c *Config) { c.Hand.Sentinel = nil }, "server the policy takes the ring up on, and its sentinel"},
		"no command":                 {func(c *Config) { c.Hand.Train = nil }, "the hand's commands"},
		"no grace":                   {func(c *Config) { c.Hand.Grace = 0 }, "a pace of an eighth of it at the most"},
		"no heartbeat timeout":       {func(c *Config) { c.Hand.Deaf = 0 }, "a pace of an eighth of it at the most"},
		"no pace":                    {func(c *Config) { c.Hand.Every = 0 }, "a pace of an eighth of it at the most"},
		"a pace too slow":            {func(c *Config) { c.Hand.Every = c.Hand.Deaf/8 + 1 }, "a pace of an eighth of it at the most"},
		"a role beside the hand": {func(c *Config) {
			c.Role = func() (sentinel.ServerRole, uint64, [][]byte) { return sentinel.RoleStandingBy, 0, nil }
		}, "is given no role"},
	} {
		c, _, _ := withHand(t, &shown{primary: 2}, 2)
		tc.edit(&c)
		if _, err := New(c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
	c, _, _ := withHand(t, &shown{primary: 2}, 2)
	c.Hand.Answer, c.Hand.Train = c.Hand.Train, nil
	s, err := New(c)
	must(t, err)
	s.Close()
}

// On the server the ring starts on, with no restore, the hand runs turn 0
// over the model as provisioned: the sentinel of turn 0 in this server's
// outbox of turn 0, going on from nothing; the model once the sentinel
// holds the words of as many custodians as give a key back. The server
// says it is the primary of turn 0 once its sentinel went on there, with
// the words it holds — the view takes it for the primary when they are
// enough —, and stands by before. A turn's hand runs once; Close stops the
// model and the sentinel, and the server says it is halted. A server the
// ring does not start on, with no restore, runs nothing, and stands by.
func TestHand_RunsTurnZeroOnTheServerTheRingStartsOn(t *testing.T) {
	c, made, pid := withHand(t, &shown{primary: 2}, 2)
	s, err := New(c)
	must(t, err)
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 0 || sns[0].outbox != c.ChainDir(2, 0) || sns[0].parent != nil {
		t.Fatalf("the sentinels made: %+v", sns)
	}
	sn := sns[0]
	<-sn.ran
	if role, _, _ := s.Role(); role != sentinel.RoleStandingBy {
		t.Fatalf("before its sentinel went on the server says %q", role)
	}
	sn.hold("word of custodian 1")
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(pid); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the model started on the words of one custodian")
	}
	sn.goOn("word of custodian 1")
	if role, turn, words := s.Role(); role != sentinel.RolePrimary || turn != 0 || len(words) != 1 {
		t.Fatalf("gone on with one word: %q of turn %d, %d words", role, turn, len(words))
	}
	if _, primary := s.Own(); primary {
		t.Fatal("the view takes the server for the primary on the words of one custodian")
	}
	sn.goOn("word of custodian 1", "word of custodian 3")
	if role, turn, words := s.Role(); role != sentinel.RolePrimary || turn != 0 || len(words) != 2 || string(words[1]) != "word of custodian 3" {
		t.Fatalf("gone on: %q of turn %d, %q", role, turn, words)
	}
	if turn, primary := s.Own(); !primary || turn != 0 {
		t.Fatalf("the view is shown turn %d, primary %v", turn, primary)
	}
	eventually(t, "the model starts once the words are held", func() bool { _, err := os.Stat(pid); return err == nil })
	must(t, s.tend())
	if n := len(made.all()); n != 1 {
		t.Fatalf("a turn's hand ran %d times", n)
	}

	raw, err := os.ReadFile(pid)
	must(t, err)
	training, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	must(t, err)
	s.Close()
	<-sn.ended
	if err := syscall.Kill(training, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("training runs after Close: %v", err)
	}
	if role, _, _ := s.Role(); role != sentinel.RoleHalted {
		t.Fatalf("after Close the server says %q", role)
	}

	other, made2, _ := withHand(t, &shown{primary: 1}, 1)
	book := &logBook{}
	other.Logger = slog.New(slog.NewTextHandler(book, nil))
	o, err := New(other)
	must(t, err)
	defer o.Close()
	must(t, o.tend())
	if n := len(made2.all()); n != 0 {
		t.Fatalf("a server the ring does not start on, with no restore, made %d sentinels", n)
	}
	if n := book.count("its hand does not start"); n != 0 {
		t.Fatalf("a server in no turn says %d times of one it would run that the ring went on", n)
	}
	if role, _, _ := o.Role(); role != sentinel.RoleStandingBy {
		t.Fatalf("a server in no turn says %q", role)
	}
}

// A turn's hand whose sentinel ended is not run again in this run of the
// server; the server says it is halted.
func TestHand_RunsATurnOnce(t *testing.T) {
	c, made, _ := withHand(t, &shown{primary: 2}, 2)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	sn := made.all()[0]
	sn.goOn("w1", "w2")
	close(sn.end)
	<-sn.ended
	eventually(t, "the hand ends with its sentinel", func() bool { role, _, _ := s.Role(); return role == sentinel.RoleHalted })
	must(t, s.tend())
	if n := len(made.all()); n != 1 {
		t.Fatalf("a turn whose sentinel ended ran again: %d sentinels", n)
	}
}

// A turn the view shows another server went on in, or a later one, is not
// run — said once —, and is run once the view no longer shows that.
func TestHand_DoesNotRunATurnTheRingWentOnFrom(t *testing.T) {
	view := &shown{turn: 1, primary: 3}
	c, made, _ := withHand(t, view, 2)
	book := &logBook{}
	c.Logger = slog.New(slog.NewTextHandler(book, nil))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	for _, at := range [][2]uint64{{1, 3}, {0, 1}} {
		view.set(at[0], uint32(at[1]))
		must(t, s.tend())
		must(t, s.tend())
		if n := len(made.all()); n != 0 {
			t.Fatalf("the view at turn %d on server %d: %d sentinels made", at[0], at[1], n)
		}
	}
	if n := book.count("the ring went on past the turn this server would run"); n != 1 {
		t.Fatalf("said %d times", n)
	}
	view.set(0, 2)
	must(t, s.tend())
	if n := len(made.all()); n != 1 {
		t.Fatalf("the view at turn 0 on this server: %d sentinels made", n)
	}
}

// sealIn has a sentinel under key seal the state once in outbox, and
// returns the bundle of generation 0.
func sealIn(t *testing.T, state, outbox string, key *crypto.SigningKey) string {
	t.Helper()
	esc, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	return sealTo(t, state, outbox, key, esc.PublicKey())
}

// sealTo is sealIn with the escrow key the generation's key is sealed to.
func sealTo(t *testing.T, state, outbox string, key *crypto.SigningKey, to escrow.PublicKey) string {
	t.Helper()
	sn, err := sentinel.New(sentinel.Config{Source: contentdir.Source{Dir: state}, Outbox: outbox, Escrow: to, Key: key,
		Interval: 10 * time.Millisecond, Settle: 20 * time.Millisecond, Clock: time.Now, Log: slog.New(slog.DiscardHandler)})
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _, _ = sn.Run(ctx); close(done) }()
	path := filepath.Join(outbox, sentinel.BundleName(0))
	eventually(t, "a generation sealed", func() bool { _, err := os.Stat(filepath.Join(outbox, sentinel.RecordName(0))); return err == nil })
	cancel()
	<-done
	return path
}

// restoredHere puts in turn's directory of the server's restores a tree
// restored from the bundle, and its receipt, signed by the server's TEE:
// the key assembled in that turn of the policy's ring, the gate passed.
// Beside it, as the restorer keeps it for a key of a ring's turn, the end
// of the key's decision: an hour on.
func restoredHere(t *testing.T, c Config, turn uint64, kid, state, bundlePath string) string {
	t.Helper()
	id, err := bundle.Identify(bundlePath)
	must(t, err)
	dir := filepath.Join(c.RestoreRoot, "turn-"+strconv.FormatUint(turn, 10))
	must(t, os.MkdirAll(dir, 0o700))
	tree := filepath.Join(dir, kid)
	snap, err := contentdir.Copy(state, tree)
	must(t, err)
	chip := c.TEE.(*tee.Simulated)
	now := time.Now().UTC()
	r := receipt.Receipt{Schema: receipt.SchemaV3, KeyID: kid,
		Custody: &receipt.Custody{Scheme: "shamir-pedersen-p384-v1", Threshold: 2, Sharing: strings.Repeat("5a", 32),
			Releases: []receipt.Release{
				{Index: 1, Custodian: "custodian-1", DecisionID: "dec-1", RequestID: "req-1", TokenID: "tok-1"},
				{Index: 3, Custodian: "custodian-3", DecisionID: "dec-3", RequestID: "req-3", TokenID: "tok-3"},
			},
			Ring: &receipt.Ring{PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Turn: turn}},
		DestinationKind: string(tee.ProviderSimulated), DestinationMeasurement: hex.EncodeToString(chip.Measurement()),
		BundleSHA256: id.SHA256, Generation: id.Header.Generation, ContentKind: bundle.ContentDir, PayloadSHA256: id.Header.PayloadSHA256,
		TreeSHA256: strings.Repeat("7c", 32), Files: len(snap.Components), Bytes: snap.TotalBytes,
		KeyReceivedAt: now.Add(-time.Second), RestoredAt: now, RestoreSeconds: 1,
		Gate: &receipt.Gate{Level: receipt.GateExact, Fixtures: 1}}
	signed, err := receipt.Sign(r, chip)
	must(t, err)
	must(t, receipt.Save(filepath.Join(dir, kid+".receipt.json"), signed))
	must(t, restorer.WriteEnds(dir, kid, now.Add(time.Hour)))
	return tree
}

// After a restore whose gate passed, in turn 0, the hand runs turn 1: the
// genome restored is put in the model's directory in place of what was
// there — a copy, the restored tree kept, what a copy left before cleared;
// an outbox directory with nothing of the sentinel's in it is not a turn
// it ran —, and the sentinel of turn 1 goes on from the bundle the restore
// came from, which this server's copy of that turn's primary's chain holds
// (a bundle of that generation in another server's chain is not it).
// Started again once its sentinel armed there, before it sealed, the
// server gives the sentinel the same parent and leaves the model as it
// is; once it sealed, no parent. A tree that is not the genome its receipt
// names is not put in the model's place, and a bundle the copies do not
// hold is no parent.
func TestHand_GoesOnFromTheLatestRestore(t *testing.T) {
	view := &shown{primary: 1}
	c, made, _ := withHand(t, view, 1)
	state := t.TempDir()
	must(t, os.WriteFile(filepath.Join(state, "adapter.bin"), []byte("the genome of turn 0"), 0o600))
	must(t, os.WriteFile(filepath.Join(state, "genome.json"), []byte(`{"step":40}`), 0o600))
	three, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	bundlePath := sealIn(t, state, c.ChainDir(3, 0), three)
	tree := restoredHere(t, c, 0, "genome-key-1", state, bundlePath)
	id, err := bundle.Identify(bundlePath)
	must(t, err)
	// Server 1's chain of turn 0, here too, holds another genome's
	// generation 0; and a copy left something before.
	decoy := t.TempDir()
	must(t, os.WriteFile(filepath.Join(decoy, "adapter.bin"), []byte("another genome"), 0o600))
	one, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	sealIn(t, decoy, c.ChainDir(1, 0), one)
	must(t, os.MkdirAll(c.Hand.ModelDir+".next", 0o700))
	must(t, os.WriteFile(filepath.Join(c.Hand.ModelDir+".next", "half.bin"), []byte("half a copy"), 0o600))
	must(t, os.MkdirAll(c.ChainDir(2, 1), 0o700))

	s, err := New(c)
	must(t, err)
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 1 || sns[0].outbox != c.ChainDir(2, 1) || sns[0].parent == nil || sns[0].parent.SHA256 != id.SHA256 {
		t.Fatalf("the sentinels made: %+v", sns)
	}
	model, _, err := contentdir.CapturePayload(c.Hand.ModelDir)
	must(t, err)
	if model.PayloadSHA256 != id.Header.PayloadSHA256 {
		t.Fatalf("the model is %s; the genome restored %s", model.PayloadSHA256, id.Header.PayloadSHA256)
	}
	if _, err := os.Stat(filepath.Join(c.Hand.ModelDir, "genome.json")); err != nil {
		t.Fatalf("the model is not the genome restored: %v", err)
	}
	if _, err := os.Stat(tree); err != nil {
		t.Fatalf("the restored tree is gone: %v", err)
	}
	for _, left := range []string{c.Hand.ModelDir + ".next", c.Hand.ModelDir + ".was"} {
		if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is left: %v", left, err)
		}
	}
	s.Close()

	// Started again: the sentinel of the turn was made in its outbox — its
	// arming record is there —, nothing sealed in it. Training changed the
	// model meanwhile; it stays.
	_, err = sentinel.Arm(sentinel.Config{Outbox: c.ChainDir(2, 1), Key: c.SentinelKey})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(c.Hand.ModelDir, "adapter.bin"), []byte("trained since"), 0o600))
	again, made2 := restart(t, c)
	must(t, again.tend())
	if sns := made2.all(); len(sns) != 1 || sns[0].turn != 1 || sns[0].parent == nil || sns[0].parent.SHA256 != id.SHA256 {
		t.Fatalf("started again before a seal: %+v", sns)
	}
	if raw, err := os.ReadFile(filepath.Join(c.Hand.ModelDir, "adapter.bin")); err != nil || string(raw) != "trained since" {
		t.Fatalf("started again, the model was put back: %q, %v", raw, err)
	}
	again.Close()

	// Once the sentinel sealed in it: it goes on with its chain.
	sealIn(t, c.Hand.ModelDir, c.ChainDir(2, 1), c.SentinelKey)
	sealed, made3 := restart(t, c)
	must(t, sealed.tend())
	if sns := made3.all(); len(sns) != 1 || sns[0].turn != 1 || sns[0].parent != nil {
		t.Fatalf("started again after a seal: %+v", sns)
	}
	sealed.Close()

	// A tree that is not the genome its receipt names, and a bundle no copy
	// holds.
	must(t, os.RemoveAll(c.ChainDir(2, 1)))
	must(t, os.WriteFile(filepath.Join(tree, "planted.bin"), []byte("put there by another hand"), 0o600))
	spoiled, _ := restart(t, c)
	if err := spoiled.tend(); err == nil || !strings.Contains(err.Error(), "and its receipt names") {
		t.Fatalf("a tree that is not the genome restored: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(c.Hand.ModelDir, "adapter.bin")); err != nil || string(raw) != "trained since" {
		t.Fatalf("the model was put in place of what was there: %q, %v", raw, err)
	}
	if _, err := os.Stat(c.Hand.ModelDir + ".next"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("what was copied is left: %v", err)
	}
	spoiled.Close()
	must(t, os.Remove(filepath.Join(tree, "planted.bin")))
	must(t, os.Remove(bundlePath))
	lost, _ := restart(t, c)
	if err := lost.tend(); err == nil || !strings.Contains(err.Error(), "is in no copy of a chain") {
		t.Fatalf("a bundle no copy holds: %v", err)
	}
	lost.Close()
}

// restart is the server made again over what the one before left.
func restart(t *testing.T, c Config) (*Server, *sentinels) {
	t.Helper()
	made := &sentinels{}
	h := *c.Hand
	h.Sentinel = made.make
	c.Hand = &h
	s, err := New(c)
	must(t, err)
	return s, made
}

// Run runs the hand of the turn this server is in at its pace, and stops
// it when its context ends.
func TestHand_RunsAtTheServersPace(t *testing.T) {
	c, made, pid := withHand(t, &shown{primary: 2}, 2)
	s, err := New(c)
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { s.Run(ctx); close(ran) }()
	eventually(t, "the hand of turn 0 runs", func() bool { return len(made.all()) == 1 })
	sn := made.all()[0]
	sn.goOn("w1", "w2")
	eventually(t, "the model starts", func() bool { _, err := os.Stat(pid); return err == nil })
	cancel()
	<-ran
	<-sn.ended
	if role, _, _ := s.Role(); role != sentinel.RoleHalted {
		t.Fatalf("after Run the server says %q", role)
	}
}

// A turn whose sentinel cannot be made is tried once in a run of the
// server, as one whose sentinel ended: the server says it is halted, and
// the genome restored is put in the model's place that once. The hand of
// a later turn's move runs, going on from that move's restore; the server
// stands by until its sentinel goes on there, and is halted once it ended.
func TestHand_ATurnWhoseSentinelCannotBeMadeIsTriedOnce(t *testing.T) {
	view := &shown{primary: 1}
	c, made, _ := withHand(t, view, 1)
	book := &logBook{}
	c.Logger = slog.New(slog.NewTextHandler(book, nil))
	state := t.TempDir()
	must(t, os.WriteFile(filepath.Join(state, "adapter.bin"), []byte("the genome of turn 0"), 0o600))
	one, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	restoredHere(t, c, 0, "genome-key-1", state, sealIn(t, state, c.ChainDir(1, 0), one))
	var refuse atomic.Bool
	refuse.Store(true)
	c.Hand.Sentinel = func(turn uint64, outbox string, parent *bundle.Identity) (HandSentinel, error) {
		if refuse.Load() {
			return nil, errors.New("the outbox holds a report of a compromise")
		}
		return made.make(turn, outbox, parent)
	}
	s, err := New(c)
	must(t, err)
	defer s.Close()
	if role, _, _ := s.Role(); role != sentinel.RoleStandingBy {
		t.Fatalf("before its turn's hand was tried the server says %q", role)
	}
	if err := s.tend(); err == nil || !strings.Contains(err.Error(), "the sentinel of turn 1: the outbox holds a report of a compromise") {
		t.Fatalf("a sentinel that cannot be made: %v", err)
	}
	if role, _, _ := s.Role(); role != sentinel.RoleHalted {
		t.Fatalf("its turn's sentinel cannot be made, and the server says %q", role)
	}
	refuse.Store(false)
	must(t, s.tend())
	must(t, s.tend())
	if n := len(made.all()); n != 0 {
		t.Fatalf("the turn was tried again: %d sentinels made", n)
	}
	if n := book.count("the genome restored is the model"); n != 1 {
		t.Fatalf("the genome restored was put in the model's place %d times", n)
	}

	other := t.TempDir()
	must(t, os.WriteFile(filepath.Join(other, "adapter.bin"), []byte("the genome of turn 2"), 0o600))
	three, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	later := sealIn(t, other, c.ChainDir(3, 2), three)
	restoredHere(t, c, 2, "genome-key-2", other, later)
	id, err := bundle.Identify(later)
	must(t, err)
	view.set(2, 3)
	must(t, s.tend())
	sns := made.all()
	if len(sns) != 1 || sns[0].turn != 3 || sns[0].parent == nil || sns[0].parent.SHA256 != id.SHA256 {
		t.Fatalf("the sentinels made for the later turn: %+v", sns)
	}
	if role, _, _ := s.Role(); role != sentinel.RoleStandingBy {
		t.Fatalf("its sentinel of turn 3 made, not gone on, the server says %q", role)
	}
	sns[0].goOn("w1", "w2")
	if role, turn, _ := s.Role(); role != sentinel.RolePrimary || turn != 3 {
		t.Fatalf("gone on in turn 3, the server says %q of turn %d", role, turn)
	}
	close(sns[0].end)
	<-sns[0].ended
	eventually(t, "halted once its sentinel ended", func() bool { role, _, _ := s.Role(); return role == sentinel.RoleHalted })
}

// A later turn's move that comes here stops the hand of the turn before
// it, and the hand of the turn after it runs.
func TestHand_ALaterTurnsMoveStopsTheHandBefore(t *testing.T) {
	view := &shown{primary: 1}
	c, made, _ := withHand(t, view, 1)
	state := t.TempDir()
	must(t, os.WriteFile(filepath.Join(state, "adapter.bin"), []byte("the genome"), 0o600))
	one, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	bundlePath := sealIn(t, state, c.ChainDir(1, 0), one)
	restoredHere(t, c, 0, "genome-key-1", state, bundlePath)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	first := made.all()[0]
	<-first.ran

	must(t, os.MkdirAll(c.ChainDir(3, 2), 0o700))
	raw, err := os.ReadFile(bundlePath)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(c.ChainDir(3, 2), sentinel.BundleName(0)), raw, 0o600))
	restoredHere(t, c, 2, "genome-key-2", state, filepath.Join(c.ChainDir(3, 2), sentinel.BundleName(0)))
	view.set(2, 3)
	must(t, s.tend())
	<-first.ended
	sns := made.all()
	if len(sns) != 2 || sns[1].turn != 3 || sns[1].outbox != c.ChainDir(2, 3) || sns[1].parent == nil {
		t.Fatalf("the sentinels made: %+v", sns)
	}
}
