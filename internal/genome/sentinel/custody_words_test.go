// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// sealNext changes the state and ticks until the sentinel has sealed it:
// the newest record is returned.
func (r *rig) sealNext(s *Sentinel, content string) SealRecord {
	r.t.Helper()
	before := len(r.chain())
	write(r.t, filepath.Join(r.state, "adapter.safetensors"), content)
	r.tickFor(s, 4*time.Second)
	chain := r.chain()
	if len(chain) != before+1 {
		r.t.Fatalf("after %q the chain has %d generations, want %d", content, len(chain), before+1)
	}
	return chain[len(chain)-1]
}

// openWith opens custodian index's share of a generation with key and
// holds it to the record's commitments.
func (r *rig) openWith(rec SealRecord, key *escrow.PrivateKey) (keyshare.Share, error) {
	r.t.Helper()
	doc, err := CheckShares(r.outbox, rec)
	must(r.t, err)
	sh, err := doc.Open(key)
	if err != nil {
		return keyshare.Share{}, err
	}
	return sh, rec.Custody.Commitments.Check(sh)
}

// The first generation goes to the escrow keys of the policy. A custodian
// that has said its word gets its next share to the key the word offers,
// and the shares document carries the word beside that share; a custodian
// that has not answered is dealt to its escrow key still. The heartbeat
// says what each of them holds.
func TestSharesGoToTheKeysOfTheCustodiansWords(t *testing.T) {
	r := newRig(t)
	standing, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	for i, m := range gen0.Custody.Custodians {
		if m.EscrowKey != escrow.KeyTag(pubs[i]) {
			t.Fatalf("generation 0, share %d is dealt to %s, want the escrow key of the policy", i+1, m.EscrowKey)
		}
	}
	h := r.heartbeat()
	if h.Schema != HeartbeatSchemaV3 || h.Arming != s.Arming() || h.Custody == nil || h.Custody.PolicySerial != testPolicySerial || len(h.Custody.Holders) != 3 {
		t.Fatalf("heartbeat %+v", h)
	}
	for i, holder := range h.Custody.Holders {
		if holder.Index != uint32(i+1) || holder.Custodian != r.custodians[i+1].config().Custodian || holder.Word != 0 || holder.Held != nil || holder.Fault != nil {
			t.Fatalf("holder %+v before any word", holder)
		}
	}

	// Custodians one and two hold generation 0 and say so.
	c1, c2 := r.custodians[1], r.custodians[2]
	key1 := r.say(c1, s.ID(), holds(gen0), nil)
	key2 := r.say(c2, s.ID(), holds(gen0), nil)
	s.AskCustodians(context.Background())
	for i := 1; i <= 2; i++ {
		if _, err := os.Stat(filepath.Join(r.outbox, WordFile(uint32(i)))); err != nil {
			t.Fatalf("custodian %d's word is not in the outbox: %v", i, err)
		}
	}
	if _, err := os.Stat(filepath.Join(r.outbox, WordFile(3))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a word of a custodian that said none: %v", err)
	}

	gen1 := r.sealNext(s, "weights v3")
	want := []string{escrow.KeyTag(key1.PublicKey()), escrow.KeyTag(key2.PublicKey()), escrow.KeyTag(pubs[2])}
	for i, m := range gen1.Custody.Custodians {
		if m.EscrowKey != want[i] {
			t.Fatalf("generation 1, share %d is dealt to %s, want %s", i+1, m.EscrowKey, want[i])
		}
	}
	doc, err := CheckShares(r.outbox, gen1)
	must(t, err)
	for i, c := range []*testCustodian{c1, c2} {
		w, next, err := ParseWord(doc.Shares[i].Word, s.check(i, s.custody.set[i]))
		must(t, err)
		if w.Seq != c.seq || escrow.KeyTag(next) != doc.Shares[i].Custodian {
			t.Fatalf("share %d carries word %d offering %s", i+1, w.Seq, escrow.KeyTag(next))
		}
	}
	if len(doc.Shares[2].Word) != 0 {
		t.Fatal("the share dealt to the escrow key of the policy carries a word")
	}
	// Each opens its own with the key it offered, and not with its escrow
	// key of the policy; the third with its escrow key.
	for i, key := range []*escrow.PrivateKey{key1, key2, standing[2]} {
		if _, err := r.openWith(gen1, key); err != nil {
			t.Fatalf("custodian %d cannot open its share of generation 1: %v", i+1, err)
		}
	}
	if _, err := r.openWith(gen1, standing[0]); !errors.Is(err, escrow.ErrNoShare) {
		t.Fatalf("custodian 1's escrow key of the policy on generation 1: %v", err)
	}
	payload, err := r.openByShares(gen1, key1, standing[2])
	must(t, err)
	if !strings.Contains(string(payload), "weights v3") {
		t.Fatal("two custodians' shares of generation 1 do not give its payload")
	}

	h = r.heartbeat()
	one, three := h.Custody.Holders[0], h.Custody.Holders[2]
	if one.Word != c1.seq || one.Held == nil || *one.Held != 0 || one.Fault != nil {
		t.Fatalf("holder one %+v", one)
	}
	if three.Word != 0 || three.Held != nil {
		t.Fatalf("holder three %+v", three)
	}
	if _, err := ParseHeartbeat(mustRead(t, filepath.Join(r.outbox, HeartbeatFile)), r.pub); err != nil {
		t.Fatalf("the v2 heartbeat does not verify: %v", err)
	}

	// Started again, the sentinel finds the words in its outbox and deals
	// by them.
	r.book().words = map[string][]byte{}
	again, err := New(r.custody(2, pubs))
	must(t, err)
	// It asks its custodians once before it deals a share (TestStartedAgainTheSentinelAsksBeforeItSeals).
	again.AskCustodians(context.Background())
	gen2 := r.sealNext(again, "weights v4")
	if gen2.Custody.Custodians[0].EscrowKey != want[0] || gen2.Custody.Custodians[1].EscrowKey != want[1] {
		t.Fatalf("after a restart generation 2 is dealt to %+v", gen2.Custody.Custodians)
	}
	if got := r.heartbeat().Custody.Holders[1]; got.Word != c2.seq || got.Held == nil || *got.Held != 0 {
		t.Fatalf("holder two after a restart %+v", got)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	must(t, err)
	return raw
}

// broken is a way to the custodians whose every connection breaks: each had
// another port of this machine's.
type broken struct{ ports atomic.Int32 }

func (b *broken) Word(context.Context, string) ([]byte, error) {
	return nil, fmt.Errorf("read tcp 10.0.0.2:%d->10.0.0.3:8443: read: connection reset by peer", 50000+b.ports.Add(1))
}

func (b *broken) Lineage(ctx context.Context, endpoint string) ([]byte, error) {
	return b.Word(ctx, endpoint)
}

// A custodian whose connections break is said once, however often it is asked: for
// its word, and for how its set came to be.
func TestACustodianWhoseConnectionsBreakIsSaidOnce(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	says := func(what string, times int, asked func(cfg *Config), answers func(sid string)) {
		t.Helper()
		var said bytes.Buffer
		cfg, _ := r.told(2, pubs, nil)
		cfg.Log = slog.New(slog.NewTextHandler(&said, nil))
		asked(&cfg)
		s, err := New(cfg)
		must(t, err)
		answers(s.ID())
		for range 3 {
			s.AskCustodians(context.Background())
		}
		reason := `err="read tcp 10.0.0.2->10.0.0.3:8443: read: connection reset by peer"`
		if n := strings.Count(said.String(), what); n != times || strings.Count(said.String(), reason) != times {
			t.Fatalf("%s: said %d times, want %d:\n%s", what, n, times, said.String())
		}
	}
	says("a custodian's word was not taken", 3, func(cfg *Config) { cfg.Custody.Ask = &broken{} }, func(string) {})
	says("a custodian's lineage was not taken", 1, func(cfg *Config) { cfg.Custody.Lineage = &broken{} }, func(sid string) {
		for i := 1; i <= 3; i++ {
			r.say(r.custodians[i], sid, nil, nil)
		}
		r.sayAt(r.custodians[1], 1, sid, firstRedealing, nil)
	})
}

// A word is taken only as a newer word of that custodian, under the
// policy, offering a key no other custodian has: anything else changes
// nothing, and the share goes where it would have.
func TestAWordThatIsNotTakenChangesNothing(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	c1, c2 := r.custodians[1], r.custodians[2]
	key1 := r.say(c1, s.ID(), holds(gen0), nil)
	s.AskCustodians(context.Background())
	held := func() uint64 { return r.sentinelWord(s, 0) }
	if held() != 1 {
		t.Fatalf("the sentinel holds word %d of custodian one", held())
	}
	first := r.book().words[c1.endpoint()]

	// The same word again; then an older one put back.
	s.AskCustodians(context.Background())
	second := c1.said(c1.word(s.ID(), holds(gen0), nil))
	r.book().put(c1.endpoint(), second)
	s.AskCustodians(context.Background())
	if held() != 2 {
		t.Fatalf("the sentinel holds word %d of custodian one", held())
	}
	r.book().put(c1.endpoint(), first)
	s.AskCustodians(context.Background())
	s.AskCustodians(context.Background())
	if held() != 2 {
		t.Fatal("an older word put back was taken")
	}
	if got := s.custody.words[0].refused; !strings.Contains(got, "the sentinel holds its word 2") {
		t.Fatalf("refused %q", got)
	}

	for name, tc := range map[string]struct {
		answer func() []byte
		want   string
	}{
		"not a word": {func() []byte { return []byte("held") }, "decode"},
		"too long":   {func() []byte { return make([]byte, escrow.MaxWordBytes+1) }, "a word is at most"},
		"under another policy": {func() []byte {
			w := c2.word(s.ID(), nil, nil)
			w.PolicySerial = 8
			return c2.said(w)
		}, "this sentinel deals under serial 7"},
		"another custodian's word": {func() []byte { return c1.said(c1.word(s.ID(), nil, nil)) }, "it was asked of custodian 2"},
		"the key of custodian one's word": {func() []byte {
			w := c2.word(s.ID(), nil, nil)
			w.NextKeyPEM = s.custody.words[0].word.NextKeyPEM
			return c2.said(w)
		}, "offers a key that is custodian 1's"},
		"custodian three's escrow key": {func() []byte {
			w := c2.word(s.ID(), nil, nil)
			w.NextKeyPEM = pemOf(t, pubs[2])
			return c2.said(w)
		}, "offers a key that is custodian 3's"},
		"its own escrow key": {func() []byte {
			w := c2.word(s.ID(), nil, nil)
			w.NextKeyPEM = pemOf(t, pubs[1])
			return c2.said(w)
		}, "offers its escrow key of the policy as the key of its next share"},
	} {
		r.book().put(c2.endpoint(), tc.answer())
		s.AskCustodians(context.Background())
		if s.custody.words[1].ok {
			t.Fatalf("%s was taken", name)
		}
		if got := s.custody.words[1].refused; !strings.Contains(got, tc.want) {
			t.Errorf("%s: refused %q, want %q", name, got, tc.want)
		}
		if _, err := os.Stat(filepath.Join(r.outbox, WordFile(2))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is in the outbox: %v", name, err)
		}
	}
	if n := s.WordsHeld(); n != 1 {
		t.Fatalf("the sentinel says it holds %d words: custodian one's, and none of those it did not take", n)
	}
	// The share of custodian two goes to its escrow key still.
	gen1 := r.sealNext(s, "weights v3")
	if gen1.Custody.Custodians[1].EscrowKey != escrow.KeyTag(pubs[1]) {
		t.Fatalf("custodian two's share went to %s", gen1.Custody.Custodians[1].EscrowKey)
	}
	if gen1.Custody.Custodians[0].EscrowKey == escrow.KeyTag(key1.PublicKey()) {
		t.Fatal("custodian one's share went to the key of its first word, not of its second")
	}

	// An outbox that cannot be written to: the word is not taken, since a
	// restart would not find it.
	skipAsRoot(t)
	r.book().put(c2.endpoint(), c2.said(c2.word(s.ID(), nil, nil)))
	must(t, os.Chmod(r.outbox, 0o500))
	s.AskCustodians(context.Background())
	must(t, os.Chmod(r.outbox, 0o755))
	if s.custody.words[1].ok {
		t.Fatal("a word that could not be kept was taken")
	}
	s.AskCustodians(context.Background())
	if !s.custody.words[1].ok {
		t.Fatalf("the word was not taken once the outbox could be written: %q", s.custody.words[1].refused)
	}

	// A word in the outbox that no longer verifies is left aside when the
	// sentinel starts; one that clashes with another's is too.
	must(t, os.WriteFile(filepath.Join(r.outbox, WordFile(1)), []byte("{}"), 0o644))
	clash := c1.word(s.ID(), nil, nil)
	clash.Index, clash.Custodian = 3, "custodian-3"
	c3 := r.custodians[3]
	clash.SigningKey, clash.Seq = SigningKeyDigest(c3.key.Public()), 1
	clash.NextKeyPEM = s.custody.words[1].word.NextKeyPEM
	must(t, os.WriteFile(filepath.Join(r.outbox, WordFile(3)), c3.said(clash), 0o644))
	again, err := New(r.custody(2, pubs))
	must(t, err)
	if again.custody.words[0].ok || !again.custody.words[1].ok || again.custody.words[2].ok || again.WordsHeld() != 1 {
		t.Fatalf("words taken up at the start: %v %v %v (%d held)", again.custody.words[0].ok, again.custody.words[1].ok, again.custody.words[2].ok, again.WordsHeld())
	}
}

func pemOf(t *testing.T, pub escrow.PublicKey) string {
	t.Helper()
	raw, err := escrow.PublicPEM(pub)
	must(t, err)
	return string(raw)
}

// sentinelWord is the sequence number of the word the sentinel holds of
// custodian i (from 0); 0 when it holds none.
func (r *rig) sentinelWord(s *Sentinel, i int) uint64 {
	s.custody.mu.Lock()
	defer s.custody.mu.Unlock()
	if !s.custody.words[i].ok {
		return 0
	}
	return s.custody.words[i].word.Seq
}

// A custodian that could not take its share of the newest generation is
// answered with the state sealed anew, once. A further fault of that
// custodian seals nothing until it has held a generation again.
func TestAFaultIsAnsweredWithTheStateSealedAnewOnce(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	c2 := r.custodians[2]
	generations := func() int { return len(r.chain()) }

	// A fault on a generation that is not the newest seals nothing; nor
	// does one that names another key than the sentinel sealed.
	r.say(c2, s.ID(), nil, []ShareFault{{Generation: 0, KeyID: genomeKeyID(0), Reason: "the envelope does not open"}})
	s.AskCustodians(context.Background())
	r.tickFor(s, 3*time.Second)
	if generations() != 1 {
		t.Fatalf("a fault on another key sealed the state anew: %d generations", generations())
	}
	if f := r.heartbeat().Custody.Holders[1].Fault; f != nil {
		t.Fatalf("the heartbeat names a fault on a key the sentinel did not seal: %+v", f)
	}

	fault := []ShareFault{{Generation: gen0.Generation, KeyID: gen0.KeyID, Reason: "the share does not check against the record's commitments"}}
	key := r.say(c2, s.ID(), nil, fault)
	s.AskCustodians(context.Background())
	r.tickFor(s, 2*time.Second)
	chain := r.chain()
	if len(chain) != 2 {
		t.Fatalf("after the fault the chain has %d generations, want 2", len(chain))
	}
	gen1 := chain[1]
	if gen1.PayloadSHA256 != gen0.PayloadSHA256 || gen1.KeyID == gen0.KeyID || gen1.ParentBundleSHA256 != gen0.BundleSHA256 {
		t.Fatalf("generation 1 is not the same state under a new key: %+v", gen1)
	}
	if gen1.Custody.Custodians[1].EscrowKey != escrow.KeyTag(key.PublicKey()) {
		t.Fatal("the new share of custodian two did not go to the key of its word")
	}
	if _, err := r.openWith(gen1, key); err != nil {
		t.Fatalf("custodian two cannot open its new share: %v", err)
	}
	if f := r.heartbeat().Custody.Holders[1].Fault; f == nil || f.Generation != 0 || !strings.Contains(f.Reason, "does not check") {
		t.Fatalf("the heartbeat's fault %+v", f)
	}

	// It faults on the new generation too: nothing is sealed.
	r.say(c2, s.ID(), nil, []ShareFault{{Generation: gen1.Generation, KeyID: gen1.KeyID, Reason: "again"}})
	s.AskCustodians(context.Background())
	r.tickFor(s, 4*time.Second)
	if generations() != 2 {
		t.Fatalf("a second fault of the same custodian sealed the state again: %d generations", generations())
	}
	// Another custodian's fault on the newest generation is its own first.
	c3 := r.custodians[3]
	r.say(c3, s.ID(), nil, []ShareFault{{Generation: gen1.Generation, KeyID: gen1.KeyID, Reason: "no key of mine opens it"}})
	s.AskCustodians(context.Background())
	r.tickFor(s, 2*time.Second)
	chain = r.chain()
	if len(chain) != 3 {
		t.Fatalf("custodian three's fault: %d generations, want 3", len(chain))
	}
	gen2 := chain[2]

	// Custodian two holds the newest generation now: its account is clear
	// again, and a fault of its own on a later generation is answered —
	// once the wait that follows a state sealed anew for it has passed
	// (TestACustodianDoesNotKeepThePrimarySealing).
	r.say(c2, s.ID(), holds(gen2), nil)
	s.AskCustodians(context.Background())
	r.tickFor(s, 2*time.Second)
	if generations() != 3 {
		t.Fatalf("holding a generation sealed the state: %d generations", generations())
	}
	r.clock.advance(MinResealWait)
	gen3 := r.sealNext(s, "weights v3")
	r.say(c2, s.ID(), holds(gen2), []ShareFault{{Generation: gen3.Generation, KeyID: gen3.KeyID, Reason: "the envelope does not open"}})
	s.AskCustodians(context.Background())
	r.tickFor(s, 2*time.Second)
	if generations() != 5 {
		t.Fatalf("a fault after a held generation: %d generations, want 5", generations())
	}

	// A state that is changing is not sealed anew: the next seal serves.
	gen4 := r.chain()[4]
	r.say(c2, s.ID(), holds(gen4), nil)
	s.AskCustodians(context.Background())
	r.tickFor(s, time.Second)
	gen5 := r.sealNext(s, "weights v4")
	r.say(c2, s.ID(), holds(gen4), []ShareFault{{Generation: gen5.Generation, KeyID: gen5.KeyID, Reason: "the envelope does not open"}})
	s.AskCustodians(context.Background())
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v5, being written")
	r.tickFor(s, time.Second)
	if generations() != 6 {
		t.Fatalf("a changing state was sealed anew: %d generations", generations())
	}
	r.tickFor(s, 4*time.Second)
	if generations() != 7 || r.chain()[6].PayloadSHA256 == gen5.PayloadSHA256 {
		t.Fatalf("the changed state was not sealed once it settled: %d generations", generations())
	}
}

// While it runs, the sentinel asks the custodians beside its ticks, and
// no longer than it runs.
func TestRunAsksTheCustodiansBesideItsTicks(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	cfg.Clock, cfg.Interval, cfg.Settle = nil, 10*time.Millisecond, 20*time.Millisecond
	cfg.Custody.AskEvery, cfg.Custody.AskTimeout = 5*time.Millisecond, time.Second
	s, err := New(cfg)
	must(t, err)
	c1 := r.custodians[1]
	key := r.say(c1, s.ID(), nil, nil)
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights while running")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Result, 1)
	go func() {
		res, err := s.Run(ctx)
		if err != nil {
			t.Errorf("run: %v", err)
		}
		done <- res
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		chain, _, err := ReadChain(r.outbox, r.pub)
		if err == nil && len(chain) > 0 && r.sentinelWord(s, 0) == c1.seq {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the running sentinel sealed nothing, or took no word")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	res := <-done
	if res.Outcome != OutcomeStopped {
		t.Fatalf("outcome %s", res.Outcome)
	}
	asked := r.book().rounds()
	time.Sleep(50 * time.Millisecond)
	if r.book().rounds() != asked {
		t.Fatal("the custodians were asked after the run had ended")
	}
	if asked < 3 {
		t.Fatalf("the custodians were asked %d times", asked)
	}
	_ = key

	// AskEvery left at zero is the sentinel's interval; a sentinel with
	// one release authority asks no one.
	cfg.Custody.AskEvery = 0
	s2, err := New(cfg)
	must(t, err)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	ended := make(chan error, 1)
	go func() {
		_, err := s2.Run(ctx2)
		ended <- err
	}()
	for deadline := time.Now().Add(10 * time.Second); r.book().rounds() < asked+3*len(pubs); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("a sentinel with AskEvery left at zero asked %d times in 10 s", r.book().rounds()-asked)
		}
	}
	cancel2()
	must(t, <-ended)
	plain := r.sentinelOnAnotherOutbox()
	asked = r.book().rounds()
	ctx3, cancel3 := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel3()
	_, err = plain.Run(ctx3)
	must(t, err)
	if r.book().rounds() != asked {
		t.Fatal("a sentinel with one release authority asked a custodian")
	}
	plain.maybeReseal()
}

// sentinelOnAnotherOutbox is a sentinel with one release authority.
func (r *rig) sentinelOnAnotherOutbox() *Sentinel {
	r.t.Helper()
	cfg := r.config()
	cfg.Outbox = filepath.Join(r.t.TempDir(), "outbox")
	s, err := New(cfg)
	must(r.t, err)
	return s
}

// A custodian that is slow to answer is waited for no longer than the
// bound, and a run that ends stops the asking at once.
func TestAskingIsBounded(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	slow := &slowSource{}
	cfg.Custody.Ask, cfg.Custody.AskTimeout = slow, 20*time.Millisecond
	s, err := New(cfg)
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	s.AskCustodians(ctx)
	if took := time.Since(start); took > 2*time.Second || slow.asked != 3 {
		t.Fatalf("asking three slow custodians took %s, asked %d", took, slow.asked)
	}
	cancel()
	slow.asked = 0
	s.AskCustodians(ctx)
	if slow.asked != 0 {
		t.Fatalf("after the run ended %d custodians were asked", slow.asked)
	}
	// The default bound.
	cfg.Custody.AskTimeout = 0
	s, err = New(cfg)
	must(t, err)
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	s.AskCustodians(ctx)
}

type slowSource struct {
	mu    sync.Mutex
	asked int
}

func (s *slowSource) Word(ctx context.Context, _ string) ([]byte, error) {
	s.mu.Lock()
	s.asked++
	s.mu.Unlock()
	<-ctx.Done()
	return nil, ctx.Err()
}

// What a v2 heartbeat must be.
func TestHeartbeatCustodyRefusals(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	now := time.Date(2026, 11, 18, 18, 0, 0, 0, time.UTC)
	one := uint64(1)
	good := func() Heartbeat {
		return Heartbeat{Sentinel: KeyID(key.Public()), Seq: 1, At: now, StartedAt: now, Status: StatusWatching, Custody: &HeartbeatCustody{
			PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Holders: []Holder{
				{Index: 1, Custodian: "custodian-1", Word: 4, WordSHA256: strings.Repeat("4a", 32), Held: &one},
				{Index: 2, Custodian: "custodian-2", Word: 2, WordSHA256: strings.Repeat("2b", 32), Fault: &HolderFault{Generation: 1, Reason: "the envelope does not open"}},
				{Index: 3, Custodian: "custodian-3"},
			}}}
	}
	h, err := SignHeartbeat(good(), key)
	must(t, err)
	if h.Schema != HeartbeatSchemaV2 {
		t.Fatalf("schema %q", h.Schema)
	}
	raw, err := encode(h)
	must(t, err)
	if _, err := ParseHeartbeat(raw, key.Public()); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		edit func(*Heartbeat)
		want string
	}{
		"no policy":                     {func(h *Heartbeat) { h.Custody.PolicySerial = 0 }, "names the policy its custodians are under, by its serial and its digest"},
		"a policy by its serial alone":  {func(h *Heartbeat) { h.Custody.PolicySHA256 = "" }, "names the policy its custodians are under, by its serial and its digest"},
		"a policy by what is no digest": {func(h *Heartbeat) { h.Custody.PolicySHA256 = strings.Repeat("ab", 31) + "zz" }, "names the policy its custodians are under, by its serial and its digest"},
		"one custodian":                 {func(h *Heartbeat) { h.Custody.Holders = h.Custody.Holders[:1] }, "a heartbeat of 1 custodians"},
		"out of order":                  {func(h *Heartbeat) { h.Custody.Holders[1].Index = 3 }, "in the order of their indices"},
		"no name":                       {func(h *Heartbeat) { h.Custody.Holders[2].Custodian = "" }, "in the order of their indices"},
		"a long name":                   {func(h *Heartbeat) { h.Custody.Holders[2].Custodian = strings.Repeat("c", 129) }, "in the order of their indices"},
		"one name twice":                {func(h *Heartbeat) { h.Custody.Holders[2].Custodian = "custodian-1" }, "in the order of their indices"},
		"held without a word":           {func(h *Heartbeat) { h.Custody.Holders[2].Held = &one }, "names no word of it"},
		"a fault without a word":        {func(h *Heartbeat) { h.Custody.Holders[2].Fault = &HolderFault{Reason: "r"} }, "names no word of it"},
		"a fault without a reason":      {func(h *Heartbeat) { h.Custody.Holders[1].Fault.Reason = "" }, "a reason of 1 to 256 bytes"},
		"a fault with a long reason":    {func(h *Heartbeat) { h.Custody.Holders[1].Fault.Reason = strings.Repeat("r", 257) }, "a reason of 1 to 256 bytes"},
		"a word without its digest":     {func(h *Heartbeat) { h.Custody.Holders[0].WordSHA256 = "" }, "by its number and by its digest, both or neither"},
		"a digest without a word":       {func(h *Heartbeat) { h.Custody.Holders[2].WordSHA256 = strings.Repeat("3c", 32) }, "by its number and by its digest, both or neither"},
		"a digest that is none":         {func(h *Heartbeat) { h.Custody.Holders[0].WordSHA256 = strings.Repeat("4a", 31) + "zz" }, "by its number and by its digest, both or neither"},
	} {
		bad := good()
		tc.edit(&bad)
		if _, err := SignHeartbeat(bad, key); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// The schema says whether the custodians are spoken of.
	v1 := good()
	v1.Custody = nil
	v1, err = SignHeartbeat(v1, key)
	must(t, err)
	if v1.Schema != HeartbeatSchema {
		t.Fatalf("a heartbeat without custodians is %q", v1.Schema)
	}
	for name, edit := range map[string]func(*Heartbeat){
		"v1 with custodians":    func(h *Heartbeat) { h.Schema = HeartbeatSchema },
		"another schema":        func(h *Heartbeat) { h.Schema = CompromiseSchema },
		"v2 without custodians": func(h *Heartbeat) { h.Custody = nil },
	} {
		bad := h
		edit(&bad)
		if err := bad.validate(); err == nil {
			t.Errorf("%s validated", name)
		}
	}
}

// A sealing anew that fails is tried again at the next tick, and the
// fault is answered once it succeeds.
func TestASealingAnewThatFailsIsTriedAgain(t *testing.T) {
	skipAsRoot(t)
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	c2 := r.custodians[2]
	r.say(c2, s.ID(), nil, []ShareFault{{Generation: gen0.Generation, KeyID: gen0.KeyID, Reason: "the envelope does not open"}})
	s.AskCustodians(context.Background())
	must(t, os.Chmod(r.outbox, 0o500))
	s.maybeReseal()
	must(t, os.Chmod(r.outbox, 0o755))
	if n := len(r.chain()); n != 1 {
		t.Fatalf("a sealing that failed left %d generations", n)
	}
	s.maybeReseal()
	if n := len(r.chain()); n != 2 {
		t.Fatalf("the sealing was not tried again: %d generations", n)
	}
}

// The sentinel keeps in mind the dealings a word can still name, and no
// more.
func TestOldDealingsAreForgotten(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	for g := uint64(1); g <= maxDealtKept+10; g++ {
		s.custody.dealt[g] = dealing{keyID: genomeKeyID(1), sharing: strings.Repeat("d", 64)}
	}
	late := gen0
	late.Generation = maxDealtKept + 10
	s.last = &late
	s.dealtUnder(late)
	if _, kept := s.custody.dealt[10]; kept {
		t.Fatal("a dealing no word can name was kept")
	}
	if _, kept := s.custody.dealt[11]; !kept || len(s.custody.dealt) != maxDealtKept {
		t.Fatalf("%d dealings kept", len(s.custody.dealt))
	}
}

// A sentinel that is to hold its custodians' words before its first seal
// (CustodyConfig.WordsBeforeFirstSeal) — one that goes on after a
// failover, whose custodians have left the escrow keys of the policy —
// seals nothing while fewer of them have answered: the state settles and
// waits. Once enough have, it seals: their shares to the keys of their
// words, the share of the one that has not answered to its escrow key of
// the policy. And after its first generation it waits for nobody.
func TestTheFirstSealWaitsForTheCustodiansWords(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	cfg.Custody.WordsBeforeFirstSeal = 2
	s, err := New(cfg)
	must(t, err)
	if n := s.WordsHeld(); n != 0 {
		t.Fatalf("a sentinel no custodian has answered holds %d words", n)
	}
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v2, trained after the failover")
	r.tickFor(s, 6*time.Second)
	if n := len(r.chain()); n != 0 {
		t.Fatalf("%d generations sealed with no custodian's word in hand", n)
	}
	if h := r.heartbeat(); h.Status != StatusWatching || h.Last != nil {
		t.Fatalf("a sentinel that waits for words is alive and has sealed nothing: %+v", h)
	}

	// One word is fewer than it needs.
	c1, c3 := r.custodians[1], r.custodians[3]
	key1 := r.say(c1, s.ID(), nil, nil)
	s.AskCustodians(context.Background())
	r.tickFor(s, 6*time.Second)
	if n := len(r.chain()); n != 0 {
		t.Fatalf("%d generations sealed with one word of the two needed", n)
	}
	if n := s.WordsHeld(); n != 1 {
		t.Fatalf("the sentinel says it holds %d words; custodian one has given it one", n)
	}

	// Two are enough.
	key3 := r.say(c3, s.ID(), nil, nil)
	s.AskCustodians(context.Background())
	if n := s.WordsHeld(); n != 2 {
		t.Fatalf("the sentinel says it holds %d words; custodians one and three have given it theirs", n)
	}
	r.tickFor(s, 6*time.Second)
	chain := r.chain()
	if len(chain) != 1 {
		t.Fatalf("%d generations sealed with two words in hand", len(chain))
	}
	want := []string{escrow.KeyTag(key1.PublicKey()), escrow.KeyTag(pubs[1]), escrow.KeyTag(key3.PublicKey())}
	for i, m := range chain[0].Custody.Custodians {
		if m.EscrowKey != want[i] {
			t.Fatalf("share %d is dealt to %s, want %s", i+1, m.EscrowKey, want[i])
		}
	}

	// Started again on its chain with custodians that answer nothing, it
	// seals the next state as any sentinel does: the first generation is
	// there, and the words it holds are in its outbox.
	again := r.custody(2, pubs)
	again.Custody.WordsBeforeFirstSeal = 2
	again.Custody.Ask = &wordBook{words: map[string][]byte{}}
	s2, err := New(again)
	must(t, err)
	// It asks its custodians once before it deals a share (TestStartedAgainTheSentinelAsksBeforeItSeals).
	s2.AskCustodians(context.Background())
	next := r.sealNext(s2, "weights v3")
	if next.Generation != chain[0].Generation+1 || next.Custody.Custodians[0].EscrowKey != want[0] || next.Custody.Custodians[2].EscrowKey != want[2] {
		t.Fatalf("the next generation %+v", next.Custody.Custodians)
	}

	// The number is held to the custodians there are.
	for _, n := range []int{-1, 4} {
		bad := r.custody(2, pubs)
		bad.Custody.WordsBeforeFirstSeal = n
		bad.Outbox = t.TempDir()
		if _, err := New(bad); err == nil || !strings.Contains(err.Error(), "the words to hold before the first seal") {
			t.Fatalf("words before the first seal %d: %v", n, err)
		}
	}
}
