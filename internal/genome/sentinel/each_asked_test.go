// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// deafTo is a way to the custodians on which one endpoint takes the question
// and answers nothing for as long as it is waited for: a machine that is
// gone, or one that is frozen.
type deafTo struct {
	*wordBook
	endpoint string
}

func (d deafTo) Word(ctx context.Context, endpoint string) ([]byte, error) {
	if endpoint == d.endpoint {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return d.wordBook.Word(ctx, endpoint)
}

// slowChip verifies nothing until it is let go on: a chip whose maker is
// slow to answer for it.
type slowChip struct {
	tee.Verifier
	answers chan struct{}
}

func (v slowChip) Verify(ev tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	<-v.answers
	return v.Verifier.Verify(ev, nonce)
}

// holdsNewest says whether the sentinel holds the newest word custodian i
// (1 to 3) said.
func (g *ringRig) holdsNewest(i int) bool { return g.sentinelWord(g.s, i-1) == g.cs[i-1].seq }

// runs starts s and ends it with the test.
func runs(t *testing.T, s *Sentinel) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var run sync.WaitGroup
	run.Add(1)
	go func() {
		defer run.Done()
		if _, err := s.Run(ctx); err != nil {
			t.Errorf("run: %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); run.Wait() })
}

// within waits for what to hold, for no longer than ten seconds.
func within(t *testing.T, what string, holds func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !holds(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within ten seconds: %s", what)
		}
	}
}

// A custodian that is gone, or whose chip's maker is slow to answer for it,
// keeps no other's word from the sentinel: each is asked beside the others,
// at the sentinel's pace, and its word is taken when it comes (ADR 0045,
// decision 5). Asked one after another, the ones that answer were heard once
// for every wait on the one that does not, and two that are gone out of five
// took a primary's lease though the three left heard it.
func TestRun_OneCustodianHoldsUpNoOthersWord(t *testing.T) {
	for name, hinder := range map[string]func(cfg *Config, g *ringRig) (letGo func()){
		"one that takes the question and does not answer": func(cfg *Config, g *ringRig) func() {
			cfg.Custody.Ask = deafTo{wordBook: g.book(), endpoint: g.cs[0].endpoint()}
			return func() {}
		},
		"one whose chip's maker is slow": func(cfg *Config, _ *ringRig) func() {
			first := &cfg.Custody.Custodians[0]
			slow := slowChip{Verifier: first.Verifier, answers: make(chan struct{})}
			first.Verifier = slow
			return func() { close(slow.answers) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRingRig(t)
			g.cfg.Clock, g.cfg.Interval, g.cfg.Settle = nil, 5*time.Millisecond, 10*time.Millisecond
			g.cfg.Custody.AskEvery, g.cfg.Custody.AskTimeout = 5*time.Millisecond, time.Minute
			letGo := hinder(&g.cfg, g)
			var err error
			g.s, err = New(g.cfg)
			must(t, err)
			runs(t, g.s)
			defer letGo()
			within(t, "a heartbeat", func() bool { _, _, err := ReadHeartbeat(g.outbox, g.pub); return err == nil })
			for range 3 {
				g.says(nil, nil, 1, 2, 3)
				within(t, "the words of the two that answer", func() bool { return g.holdsNewest(2) && g.holdsNewest(3) })
			}
			if g.holdsNewest(1) {
				t.Fatal("a word of the first was taken: it hinders nothing")
			}
		})
	}
}

// Of two words that come at one moment and offer one key, one is held: two
// shares of a sharing dealt to one key would be one holder with two of them.
func TestAskCustodians_TwoWordsOfOneKeyAtOnce(t *testing.T) {
	for range 20 {
		r := newRig(t)
		_, pubs := custodianKeys(t, 3)
		cfg := r.custody(2, pubs)
		s, err := New(cfg)
		must(t, err)
		first, second := r.custodians[1], r.custodians[2]
		a, b := first.word(s.ID(), nil, nil), second.word(s.ID(), nil, nil)
		b.NextKeyPEM = a.NextKeyPEM
		r.book().put(first.endpoint(), first.said(a))
		r.book().put(second.endpoint(), second.said(b))
		s.AskCustodians(t.Context())
		if held := s.wordsHeld(); held != 1 {
			t.Fatalf("%d words of one key are held", held)
		}
	}
}

// gated answers at one endpoint once it is let, and says when it was asked
// there.
type gated struct {
	*wordBook
	endpoint       string
	asked, answers chan struct{}
}

func (g gated) Word(ctx context.Context, endpoint string) ([]byte, error) {
	if endpoint == g.endpoint {
		g.asked <- struct{}{}
		<-g.answers
	}
	return g.wordBook.Word(ctx, endpoint)
}

// The answer of a machine that a lineage put out of the set while it was
// asked is nobody's word: it is not held in the place another machine has by
// then, it does not count as that one's being asked, and it does not say
// that the custodian in that place moved on with the ring.
func TestAskPlace_AMachineReplacedWhileItWasAsked(t *testing.T) {
	for name, said := range map[string]func(*Word){
		"a word of the turn":     func(*Word) {},
		"a word of a later turn": func(w *Word) { w.Turn, w.Primary = inTurn(1), 2 },
	} {
		t.Run(name, func(t *testing.T) {
			g := newRingRig(t)
			way := gated{wordBook: g.book(), endpoint: g.cs[2].endpoint(), asked: make(chan struct{}), answers: make(chan struct{})}
			g.cfg.Custody.Ask = way
			var err error
			g.s, err = New(g.cfg)
			must(t, err)
			g.ticks(1)
			g.says(nil, said, 3)
			ended := make(chan struct{})
			go func() { defer close(ended); g.s.askPlace(context.Background(), 2) }()
			<-way.asked
			_, pubs := custodianKeys(t, 1)
			reserve := g.custodian(4, pubs[0])
			set := g.s.inForce()
			g.s.inForceNow(InForce{Redealings: []string{firstRedealing}, Custodians: []CustodianConfig{set[0], set[1], reserve.config()}}, "")
			close(way.answers)
			<-ended
			if g.s.wordsHeld() != 0 || !g.s.custody.unasked[2] || g.s.ring.moved[2] != (RingPlace{}) {
				t.Fatalf("the machine that was replaced: %d words held, the one that came in still to be asked: %v, moved on: %+v", g.s.wordsHeld(), g.s.custody.unasked[2], g.s.ring.moved[2])
			}

			w := reserve.word(g.s.ID(), nil, nil)
			w.Index, w.Turn, w.Primary, w.Answers = 3, inTurn(0), 1, g.heartbeat().Nonce
			g.book().put(reserve.endpoint(), reserve.said(w))
			g.s.askPlace(t.Context(), 2)
			if g.s.wordsHeld() != 1 || g.s.custody.unasked[2] {
				t.Fatalf("the machine that came in: %d words held, still to be asked: %v", g.s.wordsHeld(), g.s.custody.unasked[2])
			}
		})
	}
}

// The operator's stop is acted on when a custodian's answer brings it, and
// so is its lift, and not at the sentinel's next tick, which here is an hour
// away.
func TestRun_AStopIsActedOnAtOnce(t *testing.T) {
	g := newRingRig(t)
	g.cfg.Clock, g.cfg.Interval = nil, time.Hour
	g.cfg.Custody.Lease, g.cfg.Custody.AskEvery = 4*time.Hour, 5*time.Millisecond
	var err error
	g.s, err = New(g.cfg)
	must(t, err)
	runs(t, g.s)
	says := func() (Heartbeat, bool) {
		h, _, err := ReadHeartbeat(g.outbox, g.pub)
		return h, err == nil
	}
	within(t, "a heartbeat", func() bool { _, ok := says(); return ok })
	g.says(g.list(2, true), nil, 2)
	within(t, "stopped by the operator", func() bool {
		h, _ := says()
		return h.Status == StatusStopped && h.Halt != nil && h.Halt.Reason == HaltOperator && h.StopSerial == 2
	})
	g.says(g.list(3, false), nil, 2)
	within(t, "watching after the lift", func() bool {
		h, _ := says()
		return h.Status == StatusWatching && h.StopSerial == 3
	})
}

// A word taken is said in the log when it tells something: the first of its
// custodian, and one that offers another key. One said again for the next
// heartbeat, as each is under a ring every few seconds, is not.
func TestTake_SaysAWordInTheLogOnce(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	var said bytes.Buffer
	cfg.Log = slog.New(slog.NewTextHandler(&said, nil))
	s, err := New(cfg)
	must(t, err)
	c := r.custodians[1]
	first := c.word(s.ID(), nil, nil)
	again := c.word(s.ID(), nil, nil)
	again.NextKeyPEM = first.NextKeyPEM
	for i, step := range []struct {
		word Word
		want int
	}{{first, 1}, {again, 1}, {c.word(s.ID(), nil, nil), 2}} {
		r.book().put(c.endpoint(), c.said(step.word))
		s.AskCustodians(t.Context())
		if got := strings.Count(said.String(), "a custodian's word taken"); got != step.want || r.sentinelWord(s, 0) != step.word.Seq {
			t.Fatalf("word %d: said %d times, and the sentinel holds word %d of %d", i+1, got, r.sentinelWord(s, 0), step.word.Seq)
		}
	}
}
