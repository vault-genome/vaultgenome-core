// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// heldSource is a state whose reading comes to no end until it is let: one
// on a disk that does not answer.
type heldSource struct {
	Source
	reads, answers chan struct{}
}

func (h heldSource) Fingerprint() (string, error) {
	h.reads <- struct{}{}
	<-h.answers
	return h.Source.Fingerprint()
}

// The hand is told that the sentinel is halted as soon as it is so, though
// the sentinel's run is held up, here by a state that is not read to its
// end: the lease runs out by the clock, and the operator's stop is in force
// when a custodian brings it (ADR 0045, decisions 3 and 5). Told by the run
// alone, the hand would let the model answer until the policy's heartbeat
// timeout, which is when the custodians move the ring.
func TestHalted_IsSaidWhileTheRunIsHeldUp(t *testing.T) {
	for name, tc := range map[string]struct {
		meanwhile func(g *ringRig, answered time.Time)
		reason    string
	}{
		"the lease runs out": {func(g *ringRig, answered time.Time) {
			g.clock.t = answered.Add(ringLease)
			if h, halted := g.s.Halted(); halted {
				g.t.Fatalf("halted within the lease: %+v", h)
			}
			g.clock.advance(time.Nanosecond)
		}, HaltNotHeard},
		"the operator stops the ring": {func(g *ringRig, _ time.Time) { g.answer(g.list(2, true), nil, 2) }, HaltOperator},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRingRig(t)
			g.ticks(2)
			answered := g.heartbeat().At
			g.answer(nil, nil, 1, 2, 3)
			g.ticks(1)
			held := heldSource{Source: g.s.cfg.Source, reads: make(chan struct{}), answers: make(chan struct{})}
			g.s.cfg.Source = held
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				_, _, _ = g.s.tick()
			}()
			<-held.reads
			if h, halted := g.s.Halted(); halted {
				t.Fatalf("at work: halted, %+v", h)
			}
			tc.meanwhile(g, answered)
			if h, halted := g.s.Halted(); !halted || h.Reason != tc.reason {
				t.Fatalf("halted: %v, for %q; want for %q", halted, h.Reason, tc.reason)
			}
			if h := g.heartbeat(); h.Status != StatusWatching {
				t.Fatalf("the run is not held up: its heartbeat says %q", h.Status)
			}
			close(held.answers)
			<-ended
		})
	}
}

// The operator's stop waits for no disk. It is in force here when it comes,
// though the outbox does not take its list, which is said once, and written
// with the next answer that brings it once the outbox does. A list that
// lifts it is not in force before the outbox holds it: a start holds the
// sentinel to the list its last heartbeat named.
func TestTakeStop_AStopWaitsForNoDisk(t *testing.T) {
	g := newRingRig(t)
	var said bytes.Buffer
	g.cfg.Log = slog.New(slog.NewTextHandler(&said, nil))
	var err error
	g.s, err = g.again()
	must(t, err)
	g.ticks(2)
	g.answer(nil, nil, 1, 2, 3)
	g.ticks(1)
	file := filepath.Join(g.outbox, StopListFile)
	must(t, os.Mkdir(file, 0o755)) // no list takes its place
	stop, lift := g.list(2, true), g.list(3, false)
	for range 2 {
		g.answer(stop, nil, 1, 2, 3)
		g.ticks(1)
		if g.halted() != HaltOperator || g.heartbeat().StopSerial != 2 {
			t.Fatalf("a stop the outbox does not take: halted for %q, under %d", g.halted(), g.heartbeat().StopSerial)
		}
	}
	g.answer(lift, nil, 1, 2, 3)
	g.ticks(1)
	if g.halted() != HaltOperator || g.s.StopSerial() != 2 {
		t.Fatalf("a lift the outbox does not take: halted for %q, under %d", g.halted(), g.s.StopSerial())
	}
	for line, want := range map[string]int{
		"the operator's stop list taken":                                     1,
		"the operator's stop is in force, and the outbox did not take its":   1,
		"an operator's stop list a custodian brought was not taken":          0, // for the reason said before
		"the sentinel halts: the model stops; the state is sealed once it s": 1,
	} {
		if n := strings.Count(said.String(), line); n != want {
			t.Errorf("%q is said %d times, want %d", line, n, want)
		}
	}

	must(t, os.Remove(file))
	// What the outbox holds is not written again, however often it is brought.
	broughtAgain := func(l *revocation.List, when string) {
		t.Helper()
		was, err := os.Stat(file)
		must(t, err)
		g.answer(l, nil, 1, 2, 3)
		now, err := os.Stat(file)
		must(t, err)
		if !os.SameFile(was, now) {
			t.Errorf("%s: the list of serial %d, which the outbox holds, was written again", when, l.Serial)
		}
	}
	for _, l := range []*revocation.List{stop, lift} {
		g.answer(l, nil, 1)
		broughtAgain(l, "brought again")
		raw, err := os.ReadFile(file)
		must(t, err)
		kept, err := revocation.Parse(raw, g.op.Public(), "operator-1")
		must(t, err)
		if kept.Serial != l.Serial || g.s.StopSerial() != l.Serial {
			t.Fatalf("once the outbox takes lists: it holds serial %d, and the sentinel %d; want %d", kept.Serial, g.s.StopSerial(), l.Serial)
		}
	}
	g.answer(lift, nil, 1, 2)
	g.ticks(1)
	if g.halted() != "" {
		t.Fatalf("after the lift: halted for %q", g.halted())
	}
	g.s, err = g.again()
	must(t, err)
	broughtAgain(lift, "to a sentinel started again")
}

// A heartbeat names a stop list once the outbox holds it, and waits for one
// that is on its way there: a machine that goes down in between starts again
// on an outbox that holds the list its last heartbeat named. The hand waits
// for neither: the list is in force.
func TestHeartbeat_NamesAListTheOutboxHolds(t *testing.T) {
	g := newRingRig(t)
	g.ticks(2)
	g.answer(nil, nil, 1, 2, 3)
	g.ticks(1)
	last := g.heartbeat().Seq
	g.s.ring.taking.Lock() // the disk is slow to take the list
	g.s.inForceList(g.list(2, true), false, 1)
	ticked := make(chan struct{})
	go func() {
		defer close(ticked)
		_, _, _ = g.s.tick()
	}()
	select {
	case <-ticked:
		t.Fatalf("heartbeat %d names serial %d, which the outbox does not hold yet", g.heartbeat().Seq, g.heartbeat().StopSerial)
	case <-time.After(50 * time.Millisecond):
	}
	if h, halted := g.s.Halted(); !halted || h.Reason != HaltOperator {
		t.Fatalf("while the list is written: halted %v, for %q", halted, h.Reason)
	}
	g.s.ring.taking.Unlock()
	<-ticked
	if h := g.heartbeat(); h.Seq != last+1 || h.StopSerial != 2 || h.Status != StatusStopped {
		t.Fatalf("once it is written: heartbeat %d says %q, under %d", h.Seq, h.Status, h.StopSerial)
	}
}

// readWhile is a state something happens to the sentinel during the reading
// of, once.
type readWhile struct {
	dirSource
	happens func()
}

func (s *readWhile) Fingerprint() (string, error) {
	if once := s.happens; once != nil {
		s.happens = nil
		once()
	}
	return s.dirSource.Fingerprint()
}

// A heartbeat stopped by the operator names the list it is stopped by. A lift
// that comes in the middle of a tick, while the state of the halt is read, is
// the next tick's to act on: a heartbeat that named the lift, and said it is
// stopped, would say that the lift stops the server, as a list does that
// revokes the server's measurement. Under a later stop it names that one; and
// where no list stops it, the one it holds. Its log names the same, once for
// each halt.
func TestHeartbeat_NamesTheListItIsStoppedBy(t *testing.T) {
	g := newRingRig(t)
	state := &readWhile{dirSource: dirSource{g.state}}
	var said bytes.Buffer
	g.cfg.Source, g.cfg.Log = state, slog.New(slog.NewTextHandler(&said, nil))
	var err error
	g.s, err = g.again()
	must(t, err)
	g.ticks(2)
	g.answer(nil, nil, 1, 2, 3)
	g.ticks(1)
	g.answer(g.list(2, true), nil, 1)
	state.happens = func() { g.answer(g.list(3, false), nil, 2) }
	g.ticks(1)
	h := g.heartbeat()
	if state.happens != nil || g.s.StopSerial() != 3 {
		t.Fatalf("the lift did not come in the middle of the tick: the sentinel holds serial %d", g.s.StopSerial())
	}
	if h.Status != StatusStopped || h.Halt == nil || h.Halt.Reason != HaltOperator || h.StopSerial != 2 {
		t.Fatalf("the heartbeat of the tick the lift came in: %q, halt %+v, under serial %d, want 2", h.Status, h.Halt, h.StopSerial)
	}
	g.ticks(1)
	if h := g.heartbeat(); h.Status != StatusWatching || h.Halt != nil || h.StopSerial != 3 {
		t.Fatalf("the next: %q, halt %+v, under serial %d, want 3", h.Status, h.Halt, h.StopSerial)
	}
	for _, serial := range []uint64{4, 5} {
		g.answer(g.list(serial, true), nil, 1, 2, 3)
		g.ticks(1)
		if h := g.heartbeat(); h.Halt == nil || h.Halt.Reason != HaltOperator || h.StopSerial != serial {
			t.Fatalf("stopped by the list of serial %d: halt %+v, under serial %d", serial, h.Halt, h.StopSerial)
		}
	}
	g.answer(g.list(6, false), nil, 1, 2, 3)
	g.ticks(int(ringLease/time.Second) + 2)
	if h := g.heartbeat(); h.Halt == nil || h.Halt.Reason != HaltNotHeard || h.StopSerial != 6 {
		t.Fatalf("not heard, under a list that stops nothing: halt %+v, under serial %d, want 6", h.Halt, h.StopSerial)
	}
	halts := regexp.MustCompile(`the sentinel halts: .* reason=(\w+) stop_serial=(\d+)`).FindAllStringSubmatch(said.String(), -1)
	var named []string
	for _, h := range halts {
		named = append(named, h[1]+" "+h[2])
	}
	if want := []string{"operator 2", "operator 4", "not_heard 6"}; !slices.Equal(named, want) {
		t.Fatalf("the log says it halted for %q, want %q", named, want)
	}
}
