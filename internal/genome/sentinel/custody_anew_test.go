// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// A custodian that says a fault on the newest generation, then that it
// holds the one sealed anew for it, then a fault on that one, and so on —
// a word costs it nothing — does not keep the primary sealing. Its first
// fault is answered at once. Each one after that waits from the state last
// sealed anew for it: a minute, then twice as long each time, a day at the
// most; the heartbeat names the fault all the while, and the log says once
// that it waits. Another custodian's fault is its own first. Were each
// fault answered at once, the state would be sealed anew at every second
// asking, the whole of it each time, until the outbox is full.
func TestACustodianDoesNotKeepThePrimarySealing(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	var said bytes.Buffer
	cfg := r.custody(2, pubs)
	cfg.Log = slog.New(slog.NewTextHandler(&said, nil))
	s, err := New(cfg)
	must(t, err)
	r.sealNext(s, "weights v2")
	c2, c3 := r.custodians[2], r.custodians[3]
	newest := func() SealRecord { chain := r.chain(); return chain[len(chain)-1] }
	generations := func() int { return len(r.chain()) }
	const waits = "a custodian's fault waits"
	// turn is one fault of a custodian on the newest generation and, when
	// the state was sealed anew for it, its word that it holds that.
	turn := func(c *testCustodian) {
		t.Helper()
		n := newest()
		r.say(c, s.ID(), nil, []ShareFault{{Generation: n.Generation, KeyID: n.KeyID, Reason: "the envelope does not open"}})
		s.AskCustodians(context.Background())
		r.tickFor(s, 2*time.Second)
		if anew := newest(); anew.Generation != n.Generation {
			if anew.PayloadSHA256 != n.PayloadSHA256 || anew.KeyID == n.KeyID {
				t.Fatalf("generation %d is not the state of generation %d under a new key", anew.Generation, n.Generation)
			}
			r.say(c, s.ID(), holds(anew), nil)
			s.AskCustodians(context.Background())
			r.tickFor(s, 2*time.Second)
		}
	}

	// Six turns in half a minute: the first is answered, and no other.
	for range 6 {
		turn(c2)
	}
	if got := generations(); got != 2 {
		t.Fatalf("one custodian had the state sealed anew %d times in half a minute, want once", got-1)
	}
	if f := r.heartbeat().Custody.Holders[1].Fault; f == nil || f.Generation != newest().Generation {
		t.Fatalf("the heartbeat does not name the fault that waits: %+v", f)
	}
	if n := strings.Count(said.String(), waits); n != 1 {
		t.Fatalf("the log says %d times that the custodian's fault waits, want once:\n%s", n, said.String())
	}
	// Another custodian's fault on the newest generation is answered at once.
	turn(c3)
	if got := generations(); got != 3 {
		t.Fatalf("after another custodian's first fault: %d generations, want 3", got)
	}

	// The waits: a minute after the first, and twice as long each time.
	sealed := generations()
	for n, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute} {
		// Short of the wait by ten seconds, counted from the state last
		// sealed anew for it: nothing.
		r.clock.advance(wait - 40*time.Second)
		turn(c2)
		if got := generations(); got != sealed {
			t.Fatalf("wait %d: the state was sealed anew before %s had passed (%d generations, want %d)", n+1, wait, got, sealed)
		}
		r.clock.advance(40 * time.Second)
		turn(c2)
		sealed++
		if got := generations(); got != sealed {
			t.Fatalf("wait %d: %s after the last, the fault was not answered (%d generations, want %d)", n+1, wait, got, sealed)
		}
		// And at once after it: nothing.
		turn(c2)
		if got := generations(); got != sealed {
			t.Fatalf("wait %d: a fault right after the state was sealed anew was answered", n+1)
		}
	}
	// Each wait is said once.
	if n := strings.Count(said.String(), waits); n != 5 {
		t.Fatalf("the log says %d times that the custodian's fault waits, want once for each of five waits:\n%s", n, said.String())
	}

	// A day at the most, however many faults went before.
	s.custody.mu.Lock()
	s.custody.anewWait[1] = MaxResealWait
	s.custody.mu.Unlock()
	r.clock.advance(MaxResealWait - time.Minute)
	turn(c2)
	if got := generations(); got != sealed {
		t.Fatalf("a fault was answered a minute short of the longest wait")
	}
	r.clock.advance(2 * time.Minute)
	turn(c2)
	sealed++
	if got := generations(); got != sealed {
		t.Fatalf("a fault was not answered after the longest wait: %d generations, want %d", got, sealed)
	}
	s.custody.mu.Lock()
	if got := s.custody.anewWait[1]; got != MaxResealWait {
		s.custody.mu.Unlock()
		t.Fatalf("after the longest wait the next is %s, want %s still", got, MaxResealWait)
	}
	s.custody.mu.Unlock()

	// Two days with no state sealed anew for it, and it is as a custodian
	// that never had a fault: answered at once, and the next after a minute.
	r.clock.advance(2 * MaxResealWait)
	turn(c2)
	sealed++
	if got := generations(); got != sealed {
		t.Fatalf("after two quiet days the fault was not answered at once: %d generations, want %d", got, sealed)
	}
	r.clock.advance(MinResealWait)
	turn(c2)
	sealed++
	if got := generations(); got != sealed {
		t.Fatalf("after two quiet days the second fault waited longer than a minute: %d generations, want %d", got, sealed)
	}

	// A custodian that has not held the generation sealed anew for it is
	// answered no more, however long it waits: its account is clear when
	// it has held one, and not when time has passed.
	r.clock.advance(2 * MaxResealWait)
	n := newest()
	r.say(c2, s.ID(), nil, []ShareFault{{Generation: n.Generation, KeyID: n.KeyID, Reason: "the envelope does not open"}})
	s.AskCustodians(context.Background())
	r.tickFor(s, 2*time.Second)
	sealed++
	anew := newest()
	if got := generations(); got != sealed || anew.Generation == n.Generation {
		t.Fatalf("the fault was not answered: %d generations, want %d", got, sealed)
	}
	r.say(c2, s.ID(), nil, []ShareFault{{Generation: anew.Generation, KeyID: anew.KeyID, Reason: "the envelope does not open"}})
	for _, later := range []time.Duration{0, MinResealWait, MaxResealWait, 3 * MaxResealWait} {
		r.clock.advance(later)
		s.AskCustodians(context.Background())
		r.tickFor(s, 2*time.Second)
		if got := generations(); got != sealed {
			t.Fatalf("%s on, the state was sealed anew for a custodian that had not held the generation sealed anew for it before: %d generations, want %d", later, got, sealed)
		}
	}
	// It holds it: its next fault is answered — after the wait, of which
	// far more has passed.
	r.say(c2, s.ID(), holds(anew), nil)
	s.AskCustodians(context.Background())
	r.tickFor(s, 2*time.Second)
	turn(c2)
	sealed++
	if got := generations(); got != sealed {
		t.Fatalf("once it had held a generation its fault was not answered: %d generations, want %d", got, sealed)
	}
}
