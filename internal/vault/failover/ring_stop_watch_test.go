// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// A sentinel of a ring halted under the operator's stop list speaks on
// (ADR 0045, decision 3): every heartbeat it writes is a sign of life,
// under a grace or none, and the watch counts its silence as a working
// sentinel's. One lost under the stop — its heartbeats no longer rising —
// is a trigger once the policy's timeout has passed since its last: its
// custodians record it as not acted on while the stop holds, and decide
// it anew after the lift (decision 7). A watch started again takes up
// such a heartbeat it kept as a sign of life too: no grace runs from it.
func TestRingWatcher_CountsTheSilenceOfASentinelHaltedUnderTheStopList(t *testing.T) {
	p, servers := ringPolicy(t)
	second := servers[1]
	timeout := time.Duration(p.Triggers.HeartbeatTimeoutSeconds) * time.Second
	const speaks = "the primary's sentinel is halted under the operator's stop list serial 2: it speaks on, and its silence is counted"
	for _, grace := range []int64{0, 30} {
		pg := p
		pg.Triggers.StoppedGraceSeconds = grace
		of1 := said{named: true, serial: 7, digest: hex.EncodeToString(pg.Digest()), turn: turnOf(1)}
		now := t0.Add(time.Hour)
		outbox := t.TempDir()
		w, err := NewRingWatcher(pg, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
		must(t, err)
		second.heartbeat(t, outbox, 5, now, sentinel.StatusWatching, of1)
		if tr := w.Observe(); tr != nil {
			t.Fatalf("grace %d: at work: %+v", grace, tr)
		}
		// Halted under the stop list for twice the timeout, it speaks on:
		// each heartbeat is a sign of life, and nothing fires.
		seq, last := uint64(5), now
		for end := now.Add(2 * timeout); now.Before(end); now = now.Add(5 * time.Second) {
			seq++
			second.halted(t, outbox, seq, now, sentinel.Halt{Reason: sentinel.HaltOperator}, 2, of1)
			last = now
			if tr := w.Observe(); tr != nil || w.hb.Seq != seq || w.State != speaks {
				t.Fatalf("grace %d: heartbeat %d under the stop list: %+v, %q", grace, seq, tr, w.State)
			}
		}
		// Lost under the stop: the silence is counted from its last
		// heartbeat, and its last sign of life is that heartbeat.
		now = last.Add(timeout - time.Second)
		if tr := w.Observe(); tr != nil || w.State != speaks {
			t.Fatalf("grace %d: fired %s after the last heartbeat under the stop list: %+v, %q", grace, now.Sub(last), tr, w.State)
		}
		now = last.Add(timeout)
		tr := w.Observe()
		if tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != seq || !tr.AliveObservedAt.Equal(last) {
			t.Fatalf("grace %d: the silence of a sentinel lost under the stop list: %+v", grace, tr)
		}
	}

	// Halted under the stop list, and then its process stopped by its
	// operator: the grace runs from the process stopped, and not from the
	// halt before it.
	pg := p
	pg.Triggers.StoppedGraceSeconds = 30
	grace := 30 * time.Second
	ofg := said{named: true, serial: 7, digest: hex.EncodeToString(pg.Digest()), turn: turnOf(1)}
	now := t0.Add(time.Hour)
	outbox := t.TempDir()
	w, err := NewRingWatcher(pg, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
	must(t, err)
	second.heartbeat(t, outbox, 5, now, sentinel.StatusWatching, ofg)
	seq := uint64(5)
	for end := now.Add(grace + 10*time.Second); now.Before(end); now = now.Add(5 * time.Second) {
		seq++
		second.halted(t, outbox, seq, now, sentinel.Halt{Reason: sentinel.HaltOperator}, 2, ofg)
		if tr := w.Observe(); tr != nil {
			t.Fatalf("heartbeat %d under the stop list, under a grace: %+v", seq, tr)
		}
	}
	stopped := now
	second.heartbeat(t, outbox, seq+1, now, sentinel.StatusStopped, ofg)
	if tr := w.Observe(); tr != nil || w.State != "the primary's sentinel was stopped by its operator: standing down for 30s more" {
		t.Fatalf("its process stopped after the stop list's halt: %+v, %q", tr, w.State)
	}
	now = stopped.Add(grace - time.Second)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("the grace ran from the stop list's halt: %+v", tr)
	}
	now = stopped.Add(grace)
	if tr := w.Observe(); tr == nil || tr.Kind != TriggerStoppedOverdue || tr.Heartbeat.Seq != seq+1 {
		t.Fatalf("the grace from the process stopped: %+v", tr)
	}

	// Started again, a watch takes up the heartbeat halted under the stop
	// list that it kept as a sign of life, and counts no grace from it: the
	// operator's stop of the sentinel's process after it starts the grace
	// (Watcher.Keep).
	kept := t.TempDir()
	outbox = t.TempDir()
	now = t0.Add(2 * time.Hour)
	w, err = NewRingWatcher(pg, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
	must(t, err)
	must(t, w.Keep(kept, nil))
	second.halted(t, outbox, 5, now, sentinel.Halt{Reason: sentinel.HaltOperator}, 2, ofg)
	if tr := w.Observe(); tr != nil || w.State != speaks {
		t.Fatalf("halted under the stop list, before the watch is started again: %+v, %q", tr, w.State)
	}
	now = now.Add(10 * time.Second)
	again, err := NewRingWatcher(pg, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
	must(t, err)
	must(t, again.Keep(kept, nil))
	if tr := again.Observe(); tr != nil || !again.recalled || again.hb.Seq != 5 || again.State != speaks {
		t.Fatalf("started again on a heartbeat halted under the stop list: %+v, %q", tr, again.State)
	}
	now = now.Add(5 * time.Second)
	second.heartbeat(t, outbox, 6, now, sentinel.StatusStopped, ofg)
	if tr := again.Observe(); tr != nil || again.State != "the primary's sentinel was stopped by its operator: standing down for 30s more" {
		t.Fatalf("its process stopped after the watch was started again: %+v, %q", tr, again.State)
	}
}

// An alarm that whoever watches has declined is held back for as long as
// what it was declined for stands, and fires at the first look after the
// end of it, as the alarm it was: the primary's silence is counted from the
// last word heard of it, and not from the decline (ADR 0044, decision 5;
// ADR 0045, decision 7). What is another alarm fires at once, whatever the
// one before was declined for: silence again after the primary spoke, and
// a trigger of another kind.
func TestRingWatcher_HoldsBackAnAlarmThatWasDeclined(t *testing.T) {
	p, servers := ringPolicy(t)
	second := servers[1]
	timeout := time.Duration(p.Triggers.HeartbeatTimeoutSeconds) * time.Second
	of1 := said{named: true, serial: 7, digest: hex.EncodeToString(p.Digest()), turn: turnOf(1)}
	now := t0.Add(time.Hour)
	outbox := t.TempDir()
	w, err := NewRingWatcher(p, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
	must(t, err)
	// fires watches for some looks, and gives the trigger that fired.
	fires := func() *Trigger {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		tr, err := w.Watch(ctx, time.Millisecond, nil)
		if (tr == nil) != (err != nil) {
			t.Fatalf("the watch gave %+v and %v", tr, err)
		}
		return tr
	}
	asked, over := 0, false
	declined := func(kind TriggerKind) {
		asked, over = 0, false
		w.Declined(kind, func() bool { asked++; return over })
	}

	last := now
	second.heartbeat(t, outbox, 5, now, sentinel.StatusWatching, of1)
	if tr := fires(); tr != nil {
		t.Fatalf("at work: %+v", tr)
	}
	now = last.Add(timeout)
	first := fires()
	if first == nil || first.Kind != TriggerHeartbeatTimeout {
		t.Fatalf("silent for the policy's timeout: %+v", first)
	}
	// Not declined, the alarm that stands is given again at the next look: a
	// decision that came to nothing is followed by the next at once.
	now = now.Add(time.Second)
	if tr := fires(); tr == nil || tr.Kind != first.Kind || !tr.At.Equal(first.At) || !tr.AliveObservedAt.Equal(last) {
		t.Fatalf("the alarm stands, and was not declined: %+v; before %+v", tr, first)
	}

	declined(first.Kind)
	now = now.Add(time.Second)
	if tr := fires(); tr != nil || asked < 2 || w.State != "the alarm stands (heartbeat-timeout) and was declined: it is decided anew once what it was declined for is over" {
		t.Fatalf("declined, and what it was declined for stands: %+v, asked %d times, %q", tr, asked, w.State)
	}
	if h := w.Heard(); h == nil || !h.Since.Equal(last) {
		t.Fatalf("the silence is told from %+v; the last word was heard at %s", h, last)
	}
	asked, over = 0, true
	if tr := fires(); tr == nil || asked != 1 || tr.Kind != first.Kind || !tr.At.Equal(first.At) || !tr.AliveObservedAt.Equal(last) || !tr.ObservedAt.Equal(now) {
		t.Fatalf("what it was declined for is over: %+v, asked %d times", tr, asked)
	}

	// The primary speaks, and falls silent again: another alarm.
	declined(first.Kind)
	second.heartbeat(t, outbox, 6, now, sentinel.StatusWatching, of1)
	if tr := fires(); tr != nil || asked != 0 || w.State != "watching" {
		t.Fatalf("the primary speaks again: %+v, asked %d times, %q", tr, asked, w.State)
	}
	now = now.Add(timeout)
	if tr := fires(); tr == nil || asked != 0 || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != 6 {
		t.Fatalf("silent again: %+v, asked %d times", tr, asked)
	}

	// Declined for its silence, the primary is found compromised.
	declined(TriggerHeartbeatTimeout)
	second.compromise(t, outbox, now, of1)
	if tr := fires(); tr == nil || asked != 0 || tr.Kind != TriggerCompromise {
		t.Fatalf("a trigger of another kind: %+v, asked %d times", tr, asked)
	}
	declined(TriggerCompromise)
	if tr := fires(); tr != nil || asked < 2 {
		t.Fatalf("declined, the compromise stands: %+v, asked %d times", tr, asked)
	}
}
