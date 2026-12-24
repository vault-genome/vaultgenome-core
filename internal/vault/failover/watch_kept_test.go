// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A release authority started again goes on from the last heartbeat it
// counted (ADR 0012, as step 9g of ADR 0042 amends the watch): the
// heartbeat is on its own record, and not in its memory alone.

// standsIn reads the heartbeat that stands in dir, as written.
func standsIn(t *testing.T, dir string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, sentinel.HeartbeatFile))
	must(t, err)
	return raw
}

// keptIn is the sequence number of the heartbeat a watcher of the sentinel
// with that key keeps under place; false when it keeps none there.
func keptIn(t *testing.T, place string, pub crypto.SuitePublicKey) (uint64, bool) {
	t.Helper()
	h, _, err := sentinel.ReadHeartbeat(filepath.Join(place, sentinel.KeyID(pub)), pub)
	if err != nil {
		return 0, false
	}
	return h.Seq, true
}

// toLog is a logger a test reads.
func toLog(l *logged) *slog.Logger { return slog.New(slog.NewJSONHandler(l, nil)) }

// The sentinel's tripwires are armed again with no policy, and it speaks
// on, on an arming the policy does not name. The authority is started
// again at that moment: what stands in its copy of the outbox does not
// count. It goes on from the last heartbeat that did, which it kept, and
// counts the silence from its start: the whole of the policy's timeout,
// and then the trigger, on the heartbeat it kept.
func TestWatcherStartedAgainCountsTheSilenceFromTheWordItKept(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	outbox, place := t.TempDir(), t.TempDir()
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	p := testPolicy(sKey.Public())
	p.SentinelArming = armingA

	w := NewWatcher(p, outbox, clock, nil)
	must(t, w.Keep(place, nil))
	word(t, outbox, sKey, 5, now, armingA, false)
	counted := standsIn(t, outbox)
	if tr := w.Observe(); tr != nil || w.State != "watching" || w.hb.Seq != 5 {
		t.Fatalf("a heartbeat on the named arming: trigger %+v, state %q", tr, w.State)
	}
	now = now.Add(10 * time.Second)
	word(t, outbox, sKey, 6, now, armingB, false)
	if tr := w.Observe(); tr != nil || w.hb.Seq != 5 {
		t.Fatalf("a heartbeat on another arming moved the watch: %+v, %+v", tr, w.hb)
	}

	// Started again.
	var log logged
	again := NewWatcher(p, outbox, clock, nil)
	must(t, again.Keep(place, toLog(&log)))
	if tr := again.Observe(); tr != nil || again.State != "watching" || again.hb == nil || again.hb.Seq != 5 {
		t.Fatalf("started again, the authority does not go on from the heartbeat it kept: trigger %+v, state %q, heartbeat %+v", tr, again.State, again.hb)
	}
	if !strings.Contains(log.String(), "the sentinel's last word is taken up from this authority's record") || !strings.Contains(log.String(), `"seq":5`) {
		t.Fatalf("the log does not say which heartbeat was taken up:\n%s", log.String())
	}
	want := sentinel.HeartbeatFile + ": it stands on the arming " + armingB + "; the policy names " + armingA
	if len(again.Ignored) != 1 || again.Ignored[0] != want {
		t.Fatalf("ignored %q, want %q", again.Ignored, want)
	}

	// The silence runs from its start, and not from before it.
	now = now.Add(29 * time.Second)
	if tr := again.Observe(); tr != nil {
		t.Fatalf("a trigger 29 s after the start, under a timeout of 30 s: %+v", tr)
	}
	now = now.Add(time.Second)
	tr := again.Observe()
	if tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != 5 || tr.Heartbeat.Arming != armingA || tr.reportedLast().Generation != 5 {
		t.Fatalf("trigger %+v; the last word on the named arming is heartbeat 5", tr)
	}
	if !tr.Kept || !tr.AliveObservedAt.IsZero() || !bytes.Equal(tr.Evidence, counted) {
		t.Fatalf("the trigger does not stand on the heartbeat as it was kept: kept=%v, alive observed at %s", tr.Kept, tr.AliveObservedAt)
	}
	// The report says so, and counts the time to detect from the
	// heartbeat's own time: 40 s, by the two machines' clocks.
	rep := newReport(p, sentinel.KeyID(sKey.Public()), *tr, []byte{1}, tr.Ignored)
	if !rep.Trigger.Kept || rep.Trigger.AliveObservedAt != nil {
		t.Fatalf("the report of the trigger: %+v", rep.Trigger)
	}
	if tm := timing(*tr, Choice{}, tr.ObservedAt, kms.ConfirmResult{ConfirmedAt: tr.ObservedAt}); tm.DetectSeconds != 40 {
		t.Fatalf("detect_seconds %v, want 40: from the heartbeat's own time to the trigger", tm.DetectSeconds)
	}
}

// Whoever can write to the authority's copy of the outbox puts an older
// heartbeat back, and the authority is started again. The heartbeat put
// back is the sentinel's own and verifies; it is not the sentinel's last
// word, and the authority that kept the last word says so.
func TestWatcherStartedAgainTakesNoOlderHeartbeatForTheFirst(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	outbox, place := t.TempDir(), t.TempDir()
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	p := testPolicy(sKey.Public())

	w := NewWatcher(p, outbox, clock, nil)
	must(t, w.Keep(place, nil))
	word(t, outbox, sKey, 5, now, "", false)
	older := standsIn(t, outbox)
	if tr := w.Observe(); tr != nil || w.hb.Seq != 5 {
		t.Fatalf("trigger %+v", tr)
	}
	now = now.Add(5 * time.Second)
	word(t, outbox, sKey, 9, now, "", false)
	if tr := w.Observe(); tr != nil || w.hb.Seq != 9 {
		t.Fatalf("trigger %+v", tr)
	}
	if seq, ok := keptIn(t, place, sKey.Public()); !ok || seq != 9 {
		t.Fatalf("the authority keeps heartbeat %d (%v), want 9", seq, ok)
	}

	must(t, os.WriteFile(filepath.Join(outbox, sentinel.HeartbeatFile), older, 0o644))
	again := NewWatcher(p, outbox, clock, nil)
	must(t, again.Keep(place, nil))
	if tr := again.Observe(); tr != nil || again.hb == nil || again.hb.Seq != 9 {
		t.Fatalf("started again, the authority took an older heartbeat put back for the sentinel's last word: heartbeat %+v", again.hb)
	}
	want := sentinel.HeartbeatFile + ": sequence 5 after 9: an older heartbeat was put back"
	if len(again.Ignored) != 1 || again.Ignored[0] != want {
		t.Fatalf("ignored %q, want %q", again.Ignored, want)
	}
	if seq, ok := keptIn(t, place, sKey.Public()); !ok || seq != 9 {
		t.Fatalf("the authority keeps heartbeat %d (%v) after an older one was put back, want 9", seq, ok)
	}
	now = now.Add(30 * time.Second)
	if tr := again.Observe(); tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != 9 || tr.reportedLast().Generation != 9 || !tr.Kept {
		t.Fatalf("trigger %+v; the sentinel's last word is heartbeat 9, which names generation 9", tr)
	}
}

// What the authority reads from its record it holds to its policy, as it
// holds any heartbeat: one that does not count is not taken, and the
// authority waits for a first heartbeat as one that has seen none — and
// says why. One that counts is taken under the next policy too.
func TestWatcherTakesFromItsRecordOnlyWhatCountsUnderItsPolicy(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	pub := sKey.Public()
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	onA := testPolicy(pub)
	onA.SentinelArming = armingA

	// kept is a place in which an authority under onA has kept heartbeat 5.
	kept := func(t *testing.T) (place, outbox string) {
		t.Helper()
		place, outbox = t.TempDir(), t.TempDir()
		w := NewWatcher(onA, outbox, clock, nil)
		must(t, w.Keep(place, nil))
		word(t, outbox, sKey, 5, now, armingA, false)
		if tr := w.Observe(); tr != nil || w.hb == nil || w.hb.Seq != 5 {
			t.Fatalf("trigger %+v, heartbeat %+v", tr, w.hb)
		}
		must(t, os.Remove(filepath.Join(outbox, sentinel.HeartbeatFile)))
		return place, outbox
	}
	file := func(place string) string { return filepath.Join(place, sentinel.KeyID(pub), sentinel.HeartbeatFile) }

	for name, c := range map[string]struct {
		policy Policy
		spoil  func(t *testing.T, place string)
		reason string
	}{
		"the file was spoiled": {
			policy: onA,
			spoil: func(t *testing.T, place string) {
				must(t, os.WriteFile(file(place), []byte("{not a heartbeat"), 0o644))
			},
			reason: "sentinel: decode",
		},
		"one bit of it was changed": {
			policy: onA,
			spoil: func(t *testing.T, place string) {
				raw, err := os.ReadFile(file(place))
				must(t, err)
				must(t, os.WriteFile(file(place), bytes.Replace(raw, []byte(`"seq":5`), []byte(`"seq":6`), 1), 0o644))
			},
			reason: "signature does not verify under the pinned sentinel key",
		},
		"a heartbeat under another key was put there": {
			policy: onA,
			spoil: func(t *testing.T, place string) {
				dir := t.TempDir()
				word(t, dir, other, 50, now, armingA, false)
				must(t, os.WriteFile(file(place), standsIn(t, dir), 0o644))
			},
			reason: "the pinned sentinel is " + sentinel.KeyID(pub),
		},
		"something that is no file stands there": {
			policy: onA,
			spoil: func(t *testing.T, place string) {
				must(t, os.Remove(file(place)))
				must(t, os.Mkdir(file(place), 0o700))
			},
			reason: "is not a regular file",
		},
		"the policy names another arming": {
			policy: func() Policy { p := onA; p.SentinelArming = armingB; return p }(),
			reason: "it stands on the arming " + armingA + "; the policy names " + armingB,
		},
	} {
		t.Run(name, func(t *testing.T) {
			place, outbox := kept(t)
			if c.spoil != nil {
				c.spoil(t, place)
			}
			var log logged
			again := NewWatcher(c.policy, outbox, clock, nil)
			must(t, again.Keep(place, toLog(&log)))
			if tr := again.Observe(); tr != nil || again.hb != nil || again.State != "waiting for the primary's first heartbeat" {
				t.Fatalf("trigger %+v, heartbeat %+v, state %q", tr, again.hb, again.State)
			}
			if len(again.Ignored) != 1 || !strings.HasPrefix(again.Ignored[0], keptRecord+": ") || !strings.Contains(again.Ignored[0], c.reason) {
				t.Fatalf("ignored %q; the reason is to say %q", again.Ignored, c.reason)
			}
			if !strings.Contains(log.String(), "the heartbeat on this authority's record is not taken") {
				t.Fatalf("the log does not say that the heartbeat kept was not taken:\n%s", log.String())
			}
			// It has seen none: no silence is counted.
			now = now.Add(time.Hour)
			defer func() { now = now.Add(-time.Hour) }()
			if tr := again.Observe(); tr != nil {
				t.Fatalf("an authority that took nothing from its record counted a silence: %+v", tr)
			}
		})
	}

	// The chip: a heartbeat kept under a policy that pinned one launch
	// measurement is not taken under a policy that pins another.
	t.Run("the policy pins another chip", func(t *testing.T) {
		d := newDrill(t)
		primary, verifier := primaryTEE(t)
		ctx, cancel := context.WithCancel(context.Background())
		results := d.attested(ctx, primary)
		d.waitChain(1)
		cancel()
		<-results
		place := t.TempDir()
		w := NewWatcher(d.pinned(primary), d.outbox, time.Now, verifier)
		must(t, w.Keep(place, nil))
		if tr := w.Observe(); tr != nil || w.hb == nil {
			t.Fatalf("trigger %+v, heartbeat %+v, ignored %q", tr, w.hb, w.Ignored)
		}
		elsewhere := d.pinned(primary, func(p *Policy) { p.Primary.Measurements = []string{hex.EncodeToString(bytesOf(0x33, 32))} })
		again := NewWatcher(elsewhere, t.TempDir(), time.Now, verifier)
		must(t, again.Keep(place, nil))
		if tr := again.Observe(); tr != nil || again.hb != nil || len(again.Ignored) != 1 ||
			!strings.Contains(again.Ignored[0], keptRecord+": attested by simulated measurement "+hex.EncodeToString(primary.Measurement())+", which the policy does not pin as the primary") {
			t.Fatalf("trigger %+v, heartbeat %+v, ignored %q", tr, again.hb, again.Ignored)
		}
	})

	// The operator's next policy, of the same sentinel on the same arming:
	// the authority is started again to be given it, and goes on from the
	// heartbeat it kept.
	t.Run("the next policy", func(t *testing.T) {
		place, outbox := kept(t)
		next := onA
		next.Serial++
		again := NewWatcher(next, outbox, clock, nil)
		must(t, again.Keep(place, nil))
		if tr := again.Observe(); tr != nil || again.hb == nil || again.hb.Seq != 5 || again.State != "watching" || len(again.Ignored) != 0 {
			t.Fatalf("trigger %+v, heartbeat %+v, state %q, ignored %q", tr, again.hb, again.State, again.Ignored)
		}
	})

	// An authority that has kept nothing has seen nothing, as before.
	t.Run("nothing was kept", func(t *testing.T) {
		var log logged
		w := NewWatcher(onA, t.TempDir(), clock, nil)
		must(t, w.Keep(t.TempDir(), toLog(&log)))
		if tr := w.Observe(); tr != nil || w.hb != nil || w.State != "waiting for the primary's first heartbeat" || len(w.Ignored) != 0 {
			t.Fatalf("trigger %+v, heartbeat %+v, state %q, ignored %q", tr, w.hb, w.State, w.Ignored)
		}
		if !strings.Contains(log.String(), "this authority has kept no heartbeat of the sentinel yet") {
			t.Fatalf("log:\n%s", log.String())
		}
	})

	// Each sentinel's heartbeat is kept under that sentinel's name: the
	// one the authority watches after a failover does not take the place
	// of the primary's.
	t.Run("two sentinels", func(t *testing.T) {
		place, _ := kept(t)
		second := testPolicy(other.Public())
		outbox := t.TempDir()
		w := NewWatcher(second, outbox, clock, nil)
		must(t, w.Keep(place, nil))
		word(t, outbox, other, 70, now, "", false)
		if tr := w.Observe(); tr != nil || w.hb == nil || w.hb.Seq != 70 {
			t.Fatalf("trigger %+v, heartbeat %+v, ignored %q", tr, w.hb, w.Ignored)
		}
		if seq, ok := keptIn(t, place, pub); !ok || seq != 5 {
			t.Fatalf("the first sentinel's heartbeat on the record is %d (%v), want 5", seq, ok)
		}
		if seq, ok := keptIn(t, place, other.Public()); !ok || seq != 70 {
			t.Fatalf("the second sentinel's heartbeat on the record is %d (%v), want 70", seq, ok)
		}
	})
}

// A sentinel that says something new after the authority was started
// again is alive again: the heartbeat counts as any does, the silence
// runs from it, and it is the one kept from then on.
func TestWatcherASentinelThatSpeaksAfterTheStartIsAlive(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	outbox, place := t.TempDir(), t.TempDir()
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	p := testPolicy(sKey.Public())

	w := NewWatcher(p, outbox, clock, nil)
	must(t, w.Keep(place, nil))
	word(t, outbox, sKey, 5, now, "", false)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("trigger %+v", tr)
	}

	again := NewWatcher(p, outbox, clock, nil)
	must(t, again.Keep(place, nil))
	now = now.Add(20 * time.Second)
	if tr := again.Observe(); tr != nil || again.State != "watching" {
		t.Fatalf("trigger %+v, state %q", tr, again.State)
	}
	word(t, outbox, sKey, 6, now, "", false)
	if tr := again.Observe(); tr != nil || again.hb.Seq != 6 || !again.aliveAt.Equal(now) {
		t.Fatalf("a new heartbeat after the start: trigger %+v, heartbeat %+v, alive at %s", tr, again.hb, again.aliveAt)
	}
	if seq, ok := keptIn(t, place, sKey.Public()); !ok || seq != 6 {
		t.Fatalf("the authority keeps heartbeat %d (%v), want 6", seq, ok)
	}
	alive := now
	now = now.Add(29 * time.Second)
	if tr := again.Observe(); tr != nil {
		t.Fatalf("a trigger 29 s after the sentinel's new word: %+v", tr)
	}
	now = now.Add(time.Second)
	tr := again.Observe()
	if tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != 6 || tr.Kept || !tr.AliveObservedAt.Equal(alive) {
		t.Fatalf("trigger %+v; the authority saw heartbeat 6 rise at %s", tr, alive)
	}
}

// A sentinel that said `stopped` stands the authority down for the
// policy's grace. Started again within it, the authority gives the whole
// grace again, from its start, and then acts.
func TestWatcherStartedAgainGivesAStoppedSentinelTheWholeGrace(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	outbox, place := t.TempDir(), t.TempDir()
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	p := testPolicy(sKey.Public())
	p.Triggers.StoppedGraceSeconds = 20

	w := NewWatcher(p, outbox, clock, nil)
	must(t, w.Keep(place, nil))
	heartbeat(t, outbox, sKey, 7, sentinel.StatusStopped, now)
	if tr := w.Observe(); tr != nil || !strings.Contains(w.State, "standing down for 20s more") {
		t.Fatalf("trigger %+v, state %q", tr, w.State)
	}
	must(t, os.WriteFile(filepath.Join(outbox, sentinel.HeartbeatFile), []byte("spoiled by whoever can write here"), 0o644))

	now = now.Add(15 * time.Second)
	again := NewWatcher(p, outbox, clock, nil)
	must(t, again.Keep(place, nil))
	if tr := again.Observe(); tr != nil || !strings.Contains(again.State, "standing down for 20s more") {
		t.Fatalf("started again 15 s into the grace: trigger %+v, state %q", tr, again.State)
	}
	now = now.Add(19 * time.Second)
	if tr := again.Observe(); tr != nil || !strings.Contains(again.State, "standing down for 1s more") {
		t.Fatalf("trigger %+v, state %q", tr, again.State)
	}
	now = now.Add(time.Second)
	if tr := again.Observe(); tr == nil || tr.Kind != TriggerStoppedOverdue || tr.Heartbeat.Seq != 7 || !tr.Kept {
		t.Fatalf("trigger %+v", tr)
	}
}

// After a failover the authority watches the standby's sentinel as it
// watched the primary's (ADR 0041), and keeps its last word the same way:
// under that sentinel's name, beside the primary's. Started again while
// its copy of the standby's outbox holds something spoiled, it goes on
// from the word it kept, and the silence of the standby is a trigger
// there.
func TestStandbyWatcherStartedAgainGoesOnFromTheWordItKept(t *testing.T) {
	d := newDrill(t, 1.5, -2)
	side := newStandbySide(t)
	pol := d.turning(side)
	pub := side.key.Public()
	place := t.TempDir()
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	// said writes a heartbeat of the standby's sentinel, under its chip's
	// report, into the authority's copy of the standby's outbox.
	said := func(seq uint64) {
		t.Helper()
		h, err := sentinel.AttestHeartbeat(sentinel.Heartbeat{
			Sentinel: sentinel.KeyID(pub), Seq: seq, At: now, StartedAt: now.Add(-time.Minute), Status: sentinel.StatusWatching, Wires: 1,
		}, side.chip, tee.ProviderSimulated)
		must(t, err)
		h, err = sentinel.SignHeartbeat(h, side.key)
		must(t, err)
		raw, err := json.Marshal(h)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(side.outbox, sentinel.HeartbeatFile), raw, 0o644))
	}

	w, err := NewStandbyWatcher(pol, side.outbox, clock, side.verifier)
	must(t, err)
	must(t, w.Keep(place, nil))
	said(3)
	if tr := w.Observe(); tr != nil || w.State != "watching" || w.hb.Seq != 3 {
		t.Fatalf("trigger %+v, state %q, ignored %q", tr, w.State, w.Ignored)
	}
	if seq, ok := keptIn(t, place, pub); !ok || seq != 3 {
		t.Fatalf("the authority keeps heartbeat %d (%v) of the standby's sentinel, want 3", seq, ok)
	}
	if _, ok := keptIn(t, place, d.sentinelKey.Public()); ok {
		t.Fatal("a heartbeat of the standby's sentinel was kept under the name of the primary's")
	}

	must(t, os.WriteFile(filepath.Join(side.outbox, sentinel.HeartbeatFile), []byte("spoiled by whoever can write here"), 0o644))
	var log logged
	again, err := NewStandbyWatcher(pol, side.outbox, clock, side.verifier)
	must(t, err)
	must(t, again.Keep(place, toLog(&log)))
	if tr := again.Observe(); tr != nil || again.State != "watching" || again.hb == nil || again.hb.Seq != 3 {
		t.Fatalf("started again, the authority does not go on from the standby's word that it kept: trigger %+v, state %q, heartbeat %+v", tr, again.State, again.hb)
	}
	if !strings.Contains(log.String(), `"watching":"the standby"`) || !strings.Contains(log.String(), "the sentinel's last word is taken up from this authority's record") {
		t.Fatalf("log:\n%s", log.String())
	}
	now = now.Add(time.Duration(pol.Triggers.HeartbeatTimeoutSeconds) * time.Second)
	tr := again.Observe()
	if tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != 3 || !tr.Kept || !tr.PrimaryMeasurement.Equal(side.chip.Measurement()) {
		t.Fatalf("trigger %+v", tr)
	}
}

// deafAtFirst is a verifier of the primary's chip whose maker does not
// answer the first times it is asked, and answers after.
type deafAtFirst struct {
	inner tee.Verifier
	asked *int
	deaf  int
}

func (v deafAtFirst) Verify(e tee.Evidence, n tee.Nonce) (tee.Measurement, error) {
	*v.asked++
	if *v.asked <= v.deaf {
		return unreachable{}.Verify(e, n)
	}
	return v.inner.Verify(e, n)
}

// The policy pins the primary's chip, and the chip's maker does not
// answer when the authority is started again: the heartbeat it kept is
// neither taken nor set aside. Until the maker answers, nothing of the
// outbox is counted — an older heartbeat put back there would be the
// first — and no silence is counted either. Once it answers the heartbeat
// kept is taken, the older one is one put back, and the silence runs from
// that moment.
func TestWatcherCountsNothingWhileTheWordItKeptIsNotHeldToItsChip(t *testing.T) {
	d := newDrill(t)
	primary, verifier := primaryTEE(t)
	pol := d.pinned(primary, silentAfter(1))
	pub := d.sentinelKey.Public()
	ctx, cancel := context.WithCancel(context.Background())
	results := d.attested(ctx, primary)
	d.waitChain(1)
	// Two heartbeats of the sentinel's, written while it watched: the
	// second later than the first. The second is its last word here — the
	// sentinel is taken away, and nothing says that it was stopped.
	var first, last sentinel.Heartbeat
	var older, newest []byte
	for deadline := time.Now().Add(5 * time.Second); newest == nil; time.Sleep(10 * time.Millisecond) {
		h, raw, err := sentinel.ReadHeartbeat(d.outbox, pub)
		switch {
		case err != nil || h.Status != sentinel.StatusWatching:
		case older == nil:
			first, older = h, raw
		case h.Seq > first.Seq:
			last, newest = h, raw
		}
		if time.Now().After(deadline) {
			t.Fatal("the sentinel wrote no two heartbeats")
		}
	}
	cancel()
	<-results
	must(t, os.WriteFile(filepath.Join(d.outbox, sentinel.HeartbeatFile), newest, 0o644))

	now := time.Now().UTC()
	clock := func() time.Time { return now }
	place := t.TempDir()
	w := NewWatcher(pol, d.outbox, clock, verifier)
	must(t, w.Keep(place, nil))
	if tr := w.Observe(); tr != nil || w.hb == nil || w.hb.Seq != last.Seq {
		t.Fatalf("trigger %+v, heartbeat %+v, ignored %q", tr, w.hb, w.Ignored)
	}
	must(t, os.WriteFile(filepath.Join(d.outbox, sentinel.HeartbeatFile), older, 0o644))

	// Started again, with the maker deaf for two questions: the one at the
	// start, and the one at the first look.
	var log logged
	asked := 0
	again := NewWatcher(pol, d.outbox, clock, deafAtFirst{inner: verifier, asked: &asked, deaf: 2})
	must(t, again.Keep(place, toLog(&log)))
	if again.hb != nil || again.unheld == nil || !strings.Contains(log.String(), "cannot be held to its chip yet") {
		t.Fatalf("at the start: heartbeat %+v, unheld %v\n%s", again.hb, again.unheld != nil, log.String())
	}
	now = now.Add(10 * time.Second) // ten timeouts of this policy
	if tr := again.Observe(); tr != nil || again.hb != nil || !strings.Contains(again.State, "holding the heartbeat this authority kept to the primary's chip") {
		t.Fatalf("with the maker deaf: trigger %+v, heartbeat %+v, state %q", tr, again.hb, again.State)
	}
	if asked != 2 || len(again.Ignored) != 0 {
		t.Fatalf("the heartbeat in the outbox was looked at before the one kept was known: the maker was asked %d times; ignored %q", asked, again.Ignored)
	}

	// The maker answers.
	if tr := again.Observe(); tr != nil || again.hb == nil || again.hb.Seq != last.Seq || again.State != "watching" {
		t.Fatalf("with the maker answering: trigger %+v, heartbeat %+v, state %q, ignored %q", tr, again.hb, again.State, again.Ignored)
	}
	if len(again.Ignored) != 1 || !strings.Contains(again.Ignored[0], "an older heartbeat was put back") {
		t.Fatalf("ignored %q", again.Ignored)
	}
	if strings.Count(log.String(), "cannot be held to its chip yet") != 1 {
		t.Fatalf("the wait for the maker is to be said once:\n%s", log.String())
	}
	// The silence runs from the moment the heartbeat was taken up.
	now = now.Add(900 * time.Millisecond)
	if tr := again.Observe(); tr != nil {
		t.Fatalf("a trigger 0.9 s after the heartbeat kept was taken up, under a timeout of 1 s: %+v", tr)
	}
	now = now.Add(100 * time.Millisecond)
	tr := again.Observe()
	if tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != last.Seq || !tr.Kept || !tr.PrimaryMeasurement.Equal(primary.Measurement()) {
		t.Fatalf("trigger %+v", tr)
	}
}

// A heartbeat the authority cannot write to its record is counted all the
// same: the watch does not stop for its own disk. It says so, once, tries
// again at every look, and says when the heartbeat is there again.
func TestWatcherGoesOnWhenItCannotWriteTheWordItCounted(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	pub := sKey.Public()
	outbox, place := t.TempDir(), t.TempDir()
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	p := testPolicy(pub)

	var log logged
	w := NewWatcher(p, outbox, clock, nil)
	must(t, w.Keep(place, toLog(&log)))
	word(t, outbox, sKey, 5, now, "", false)
	if tr := w.Observe(); tr != nil || w.keptErr != nil {
		t.Fatalf("trigger %+v, kept: %v", tr, w.keptErr)
	}

	// Its place is gone, and a file stands where the directory was.
	dir := filepath.Join(place, sentinel.KeyID(pub))
	must(t, os.RemoveAll(dir))
	must(t, os.WriteFile(dir, nil, 0o600))
	word(t, outbox, sKey, 6, now, "", false)
	for i := 0; i < 3; i++ {
		if tr := w.Observe(); tr != nil || w.hb.Seq != 6 || w.State != "watching" || w.keptErr == nil {
			t.Fatalf("a heartbeat that cannot be kept: trigger %+v, heartbeat %+v, state %q, kept: %v", tr, w.hb, w.State, w.keptErr)
		}
	}
	if n := strings.Count(log.String(), "the sentinel's last word could not be written to this authority's record"); n != 1 {
		t.Fatalf("the failure is to be said once, and was said %d times:\n%s", n, log.String())
	}

	must(t, os.Remove(dir))
	must(t, os.Mkdir(dir, 0o700))
	if tr := w.Observe(); tr != nil || w.keptErr != nil {
		t.Fatalf("trigger %+v, kept: %v", tr, w.keptErr)
	}
	if seq, ok := keptIn(t, place, pub); !ok || seq != 6 || !strings.Contains(log.String(), "the sentinel's last word is on this authority's record again") {
		t.Fatalf("the authority keeps heartbeat %d (%v), want 6\n%s", seq, ok, log.String())
	}
}

// The place itself: an authority that cannot make it, or cannot read what
// stands in it, does not watch as if it had kept nothing.
func TestWatcherKeepRefusesAPlaceItCannotMakeOrRead(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	pub := sKey.Public()
	p := testPolicy(pub)

	file := filepath.Join(t.TempDir(), "a file")
	must(t, os.WriteFile(file, nil, 0o600))
	if err := NewWatcher(p, t.TempDir(), time.Now, nil).Keep(filepath.Join(file, "last-word"), nil); err == nil ||
		!strings.Contains(err.Error(), "where the last heartbeat of the primary's sentinel is kept") {
		t.Fatalf("a place that cannot be made: %v", err)
	}

	if os.Geteuid() == 0 {
		t.Skip("root reads every file: a heartbeat that cannot be read is not made here")
	}
	place, outbox := t.TempDir(), t.TempDir()
	w := NewWatcher(p, outbox, time.Now, nil)
	must(t, w.Keep(place, nil))
	word(t, outbox, sKey, 5, time.Now(), "", false)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("trigger %+v", tr)
	}
	kept := filepath.Join(place, sentinel.KeyID(pub), sentinel.HeartbeatFile)
	must(t, os.Chmod(kept, 0))
	t.Cleanup(func() { _ = os.Chmod(kept, 0o600) })
	again := NewWatcher(p, outbox, time.Now, nil)
	if err := again.Keep(place, nil); err == nil || !strings.Contains(err.Error(), "as this authority kept it") || again.hb != nil {
		t.Fatalf("a heartbeat kept that cannot be read: %v, heartbeat %+v", err, again.hb)
	}
}

// The whole of it, on the executor: the sentinel said `stopped` on the
// arming the policy names, and the authority counted that. Its tripwires
// are armed again with no policy, it seals what was planted and speaks on
// — and the authority is started again. It goes on from the word it kept:
// the policy's grace from its start, and then the failover, to the
// generation sealed before.
func TestFailoverByAnAuthorityStartedAgainAfterTheTripwiresWereArmedAgain(t *testing.T) {
	d, gen0, arming, p := armedDrill(t, 60)
	place := t.TempDir()
	executor := func(logged *lines) *Executor {
		ex, err := d.executor(p, func(cfg *Config) { cfg.LastWord, cfg.Log = place, slog.New(slog.NewTextHandler(logged, nil)) })
		must(t, err)
		return ex
	}
	// The authority, before: it runs until it has counted the sentinel's
	// word, and is stopped there.
	before, stop := context.WithCancel(context.Background())
	ran := make(chan error, 1)
	go func(ex *Executor) { _, err := ex.Run(before); ran <- err }(executor(&lines{}))
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, ok := keptIn(t, place, d.sentinelKey.Public()); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the authority kept no heartbeat")
		}
	}
	stop()
	if err := <-ran; err == nil {
		t.Fatal("the authority acted within the policy's grace")
	}

	must(t, os.WriteFile(d.canary, []byte("read by an intruder"), 0o600))
	again, err := sentinel.Rearm(sentinel.Config{Outbox: d.outbox, Key: d.sentinelKey, Wires: []sentinel.Wire{&sentinel.PathWire{Path: d.canary}}})
	must(t, err)
	writeModel(t, d.state, "weights planted by the intruder", 9, 9)
	d.runSentinel(context.Background())
	planted := d.waitChain(2)[1]
	if h, _, err := sentinel.ReadHeartbeat(d.outbox, d.sentinelKey.Public()); err != nil || h.Arming != again.Digest() {
		t.Fatalf("the sentinel's heartbeat stands on %q (%v), want the new arming %s", h.Arming, err, again.Digest())
	}

	// Started again: the grace passes from there.
	within, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var rep Report
	logged := &lines{}
	go func(ex *Executor) {
		var err error
		rep, err = ex.Run(within)
		ran <- err
	}(executor(logged))
	logged.until(t, "sentinel was stopped by its operator")
	d.time.pass(time.Minute)
	if err := <-ran; err != nil {
		t.Fatalf("started again while the sentinel speaks on an arming no policy names, the authority did not fail over: %v", err)
	}
	if rep.Status != StatusRestored || rep.Trigger.Kind != TriggerStoppedOverdue || !rep.Trigger.Kept || rep.Trigger.AliveObservedAt != nil || rep.Genome.KeyID != gen0.KeyID {
		t.Fatalf("report %+v, trigger %+v; generation 0 is %s, and what was sealed on the new arming is %s", rep, rep.Trigger, gen0.KeyID, planted.KeyID)
	}
	if got := d.restored(gen0.KeyID); got != "weights v1" {
		t.Fatalf("the standby restored %q", got)
	}
	noted := false
	for _, note := range rep.Ignored {
		noted = noted || strings.Contains(note, "it stands on the arming "+again.Digest()+"; the policy names "+arming.Digest())
	}
	if !noted {
		t.Fatalf("the report does not say whose words were not counted: %q", rep.Ignored)
	}
}
