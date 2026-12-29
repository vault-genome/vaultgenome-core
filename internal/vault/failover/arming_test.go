// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// armingA and armingB stand for the digests of two arming records.
var armingA, armingB = strings.Repeat("a", 64), strings.Repeat("b", 64)

// A policy may name the arming of the primary's sentinel: it is then v4,
// whatever else it names, and one that names none is what it was.
func TestPolicyNamesTheSentinelsArming(t *testing.T) {
	_, op := operatorKey(t)
	sPub, _ := operatorKey(t)
	base := func() Policy {
		p := testPolicy(sPub)
		p.SentinelArming = armingA
		return p
	}
	signed, err := Sign(base(), op)
	must(t, err)
	if signed.Schema != SchemaV4 || !signed.PinsArming() {
		t.Fatalf("schema %q, pins %v", signed.Schema, signed.PinsArming())
	}
	raw, err := json.Marshal(signed)
	must(t, err)
	if !strings.Contains(string(raw), `"sentinel_arming":"`+armingA+`"`) {
		t.Fatalf("policy %s", raw)
	}
	if _, err := Parse(raw, op.Public(), signed.SigningKeyID); err != nil {
		t.Fatal(err)
	}
	for what, arming := range map[string]string{"another arming": armingB, "no arming": ""} {
		if err := signed.primarySentinel().CountsArming(arming); err == nil {
			t.Errorf("%s counts under a policy that names %s", what, armingA)
		}
	}
	if err := signed.primarySentinel().CountsArming(armingA); err != nil {
		t.Fatalf("the arming the policy names: %v", err)
	}

	// A policy that names none counts a word on any arming, and on none:
	// it is the policy it always was.
	plain, err := Sign(testPolicy(sPub), op)
	must(t, err)
	if plain.Schema != Schema || plain.PinsArming() || plain.primarySentinel().CountsArming(armingA) != nil || plain.primarySentinel().CountsArming("") != nil {
		t.Fatalf("a policy that names no arming: schema %q, pins %v", plain.Schema, plain.PinsArming())
	}
	rawPlain, err := json.Marshal(plain)
	must(t, err)
	if strings.Contains(string(rawPlain), "sentinel_arming") {
		t.Fatalf("a policy that names no arming carries the field: %s", rawPlain)
	}

	for name, mutate := range map[string]func(*Policy){
		"v4 with no arming":        func(p *Policy) { p.Schema, p.SentinelArming = SchemaV4, "" },
		"an arming under v1":       func(p *Policy) { p.Schema = Schema },
		"an arming under v3":       func(p *Policy) { p.Schema = SchemaV3 },
		"upper-case hex":           func(p *Policy) { p.SentinelArming = strings.ToUpper(armingA) },
		"a digest that is short":   func(p *Policy) { p.SentinelArming = armingA[:63] },
		"a digest that is not hex": func(p *Policy) { p.SentinelArming = strings.Repeat("z", 64) },
	} {
		p := base()
		mutate(&p)
		if _, err := Sign(p, op); err == nil {
			t.Errorf("%s: signed", name)
		}
	}

	// The arming is the primary sentinel's. The standby's own sentinel is
	// armed on the standby after the restore: watched under the policy,
	// it is held to none.
	_, standbySentinel := operatorKey(t)
	two := base()
	two.Standby.Sentinel = &StandbySentinel{PublicKey: standbySentinel.Public().Bytes, Measurements: two.Standby.Measurements, AttestorPublicKey: make([]byte, 32)}
	two, err = Sign(two, op)
	must(t, err)
	if two.Schema != SchemaV4 {
		t.Fatalf("a policy that names the standby's sentinel and an arming is %q", two.Schema)
	}
	if own := two.standby().Sentinel; own == nil || own.Arming != "" || own.CountsArming(armingB) != nil {
		t.Fatalf("the standby's sentinel is held to the primary sentinel's arming: %+v", own)
	}
}

// word writes a heartbeat or, with tripped, a compromise report into
// outbox, signed by the sentinel key and standing on that arming.
func word(t *testing.T, outbox string, key *crypto.SigningKey, seq uint64, at time.Time, arming string, tripped bool) {
	t.Helper()
	last := &sentinel.Link{Generation: seq, BundleSHA256: strings.Repeat("1", 64), SealedAt: at.Add(-time.Second)}
	var (
		name string
		v    any
		err  error
	)
	if tripped {
		name = sentinel.CompromiseFile
		v, err = sentinel.SignCompromise(sentinel.Compromise{
			Sentinel: sentinel.KeyID(key.Public()), DetectedAt: at, Last: last, Arming: arming,
			Tripped: []sentinel.Trip{{Wire: "path", Target: "/canary", Got: "missing"}},
		}, key)
	} else {
		name = sentinel.HeartbeatFile
		v, err = sentinel.SignHeartbeat(sentinel.Heartbeat{
			Sentinel: sentinel.KeyID(key.Public()), Seq: seq, At: at, StartedAt: at.Add(-time.Minute), Status: sentinel.StatusWatching, Wires: 1,
			Last: last, Arming: arming,
		}, key)
	}
	must(t, err)
	raw, err := json.Marshal(v)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(outbox, name), raw, 0o644))
}

// Under a policy that names an arming, the watch counts a heartbeat and a
// compromise report only on that arming. A sentinel that goes on speaking
// on another — its tripwires were armed anew, by a start in an emptied
// outbox or by a hand that had its key — is a sentinel gone silent: the
// timeout runs from its last word on the arming the operator signed for,
// and that word is the trigger's.
func TestWatcherCountsOnlyWordsOnTheNamedArming(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	outbox := t.TempDir()
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	p := testPolicy(sKey.Public())
	p.SentinelArming = armingA

	w := NewWatcher(p, outbox, clock, nil)
	word(t, outbox, sKey, 5, now, armingA, false)
	if tr := w.Observe(); tr != nil || w.State != "watching" || w.hb.Seq != 5 {
		t.Fatalf("a heartbeat on the named arming: trigger %+v, state %q", tr, w.State)
	}

	// The sentinel speaks on, on another arming, and then on none.
	now = now.Add(10 * time.Second)
	word(t, outbox, sKey, 6, now, armingB, false)
	if tr := w.Observe(); tr != nil || w.hb.Seq != 5 {
		t.Fatalf("a heartbeat on another arming moved the watch: %+v, %+v", tr, w.hb)
	}
	now = now.Add(10 * time.Second)
	word(t, outbox, sKey, 7, now, "", false)
	if tr := w.Observe(); tr != nil || w.hb.Seq != 5 {
		t.Fatalf("a heartbeat that names no arming moved the watch: %+v, %+v", tr, w.hb)
	}
	want := []string{
		sentinel.HeartbeatFile + ": it stands on the arming " + armingB + "; the policy names " + armingA,
		sentinel.HeartbeatFile + ": it names no arming of the sentinel; the policy counts only what is said on the arming " + armingA,
	}
	if strings.Join(w.Ignored, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ignored %q, want %q", w.Ignored, want)
	}

	// A compromise report on another arming is no report of the sentinel
	// the operator armed: it is noted, and is no trigger.
	word(t, outbox, sKey, 7, now, armingB, true)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("a compromise report on another arming is a trigger: %+v", tr)
	}
	if len(w.Ignored) != 3 || !strings.HasPrefix(w.Ignored[2], sentinel.CompromiseFile+": it stands on the arming "+armingB) {
		t.Fatalf("ignored %q", w.Ignored)
	}

	// Thirty seconds after the last word that counted: silence.
	now = now.Add(11 * time.Second)
	tr := w.Observe()
	if tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != 5 || tr.Heartbeat.Arming != armingA || tr.reportedLast().Generation != 5 {
		t.Fatalf("trigger %+v; the last word on the named arming is heartbeat 5", tr)
	}
	if len(tr.Ignored) != 3 {
		t.Fatalf("the trigger does not carry what was ignored: %q", tr.Ignored)
	}

	// On the named arming the report is the trigger it always was.
	w = NewWatcher(p, outbox, clock, nil)
	word(t, outbox, sKey, 8, now, armingA, true)
	if tr := w.Observe(); tr == nil || tr.Kind != TriggerCompromise || tr.Compromise == nil || tr.Compromise.Arming != armingA {
		t.Fatalf("a compromise report on the named arming: %+v", tr)
	}

	// A policy that names no arming counts every word.
	plain := NewWatcher(testPolicy(sKey.Public()), outbox, clock, nil)
	must(t, os.Remove(filepath.Join(outbox, sentinel.CompromiseFile)))
	word(t, outbox, sKey, 9, now, armingB, false)
	if tr := plain.Observe(); tr != nil || plain.hb.Seq != 9 || len(plain.Ignored) != 0 {
		t.Fatalf("a policy that names no arming: %+v, ignored %q", tr, plain.Ignored)
	}
}

// The sentinel is stopped, a tripwire is changed while it is down, and it
// is started again: it holds the tripwire to what it was armed with, and
// reports. The authority fails over to the last generation sealed before
// — what was changed with the tripwire is not sealed, and not restored.
func TestFailoverWhenATripwireChangedWhileTheSentinelWasDown(t *testing.T) {
	d := newDrill(t, 1.5, -2)
	first, stop := context.WithCancel(context.Background())
	results := d.runSentinel(first)
	chain := d.waitChain(1)
	stop()
	if res := <-results; res.Outcome != sentinel.OutcomeStopped {
		t.Fatalf("sentinel %+v", res)
	}
	arming, _, err := sentinel.ReadArming(d.outbox, d.sentinelKey.Public())
	must(t, err)

	// The policy names the arming, as the operator's does.
	p := d.policy(func(p *Policy) { p.SentinelArming = arming.Digest() })

	// While the sentinel is down: the canary is touched, the model changed.
	must(t, os.WriteFile(d.canary, []byte("read by an intruder"), 0o600))
	writeModel(t, d.state, "weights planted by the intruder", 9, 9)

	res := <-d.runSentinel(context.Background())
	if res.Outcome != sentinel.OutcomeCompromised || len(res.Compromise.Tripped) != 1 || res.Compromise.Tripped[0].Target != d.canary ||
		res.Compromise.Arming != arming.Digest() || res.Last == nil || res.Last.Generation != 0 {
		t.Fatalf("the sentinel started again: %+v", res)
	}
	if got := d.waitChain(1); len(got) != 1 {
		t.Fatalf("what the intruder planted was sealed: %d generations", len(got))
	}

	ex, err := d.executor(p)
	must(t, err)
	rep, err := ex.Run(context.Background())
	must(t, err)
	if rep.Status != StatusRestored || rep.Trigger.Kind != TriggerCompromise || rep.Trigger.Tripped[0].Target != d.canary || rep.Genome.KeyID != chain[0].KeyID {
		t.Fatalf("report %+v", rep)
	}
	if got := d.restored(chain[0].KeyID); got != "weights v1" {
		t.Fatalf("the standby restored %q", got)
	}
}

// armedDrill runs the drill's sentinel to its first generation, stops it,
// and returns that generation, its arming, and a policy that names the
// arming and stands the authority down for graceSeconds, and no longer, on
// a sentinel that said `stopped` — as the operator's does.
func armedDrill(t *testing.T, graceSeconds int64) (*drill, sentinel.SealRecord, sentinel.Arming, Policy) {
	t.Helper()
	d := newDrill(t, 1.5, -2)
	first, stop := context.WithCancel(context.Background())
	results := d.runSentinel(first)
	chain := d.waitChain(1)
	stop()
	if res := <-results; res.Outcome != sentinel.OutcomeStopped {
		t.Fatalf("sentinel %+v", res)
	}
	arming, _, err := sentinel.ReadArming(d.outbox, d.sentinelKey.Public())
	must(t, err)
	return d, chain[0], arming, d.policy(func(p *Policy) { p.SentinelArming, p.Triggers.StoppedGraceSeconds = arming.Digest(), graceSeconds })
}

// The record of what the tripwires were armed with is taken away while
// the sentinel is down. It does not start: it does not arm them anew on
// what it finds. To the authority that is a sentinel that did not come
// back, and it fails over to what was sealed before.
func TestFailoverWhenTheArmingRecordIsGone(t *testing.T) {
	d, gen0, _, p := armedDrill(t, 1)
	must(t, os.Remove(filepath.Join(d.outbox, sentinel.ArmingFile)))
	must(t, os.WriteFile(d.canary, []byte("read by an intruder"), 0o600))
	_, err := sentinel.New(sentinel.Config{
		Source: dirSource{d.state}, Outbox: d.outbox, Escrow: d.escrow.PublicKey(), Key: d.sentinelKey,
		Wires: []sentinel.Wire{&sentinel.PathWire{Path: d.canary}}, Interval: 20 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "no arming record") {
		t.Fatalf("a sentinel started where its arming record is gone: %v", err)
	}

	ex, err := d.executor(p)
	must(t, err)
	rep, err := ex.Run(context.Background())
	must(t, err)
	if rep.Status != StatusRestored || rep.Trigger.Kind != TriggerStoppedOverdue || rep.Genome.KeyID != gen0.KeyID {
		t.Fatalf("report %+v", rep)
	}
	if got := d.restored(gen0.KeyID); got != "weights v1" {
		t.Fatalf("the standby restored %q", got)
	}
}

// The tripwires are armed again — the command is the operator's, and here
// it is run by whoever has the sentinel's key — and no policy names the
// new arming. The sentinel watches on and says so in every heartbeat; to
// the authority, under the policy that names the arming the operator
// signed for, it never came back. What it seals from then on comes after
// its last word that counted, and is not what is restored.
func TestFailoverWhenTheTripwiresWereArmedAgainWithoutAPolicy(t *testing.T) {
	d, gen0, arming, p := armedDrill(t, 60)
	logged := &lines{}
	ex, err := d.executor(p, func(cfg *Config) { cfg.Log = slog.New(slog.NewTextHandler(logged, nil)) })
	must(t, err)
	reports := make(chan Report, 1)
	go func() {
		rep, err := ex.Run(context.Background())
		if err != nil {
			t.Errorf("executor: %v", err)
		}
		reports <- rep
	}()
	// The authority is watching: the sentinel's last word to it is that it
	// was stopped, on the arming the policy names.
	logged.until(t, "sentinel was stopped by its operator")

	must(t, os.WriteFile(d.canary, []byte("read by an intruder"), 0o600))
	again, err := sentinel.Rearm(sentinel.Config{Outbox: d.outbox, Key: d.sentinelKey, Wires: []sentinel.Wire{&sentinel.PathWire{Path: d.canary}}})
	must(t, err)
	if again.Replaces != arming.Digest() || again.Digest() == arming.Digest() {
		t.Fatalf("the new arming %s replaces %s; the first was %s", again.Digest(), again.Replaces, arming.Digest())
	}
	writeModel(t, d.state, "weights planted by the intruder", 9, 9)
	d.runSentinel(context.Background())
	planted := d.waitChain(2)[1]
	d.time.pass(time.Minute) // the policy's grace, with the sentinel speaking on its new arming

	rep := <-reports
	if rep.Status != StatusRestored || rep.Trigger.Kind != TriggerStoppedOverdue || rep.Genome.KeyID != gen0.KeyID {
		t.Fatalf("report %+v; generation 0 is %s, and what was sealed on the new arming is %s", rep, gen0.KeyID, planted.KeyID)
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

	// Under a policy that names the new arming, the same sentinel is alive:
	// that is the operator's signature on the change.
	signed := p
	signed.Schema, signed.Signature, signed.Serial, signed.SentinelArming = "", nil, p.Serial+1, again.Digest()
	signed, err = Sign(signed, d.operator)
	must(t, err)
	w := NewWatcher(signed, d.outbox, time.Now, nil)
	if tr := w.Observe(); tr != nil || w.State != "watching" {
		t.Fatalf("under a policy that names the new arming: trigger %+v, state %q, ignored %q", tr, w.State, w.Ignored)
	}
}

// Under custodians: the sentinel is stopped, its tripwires are armed again
// by whoever holds its key, and it seals what was planted meanwhile. The
// policy names the arming the operator signed for. To each custodian the
// sentinel's last word is the last it said on that arming; the generation
// sealed afterwards is after that word, and no custodian vouches for it —
// though the standby holds it whole, and holds a later heartbeat that
// names it. The standby steps back, and the last generation sealed on the
// arming the policy names is restored.
func TestCustodians_WhatWasSealedOnAnotherArmingIsNotRestored(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	first, stop := context.WithCancel(context.Background())
	results := q.sentinel(first)
	q.waitChain(1)
	writeModel(t, q.state, "weights v2", 1.5, -2)
	chain := q.waitChain(2)
	arming, _, err := sentinel.ReadArming(q.outbox, q.sentinelKey.Public())
	must(t, err)
	q.resign(func(p *Policy) {
		p.SentinelArming = arming.Digest()
		p.Triggers.StoppedGraceSeconds, p.Triggers.HeartbeatTimeoutSeconds = 60, 30
	})
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)

	var planted sentinel.SealRecord
	which := []int{1, 3}
	reports, errs := q.runThen(func() {
		// The custodians watch a sentinel that is alive on its arming.
		time.Sleep(200 * time.Millisecond)
		for _, i := range which {
			if q.did(i, audit_event.KindFailoverDecided) {
				t.Errorf("custodian %d decided while the sentinel was alive on the arming the policy names", i)
			}
		}
		stop()
		if res := <-results; res.Outcome != sentinel.OutcomeStopped {
			t.Errorf("sentinel %+v", res)
		}
		// Each custodian reads that the sentinel was stopped before it is
		// armed again: the heartbeat that says so is its last word on the
		// arming the policy names, and the heartbeats of the arming after
		// it, which take its place in the outbox, are no words of that
		// sentinel. A custodian that looked only after the arming would
		// never read the word, and would fail over when the heartbeat times
		// out instead.
		for _, i := range which {
			q.until(fmt.Sprintf("custodian %d's reading that the sentinel was stopped", i), func() bool {
				return strings.Contains(q.custodians[i-1].log.String(), "sentinel was stopped by its operator")
			})
		}
		must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
		again, err := sentinel.Rearm(sentinel.Config{Outbox: q.outbox, Key: q.sentinelKey, Wires: []sentinel.Wire{&sentinel.PathWire{Path: q.canary}}})
		must(t, err)
		writeModel(t, q.state, "weights planted by the intruder", 9, 9)
		rearmed := q.sentinel(context.Background())
		planted = q.waitChain(3)[2]
		if h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public()); err != nil || h.Arming != again.Digest() {
			t.Errorf("the sentinel armed again speaks on %q (%v); its new arming is %s", h.Arming, err, again.Digest())
		}
		// And then it reports, on its new arming, naming what it sealed
		// there as the last: the standby's copy of the outbox holds a later
		// heartbeat and a compromise report, and neither is a word of the
		// sentinel the operator armed.
		must(t, os.WriteFile(q.canary, []byte("touched again"), 0o600))
		if res := <-rearmed; res.Outcome != sentinel.OutcomeCompromised || res.Compromise.Arming != again.Digest() || res.Last.Generation != planted.Generation {
			t.Errorf("the sentinel armed again: %+v", res)
		}
		q.pass(time.Minute) // the policy's grace
	}, which...)
	for n, err := range errs {
		if err != nil || reports[n].Trigger.Kind != TriggerStoppedOverdue {
			t.Fatalf("custodian %d: %+v, %v", which[n], reports[n], err)
		}
	}
	q.steppedBackFrom(reports, which, planted, chain[1], "is after generation 1, the last the sentinel names")
	if got := q.restored(chain[1].KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
	if _, err := os.Stat(filepath.Join(q.restores, planted.KeyID)); !os.IsNotExist(err) {
		t.Fatalf("what was sealed on the other arming was restored: %v", err)
	}
}

// A custodian tends its shares by the sentinel's heartbeat, and only by
// one that counts under the policy: of a generation that a heartbeat on
// another arming names it takes no share, and its word says nothing of
// it. What it held before it keeps.
func TestKeeper_TakesNothingNamedOnAnotherArming(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	first, stop := context.WithCancel(context.Background())
	results := q.sentinel(first)
	q.next(ks, 1, "weights v1")
	tend(t, ks...)
	arming, _, err := sentinel.ReadArming(q.outbox, q.sentinelKey.Public())
	must(t, err)
	q.resign(func(p *Policy) { p.SentinelArming = arming.Digest() })
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	k := q.keeper(1, clock)
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0) || len(w.Faults) != 0 {
		t.Fatalf("custodian one's word on the arming the policy names: %+v", w)
	}

	recorded := fmt.Sprint(q.custodians[0].audit.kinds())
	stop()
	<-results
	again, err := sentinel.Rearm(sentinel.Config{Outbox: q.outbox, Key: q.sentinelKey, Wires: []sentinel.Wire{&sentinel.PathWire{Path: q.canary}}})
	must(t, err)
	writeModel(t, q.state, "weights planted by the intruder", 9, 9)
	q.sentinel(context.Background())
	q.waitChain(2)
	deadline := time.Now().Add(10 * time.Second)
	for {
		h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
		if err == nil && h.Arming == again.Digest() && h.Last != nil && h.Last.Generation == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no heartbeat on the new arming names generation 1: %+v, %v", h, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Without a heartbeat that counts, nothing in the copy of the outbox is
	// the sentinel's to this custodian: its word names no share — least of
	// all one of generation 1 — and it puts nothing on its record: no share
	// held, no fault, no key destroyed.
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); len(w.Held) != 0 || len(w.Faults) != 0 {
		t.Fatalf("custodian one's word after a heartbeat on another arming named generation 1: %+v", w)
	}
	if got := fmt.Sprint(q.custodians[0].audit.kinds()); got != recorded {
		t.Fatalf("under a heartbeat on another arming custodian one's record went from %s to %s", recorded, got)
	}

	// What it held before, it holds still: under a policy that names the
	// new arming the sentinel's heartbeat counts again, and the custodian's
	// word names its share of generation 0.
	q.resign(func(p *Policy) { p.SentinelArming = again.Digest() })
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	k = q.keeper(1, clock)
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); !slices.Contains(heldGenerations(w), 0) {
		t.Fatalf("custodian one's word under a policy that names the new arming: %+v", w)
	}
}
