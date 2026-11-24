// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A sentinel that is started again holds what it finds in its outbox to
// what it said there last under its own signature: its newest heartbeat,
// and its newest record. A file that is gone, or an older one in its
// place, is not taken for the state — the sentinel does not start, and
// says what it found. Before this was built it took what it found: a
// closed outbox opened again, generations sealed a second time under
// their numbers, the policy's own custodians dealt to after a replacement,
// an arming the operator had replaced stood on again.

// An outbox whose last heartbeat says that a tripwire fired stays closed
// when the compromise report is taken out of it.
func TestAnOutboxItsLastHeartbeatClosedStaysClosed(t *testing.T) {
	r := newRig(t)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	wire := func() Wire { return &PathWire{Path: canary} }
	s := r.sentinel(wire())
	r.tickFor(s, 3*time.Second)
	write(t, canary, "touched")
	if res, done := r.tickFor(s, 0); !done || res.Outcome != OutcomeCompromised {
		t.Fatalf("the canary was touched: %+v (done %v)", res, done)
	}
	if h := r.heartbeat(); h.Status != StatusCompromised {
		t.Fatalf("the last heartbeat says %q", h.Status)
	}
	if _, err := New(r.config(wire())); err == nil || !strings.Contains(err.Error(), "this outbox is closed") {
		t.Fatalf("a start in an outbox a compromise report closed: %v", err)
	}
	// The report is taken out, and the canary put back as it was.
	must(t, os.Remove(filepath.Join(r.outbox, CompromiseFile)))
	write(t, canary, "do not touch")
	if _, err := New(r.config(wire())); err == nil || !strings.Contains(err.Error(), "this outbox is closed") || !strings.Contains(err.Error(), "its last heartbeat says that a tripwire fired") {
		t.Fatalf("a start in an outbox whose compromise report was taken out: %v", err)
	}
}

// The generation its last heartbeat names is in the outbox, or the
// sentinel does not start: with the newest records taken out it would seal
// the next state under a number it has used, a second record of that
// generation under its signature. A chain that is ahead of the heartbeat —
// the sentinel stopped between a seal and the heartbeat that names it — is
// no loss, and it goes on from it.
func TestAStartIsHeldToTheGenerationItsLastHeartbeatNames(t *testing.T) {
	r := newRig(t)
	s := r.sentinel()
	r.tickFor(s, 3*time.Second)
	hb := filepath.Join(r.outbox, HeartbeatFile)
	early := mustRead(t, hb)
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v2")
	r.tickFor(s, 3*time.Second)
	last := r.heartbeat()
	if n := len(r.chain()); n != 2 || last.Last == nil || last.Last.Generation != 1 {
		t.Fatalf("%d generations; the heartbeat names %+v", n, last.Last)
	}
	latest := mustRead(t, hb)
	first, second := filepath.Join(r.outbox, RecordName(0)), filepath.Join(r.outbox, RecordName(1))
	rec0, rec1 := mustRead(t, first), mustRead(t, second)
	refused := func(when string) {
		t.Helper()
		if _, err := New(r.config()); err == nil || !strings.Contains(err.Error(), "its last heartbeat names generation 1") || !strings.Contains(err.Error(), "does not seal a generation a second time") {
			t.Fatalf("a start %s: %v", when, err)
		}
	}
	// The newest record is taken out of the outbox; then every record.
	must(t, os.Remove(second))
	refused("with the newest record taken out")
	must(t, os.Remove(first))
	refused("with every record taken out")
	must(t, os.WriteFile(first, rec0, 0o644))
	must(t, os.WriteFile(second, rec1, 0o644))
	again, err := New(r.config())
	must(t, err)
	r.tickFor(again, 0)
	if h := r.heartbeat(); h.Seq != last.Seq+1 || len(r.chain()) != 2 {
		t.Fatalf("started again with its records back: heartbeat %d after %d, %d generations", h.Seq, last.Seq, len(r.chain()))
	}

	// The chain ahead of the heartbeat: the heartbeat of before the second
	// generation stands where the last one did.
	must(t, os.WriteFile(hb, early, 0o644))
	if h := r.heartbeat(); h.Last == nil || h.Last.Generation != 0 {
		t.Fatalf("the earlier heartbeat names %+v", h.Last)
	}
	ahead, err := New(r.config())
	if err != nil {
		t.Fatalf("a start with the chain ahead of the heartbeat: %v", err)
	}
	r.tickFor(ahead, 0)
	if h := r.heartbeat(); h.Last == nil || h.Last.Generation != 1 || len(r.chain()) != 2 {
		t.Fatalf("it goes on from generation %+v, with %d generations", h.Last, len(r.chain()))
	}

	// Another record of the generation the heartbeat names. Generation 1 is
	// sealed a second time, of another state — its record gone, and the
	// heartbeat of before it where the last one stood —, and the heartbeat
	// that names the first generation 1 is put back: the sentinel does not
	// go on from a record that is not the one it named.
	named := mustRead(t, hb)
	must(t, os.Remove(second))
	must(t, os.WriteFile(hb, early, 0o644))
	fork, err := New(r.config())
	must(t, err)
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v3")
	r.tickFor(fork, 3*time.Second)
	if chain := r.chain(); len(chain) != 2 || chain[1].BundleSHA256 == last.Last.BundleSHA256 {
		t.Fatalf("generation 1 sealed a second time: %d generations, the newest the bundle %s", len(chain), chain[len(chain)-1].BundleSHA256)
	}
	must(t, os.WriteFile(hb, named, 0o644))
	if _, err := New(r.config()); err == nil || !strings.Contains(err.Error(), "its last heartbeat names generation 1 as the bundle") || !strings.Contains(err.Error(), "does not go on from another record than its own") {
		t.Fatalf("a start on another record of the generation its heartbeat names: %v", err)
	}
	_ = latest
}

// A sentinel that deals to a set a lineage shows does not go back to an
// earlier set when the lineage is gone from its outbox, or an earlier one
// stands in its place: its last heartbeat names the re-dealing its set
// came by, and so does its newest record.
func TestAStartDoesNotGoBackToAnEarlierSetOfCustodians(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1])
	r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	sets := map[string]InForce{
		"one": r.in([]string{firstRedealing}, c1, c2, reserve),
		"two": r.in([]string{firstRedealing, secondRedealing}, c1, c2, reserve),
	}
	cfg, lineages := r.told(2, pubs[:3], sets)
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	hb, file := filepath.Join(r.outbox, HeartbeatFile), filepath.Join(r.outbox, LineageFile(testPolicySerial))
	before := mustRead(t, hb)
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	lineages.put(c1.endpoint(), []byte("one"))
	s.AskCustodians(context.Background())
	gen1 := r.sealNext(s, "weights v3")
	if gen1.Custody.InForce != firstRedealing || r.heartbeat().Custody.InForce != firstRedealing {
		t.Fatalf("generation 1 is dealt to the set named %q; the heartbeat names %q", gen1.Custody.InForce, r.heartbeat().Custody.InForce)
	}
	after := mustRead(t, hb)
	refused := func(when, named string) {
		t.Helper()
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "does not go back to an earlier set by itself") || !strings.Contains(err.Error(), named) {
			t.Fatalf("a start %s: %v", when, err)
		}
	}
	// The lineage is taken out of the outbox: the sentinel would deal to
	// the custodians the policy names, the machine that was replaced among
	// them.
	must(t, os.Remove(file))
	refused("with the lineage taken out", "its last heartbeat names the re-dealing "+firstRedealing)
	// With the heartbeat of before the replacement where the last one
	// stood — the chain is ahead of it —, the newest record names the
	// re-dealing still.
	must(t, os.WriteFile(hb, before, 0o644))
	refused("with the lineage taken out and an earlier heartbeat", "the record of generation 1 names the re-dealing "+firstRedealing)
	must(t, os.WriteFile(hb, after, 0o644))
	must(t, os.WriteFile(file, []byte("one"), 0o644))
	again, err := New(cfg)
	must(t, err)

	// A later lineage is taken, and the earlier one put back in its place.
	r.sayAt(c1, 1, again.ID(), secondRedealing, holds(gen0, gen1))
	lineages.put(c1.endpoint(), []byte("two"))
	again.AskCustodians(context.Background())
	r.tickFor(again, 0)
	if h := r.heartbeat().Custody; h.InForce != secondRedealing || string(mustRead(t, file)) != "two" {
		t.Fatalf("the heartbeat names %q; the outbox holds the lineage %q", h.InForce, mustRead(t, file))
	}
	must(t, os.WriteFile(file, []byte("one"), 0o644))
	refused("with an earlier lineage put back", "its last heartbeat names the re-dealing "+secondRedealing)
	must(t, os.WriteFile(file, []byte("two"), 0o644))
	if _, err := New(cfg); err != nil {
		t.Fatalf("a start with its lineage back: %v", err)
	}

	// What its heartbeat and its newest record name is a re-dealing under
	// the policy they were written under. Under the operator's next policy
	// the sentinel starts from that policy's own custodians, and nothing of
	// the policy before is held against it; nor is a record under a policy
	// of the same serial and another digest.
	under := func(serial uint64, digest string) Config {
		next := cfg
		custody := *cfg.Custody
		custody.PolicySerial, custody.PolicySHA256 = serial, digest
		next.Custody = &custody
		return next
	}
	other := strings.Repeat("cd", 32)
	started, err := New(under(testPolicySerial+1, other))
	if err != nil {
		t.Fatalf("a start under the operator's next policy: %v", err)
	}
	if by := started.custody.by(); by != "" {
		t.Fatalf("under the next policy the sentinel deals to a set that came by %q", by)
	}
	must(t, os.Remove(file))
	must(t, os.WriteFile(hb, before, 0o644))
	if _, err := New(under(testPolicySerial, other)); err != nil {
		t.Fatalf("a start under a policy of the same serial and another digest, its newest record of the policy before: %v", err)
	}
}

// An arming older than the one its last heartbeat names is not stood on:
// the operator replaced it, and what the tripwires were armed with then is
// what an intruder may have put back with it. The operator's rearm is
// stood on — it names the arming the heartbeat names as the one it
// replaces, whatever the clock said when it was made.
func TestAnArmingOlderThanItsLastHeartbeatNamesIsNotStoodOn(t *testing.T) {
	r := newRig(t)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	wire := func() Wire { return &PathWire{Path: canary} }
	s := r.sentinel(wire())
	r.tickFor(s, 3*time.Second)
	file := filepath.Join(r.outbox, ArmingFile)
	first := mustRead(t, file)
	must(t, s.heartbeat(StatusStopped))
	write(t, canary, "rotated by the operator")
	r.clock.advance(time.Minute)
	a, err := Rearm(r.config(wire()))
	must(t, err)
	s, err = New(r.config(wire()))
	must(t, err)
	r.tickFor(s, 2*time.Second)
	if h := r.heartbeat(); h.Arming != a.Digest() {
		t.Fatalf("the heartbeat names the arming %s after the rearm to %s", h.Arming, a.Digest())
	}
	second := mustRead(t, file)

	// The first arming is put back where the second stands, and the canary
	// as it was armed then.
	must(t, os.WriteFile(file, first, 0o644))
	write(t, canary, "do not touch")
	if _, err := New(r.config(wire())); err == nil || !strings.Contains(err.Error(), "is older than its last heartbeat, which names another") {
		t.Fatalf("a start on an arming the operator had replaced: %v", err)
	}
	must(t, os.WriteFile(file, second, 0o644))
	write(t, canary, "rotated by the operator")
	s, err = New(r.config(wire()))
	must(t, err)
	r.tickFor(s, time.Second)

	// The operator's next rearm, on a machine whose clock was set back: it
	// names the arming it replaces, and that is the one the heartbeat names.
	must(t, s.heartbeat(StatusStopped))
	r.clock.advance(-time.Hour)
	b, err := Rearm(r.config(wire()))
	must(t, err)
	if h := r.heartbeat(); b.Replaces != a.Digest() || !b.ArmedAt.Before(h.At) {
		t.Fatalf("the arming %+v was to replace %s, earlier by its clock than the heartbeat of %s", b, a.Digest(), h.At)
	}
	started, err := New(r.config(wire()))
	if err != nil || started.Arming() != b.Digest() {
		t.Fatalf("a start on the operator's rearm, made with the clock set back: %v", err)
	}
}

// An outbox that holds generations of the sentinel and no heartbeat of its
// own is one whose last word is gone: what it said last — that a tripwire
// fired, which generation was its newest, which set it dealt to — cannot
// be held to anything, and its custodians count no heartbeat whose number
// starts over. It does not start there; nor where the heartbeat is
// another's.
func TestAnOutboxWithoutItsHeartbeatIsNotStartedIn(t *testing.T) {
	r := newRig(t)
	r.tickFor(r.sentinel(), 3*time.Second)
	if n := len(r.chain()); n != 1 {
		t.Fatalf("%d generations", n)
	}
	hb := filepath.Join(r.outbox, HeartbeatFile)
	last := mustRead(t, hb)
	must(t, os.Remove(hb))
	if _, err := New(r.config()); err == nil || !strings.Contains(err.Error(), "holds generations of this sentinel and no heartbeat of its own") {
		t.Fatalf("a start where the heartbeat is gone: %v", err)
	}
	other := newRig(t)
	other.tickFor(other.sentinel(), 0)
	foreign := mustRead(t, filepath.Join(other.outbox, HeartbeatFile))
	must(t, os.WriteFile(hb, foreign, 0o644))
	if _, err := New(r.config()); err == nil || !strings.Contains(err.Error(), "holds a heartbeat that is not this sentinel's") {
		t.Fatalf("a start where the heartbeat is another sentinel's: %v", err)
	}
	must(t, os.WriteFile(hb, last, 0o644))
	if _, err := New(r.config()); err != nil {
		t.Fatalf("a start with its heartbeat back: %v", err)
	}
	// Where it has sealed nothing yet, another sentinel's heartbeat is
	// refused as well: it would be written over.
	fresh := newRig(t)
	must(t, os.MkdirAll(fresh.outbox, 0o755))
	must(t, os.WriteFile(filepath.Join(fresh.outbox, HeartbeatFile), foreign, 0o644))
	if _, err := New(fresh.config()); err == nil || !strings.Contains(err.Error(), "holds a heartbeat that is not this sentinel's") {
		t.Fatalf("a start in an outbox that holds another sentinel's heartbeat: %v", err)
	}
}

// Nothing is sealed before the sentinel's first heartbeat is in its
// outbox: an outbox that holds a generation holds a heartbeat, which is
// what a start is held to.
func TestNothingIsSealedBeforeTheFirstHeartbeat(t *testing.T) {
	r := newRig(t)
	cfg := r.config()
	cfg.Settle = 0
	s, err := New(cfg)
	must(t, err)
	_, _, err = s.tick()
	must(t, err)
	if n, h := len(r.chain()), r.heartbeat(); n != 0 || h.Seq != 1 || h.Last != nil {
		t.Fatalf("at its first tick the sentinel sealed %d generations; its heartbeat is %d and names %+v", n, h.Seq, h.Last)
	}
	r.clock.advance(time.Second)
	_, _, err = s.tick()
	must(t, err)
	if n, h := len(r.chain()), r.heartbeat(); n != 1 || h.Seq != 2 || h.Last == nil || h.Last.Generation != 0 {
		t.Fatalf("at its second tick: %d generations; its heartbeat is %d and names %+v", n, h.Seq, h.Last)
	}
}
