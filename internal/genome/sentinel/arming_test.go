// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A sentinel that is started again holds its tripwires to what it was
// armed with, not to what it finds. A canary that was changed while the
// sentinel was down — a crash, a reboot, another hand — fires at the first
// tick: the report names it, and the state changed with it is not sealed.
func TestATripwireChangedWhileTheSentinelWasDownFires(t *testing.T) {
	r := newRig(t)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	armed, err := pathDigest(canary)
	must(t, err)
	r.tickFor(r.sentinel(&PathWire{Path: canary}), 3*time.Second)
	sealed := r.chain()
	if len(sealed) != 1 {
		t.Fatalf("chain %+v", sealed)
	}

	// The sentinel is down. The canary is changed, and so is the state.
	write(t, canary, "touched while nobody watched")
	write(t, filepath.Join(r.state, "adapter.safetensors"), "tampered")
	r.clock.advance(10 * time.Second)

	s, err := New(r.config(&PathWire{Path: canary}))
	must(t, err)
	res, done := r.tickFor(s, 0)
	if !done || res.Outcome != OutcomeCompromised || res.Compromise == nil {
		t.Fatalf("a sentinel started again over a changed canary: %+v (done %v); it took what it found for its baseline", res, done)
	}
	c, _, err := ReadCompromise(r.outbox, r.pub)
	must(t, err)
	if len(c.Tripped) != 1 || c.Tripped[0].Wire != "path" || c.Tripped[0].Target != canary || c.Tripped[0].Want != armed || c.Tripped[0].Got == armed {
		t.Fatalf("the report %+v; the canary was armed at %s", c.Tripped, armed)
	}
	if c.Last == nil || c.Last.BundleSHA256 != sealed[0].BundleSHA256 {
		t.Fatalf("the report names %+v; the last generation sealed before it is %s", c.Last, sealed[0].BundleSHA256)
	}
	if n := len(r.chain()); n != 1 {
		t.Fatalf("the state changed while the sentinel was down was sealed: %d generations", n)
	}
}

// arming reads the arming record of the rig's outbox.
func (r *rig) arming() Arming {
	r.t.Helper()
	a, _, err := ReadArming(r.outbox, r.pub)
	must(r.t, err)
	return a
}

// The first start in an outbox arms the tripwires on what it finds and
// puts that on record, under the sentinel's key and its chip's report;
// every heartbeat names that arming, and so does the compromise report.
// Started again, the sentinel stands on the same arming and writes no
// other.
func TestTheArmingIsOnRecordAndEveryWordNamesIt(t *testing.T) {
	r := newRig(t)
	primary, verifier := simulatedPrimary(t, "primary-v1")
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	want, err := pathDigest(canary)
	must(t, err)
	probe := &ProbeWire{Argv: []string{"test", "-f", canary}}
	cfg := r.config(&PathWire{Path: canary}, probe)
	cfg.Attestor, cfg.AttestorKind = primary, tee.ProviderSimulated
	s, err := New(cfg)
	must(t, err)

	a := r.arming()
	if a.Schema != ArmingSchema || a.Sentinel != s.ID() || !a.ArmedAt.Equal(r.clock.now()) || a.Replaces != "" || len(a.Wires) != 2 {
		t.Fatalf("the arming record %+v", a)
	}
	if w := a.Wires[0]; w.Wire != "path" || w.Target != canary || w.Baseline != want || len(w.Argv) != 0 {
		t.Fatalf("the armed path %+v, want %s at %s", w, canary, want)
	}
	if w := a.Wires[1]; w.Wire != "probe" || w.Target != "test -f "+canary || w.Baseline != "" || strings.Join(w.Argv, "|") != "test|-f|"+canary {
		t.Fatalf("the armed probe %+v", w)
	}
	if m, err := a.Attested(verifier); err != nil || !m.Equal(primary.Measurement()) {
		t.Fatalf("the arming record is attested %x: %v", m, err)
	}
	if s.Arming() != a.Digest() || !hexDigestRE.MatchString(a.Digest()) {
		t.Fatalf("the sentinel stands on %q; the record's digest is %q", s.Arming(), a.Digest())
	}

	r.tickFor(s, 3*time.Second)
	if h := r.heartbeat(); h.Schema != HeartbeatSchemaV3 || h.Arming != a.Digest() || h.Wires != 2 {
		t.Fatalf("heartbeat %+v; the arming is %s", h, a.Digest())
	}

	// Started again — the clock has moved, the wires are given in another
	// order — it stands on the arming it finds, and writes none.
	before, err := os.ReadFile(filepath.Join(r.outbox, ArmingFile))
	must(t, err)
	r.clock.advance(time.Hour)
	cfg = r.config(&ProbeWire{Argv: []string{"test", "-f", canary}}, &PathWire{Path: canary})
	cfg.Attestor, cfg.AttestorKind = primary, tee.ProviderSimulated
	s, err = New(cfg)
	must(t, err)
	after, err := os.ReadFile(filepath.Join(r.outbox, ArmingFile))
	must(t, err)
	if !bytes.Equal(before, after) || s.Arming() != a.Digest() {
		t.Fatalf("a second start wrote another arming record, or stands on %s", s.Arming())
	}
	if _, done := r.tickFor(s, 2*time.Second); done {
		t.Fatal("a sentinel started again over untouched wires fired")
	}

	// The compromise report names the arming the sentinel stood on.
	write(t, canary, "touched")
	res, done := r.tickFor(s, 0)
	if !done || res.Compromise == nil {
		t.Fatalf("result %+v", res)
	}
	c, _, err := ReadCompromise(r.outbox, r.pub)
	must(t, err)
	if c.Schema != CompromiseSchemaV2 || c.Arming != a.Digest() {
		t.Fatalf("the compromise report %+v; the arming is %s", c, a.Digest())
	}
}

// What a start is not allowed to do with the tripwires: arm them anew
// where the record of what they were armed with is gone or does not
// verify, take one out, or put one in. Each is the operator's to change,
// and a sentinel that does not start is silent — which is a failover.
func TestAStartDoesNotChangeTheArming(t *testing.T) {
	canaries := t.TempDir()
	one, two := filepath.Join(canaries, "one"), filepath.Join(canaries, "two")
	write(t, one, "do not touch")
	write(t, two, "nor this")
	run := func(t *testing.T) *rig {
		t.Helper()
		r := newRig(t)
		r.tickFor(r.sentinel(&PathWire{Path: one}, &ProbeWire{Argv: []string{"true"}}), 3*time.Second)
		return r
	}
	refused := func(t *testing.T, r *rig, why string, wires ...Wire) {
		t.Helper()
		before := r.heartbeat().Seq
		if _, err := New(r.config(wires...)); err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("want a refusal that says %q, got %v", why, err)
		}
		if r.heartbeat().Seq != before {
			t.Fatal("a sentinel that did not start wrote a heartbeat")
		}
	}
	same := func() []Wire { return []Wire{&PathWire{Path: one}, &ProbeWire{Argv: []string{"true"}}} }

	t.Run("the arming record is gone", func(t *testing.T) {
		r := run(t)
		must(t, os.Remove(filepath.Join(r.outbox, ArmingFile)))
		refused(t, r, "no arming record", same()...)
		if _, err := os.Stat(filepath.Join(r.outbox, ArmingFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a start put an arming record where there was none: %v", err)
		}
		// Nor with its seal records gone as well, while its heartbeat stands:
		// the heartbeat names a generation the outbox holds no more, and a
		// start is refused by that before it looks at the tripwires.
		for name := range outboxFiles(t, r.outbox) {
			if name != HeartbeatFile {
				must(t, os.Remove(filepath.Join(r.outbox, name)))
			}
		}
		refused(t, r, "its last heartbeat names generation 0", same()...)
	})
	t.Run("the arming record is gone where nothing was sealed", func(t *testing.T) {
		// That the sentinel ran here is known by its heartbeat alone.
		r := newRig(t)
		r.tickFor(r.sentinel(same()...), time.Second)
		if n, h := len(r.chain()), r.heartbeat(); n != 0 || h.Last != nil {
			t.Fatalf("%d generations; the heartbeat names %+v", n, h.Last)
		}
		must(t, os.Remove(filepath.Join(r.outbox, ArmingFile)))
		refused(t, r, "no arming record", same()...)
		if _, err := os.Stat(filepath.Join(r.outbox, ArmingFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a start put an arming record where there was none: %v", err)
		}
	})
	t.Run("the arming record was changed", func(t *testing.T) {
		r := run(t)
		a := r.arming()
		a.Wires[0].Baseline = strings.Repeat("0", 64)
		raw, err := encode(a)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(r.outbox, ArmingFile), raw, 0o644))
		refused(t, r, "does not check out", same()...)
	})
	t.Run("the arming record is under another key", func(t *testing.T) {
		r := run(t)
		other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		must(t, err)
		a := r.arming()
		a.Sentinel, a.Signature = KeyID(other.Public()), nil
		a, err = SignArming(a, other)
		must(t, err)
		raw, err := encode(a)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(r.outbox, ArmingFile), raw, 0o644))
		refused(t, r, "does not check out", same()...)
	})
	t.Run("a tripwire is taken out", func(t *testing.T) {
		refused(t, run(t), `was armed with the path tripwire "`+one+`"`, &ProbeWire{Argv: []string{"true"}})
	})
	t.Run("a probe is taken out", func(t *testing.T) {
		refused(t, run(t), `was armed with the probe tripwire "true"`, &PathWire{Path: one})
	})
	t.Run("a tripwire is put in", func(t *testing.T) {
		refused(t, run(t), `the path tripwire "`+two+`" is not one this sentinel was armed with`, append(same(), &PathWire{Path: two})...)
	})
	t.Run("a tripwire is given twice", func(t *testing.T) {
		refused(t, run(t), `the path tripwire "`+one+`" is given twice`, append(same(), &PathWire{Path: one})...)
		if _, err := New(newRig(t).config(&PathWire{Path: one}, &PathWire{Path: one})); err == nil || !strings.Contains(err.Error(), "is given twice") {
			t.Fatalf("armed with one tripwire given twice: %v", err)
		}
	})
	t.Run("a probe is another command", func(t *testing.T) {
		refused(t, run(t), `the probe tripwire "true --version" is not one this sentinel was armed with`, &PathWire{Path: one}, &ProbeWire{Argv: []string{"true", "--version"}})
	})
	t.Run("the same tripwires start", func(t *testing.T) {
		r := run(t)
		if _, err := New(r.config(same()...)); err != nil {
			t.Fatal(err)
		}
	})
}

// A probe that passed when the sentinel was armed and does not pass when
// it is started again is a trip at the first tick, as a changed path is —
// not a start that fails, which would say nothing of why.
func TestAProbeThatStoppedPassingWhileTheSentinelWasDownFires(t *testing.T) {
	r := newRig(t)
	flag := filepath.Join(t.TempDir(), "service-up")
	write(t, flag, "")
	probe := func() Wire { return &ProbeWire{Argv: []string{"test", "-f", flag}} }
	r.tickFor(r.sentinel(probe()), 3*time.Second)
	must(t, os.Remove(flag))

	s, err := New(r.config(probe()))
	must(t, err)
	res, done := r.tickFor(s, 0)
	if !done || res.Outcome != OutcomeCompromised || len(res.Compromise.Tripped) != 1 || res.Compromise.Tripped[0].Wire != "probe" || res.Compromise.Tripped[0].Got != "exit 1" {
		t.Fatalf("a sentinel started again over a probe that no longer passes: %+v (done %v)", res, done)
	}

	// In an outbox it has not run in, the same probe keeps it from being
	// armed at all, as before.
	fresh := newRig(t)
	if _, err := New(fresh.config(probe())); err == nil || !strings.Contains(err.Error(), "does not pass before the sentinel starts") {
		t.Fatalf("armed on a probe that does not pass: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fresh.outbox, ArmingFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an arming record of wires that could not be armed: %v", err)
	}
}

// With a chip, a sentinel is armed under the chip's report or not at all.
// Once armed, it starts whether or not the chip answers: the record is
// read, not made.
func TestTheArmingNeedsTheChipOnce(t *testing.T) {
	r := newRig(t)
	primary, _ := simulatedPrimary(t, "primary-v1")
	chip := &flakyProducer{Simulated: primary, broken: true}
	cfg := r.config()
	cfg.Attestor, cfg.AttestorKind = chip, tee.ProviderSimulated
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "attest") {
		t.Fatalf("armed without the chip: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.outbox, ArmingFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an arming record the chip did not vouch for: %v", err)
	}
	chip.broken = false
	s, err := New(cfg)
	must(t, err)
	armed := s.Arming()
	chip.broken = true
	if s, err = New(cfg); err != nil || s.Arming() != armed {
		t.Fatalf("started again while the chip is silent: %v", err)
	}
}

// Arm is the first arming without the watch: the operator's policy can
// name the arming before the sentinel runs under it, and the sentinel
// then stands on that very record.
func TestArmBeforeTheWatch(t *testing.T) {
	r := newRig(t)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	a, err := Arm(r.config(&PathWire{Path: canary}))
	must(t, err)
	if got := r.arming(); got.Digest() != a.Digest() || len(got.Wires) != 1 {
		t.Fatalf("Arm returned %s; the outbox holds %+v", a.Digest(), got)
	}
	if _, err := Arm(r.config(&PathWire{Path: canary})); err == nil || !strings.Contains(err.Error(), "holds an arming record already (armed 2026-09-14T12:00:00Z)") {
		t.Fatalf("armed twice: %v", err)
	}
	// The canary is changed between the arming and the watch: the watch
	// stands on the arming, and fires.
	write(t, canary, "touched before the watch began")
	s := r.sentinel(&PathWire{Path: canary})
	if s.Arming() != a.Digest() {
		t.Fatalf("the watch stands on %s, not on the arming made for it (%s)", s.Arming(), a.Digest())
	}
	if res, done := r.tickFor(s, 0); !done || res.Outcome != OutcomeCompromised {
		t.Fatalf("a canary changed between the arming and the watch: %+v", res)
	}

	// An outbox the sentinel has run in is not armed as if it were new.
	ran := newRig(t)
	ran.tickFor(ran.sentinel(), time.Second)
	must(t, os.Remove(filepath.Join(ran.outbox, ArmingFile)))
	if _, err := Arm(ran.config()); err == nil || !strings.Contains(err.Error(), "no arming record") {
		t.Fatalf("armed anew an outbox the sentinel has run in: %v", err)
	}
	if _, err := Arm(Config{Outbox: ran.outbox}); err == nil {
		t.Fatal("armed without a key")
	}
}

// The tripwires are changed by the operator's own act, and by nothing
// else: Rearm, with the sentinel stopped. The arming it replaces is kept
// and named, and the sentinel then stands on the new one.
func TestRearmIsTheOperatorsAct(t *testing.T) {
	r := newRig(t)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	s := r.sentinel(&PathWire{Path: canary})
	r.tickFor(s, 3*time.Second)
	first := r.arming()

	// While the sentinel may be running, the arming is not replaced.
	if _, err := Rearm(r.config(&PathWire{Path: canary})); err == nil || !strings.Contains(err.Error(), `says "watching", not "stopped"`) {
		t.Fatalf("rearmed under a sentinel that was not stopped: %v", err)
	}
	must(t, s.heartbeat(StatusStopped))

	// The operator rotates what the canary holds and adds a wire.
	write(t, canary, "rotated by the operator")
	second := filepath.Join(t.TempDir(), "second")
	write(t, second, "a new canary")
	r.clock.advance(time.Minute)
	wires := func() []Wire { return []Wire{&PathWire{Path: canary}, &PathWire{Path: second}} }
	a, err := Rearm(r.config(wires()...))
	must(t, err)
	now, err := pathDigest(canary)
	must(t, err)
	if a.Replaces != first.Digest() || a.Digest() == first.Digest() || len(a.Wires) != 2 || a.Wires[0].Baseline != now || !a.ArmedAt.Equal(r.clock.now()) {
		t.Fatalf("the new arming %+v; it replaces %s", a, first.Digest())
	}
	if got := r.arming(); got.Digest() != a.Digest() {
		t.Fatalf("the outbox holds the arming %s, not the new one", got.Digest())
	}
	kept, err := os.ReadFile(filepath.Join(r.outbox, replacedArmingName(first.Digest())))
	must(t, err)
	if old, err := ParseArming(kept, r.pub); err != nil || old.Digest() != first.Digest() {
		t.Fatalf("the arming replaced is not kept as it was: %v", err)
	}

	// The sentinel stands on the new arming: with the wires of the old it
	// does not start, and with the new it watches both.
	if _, err := New(r.config(&PathWire{Path: canary})); err == nil || !strings.Contains(err.Error(), "was armed with the path tripwire") {
		t.Fatalf("started with the wires of the arming that was replaced: %v", err)
	}
	s, err = New(r.config(wires()...))
	must(t, err)
	if _, done := r.tickFor(s, 2*time.Second); done {
		t.Fatal("the sentinel fired on what the operator armed it with")
	}
	if h := r.heartbeat(); h.Arming != a.Digest() {
		t.Fatalf("heartbeat on the arming %s after the rearm to %s", h.Arming, a.Digest())
	}
	write(t, second, "touched")
	if res, done := r.tickFor(s, 0); !done || res.Compromise.Tripped[0].Target != second {
		t.Fatalf("the wire the operator added: %+v", res)
	}

	// An outbox a compromise report closed is not armed again.
	if _, err := Rearm(r.config(wires()...)); err == nil || !strings.Contains(err.Error(), "compromise report") {
		t.Fatalf("rearmed a closed outbox: %v", err)
	}

	// A rearm that cannot arm one of its wires leaves the outbox as it was:
	// the record there, and no copy of it put beside as if it were replaced.
	other := newRig(t)
	gone := filepath.Join(t.TempDir(), "gone")
	write(t, gone, "here for now")
	stood, err := Arm(other.config(&PathWire{Path: gone}))
	must(t, err)
	must(t, os.Remove(gone))
	if _, err := Rearm(other.config(&PathWire{Path: gone})); err == nil {
		t.Fatal("rearmed over a tripwire that is not there")
	}
	if got := other.arming(); got.Digest() != stood.Digest() {
		t.Fatalf("a rearm that failed replaced the arming %s by %s", stood.Digest(), got.Digest())
	}
	if _, err := os.Stat(filepath.Join(other.outbox, replacedArmingName(stood.Digest()))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a rearm that failed left a copy of the arming it did not replace: %v", err)
	}
	// And there is nothing to change where the sentinel has not run.
	if _, err := Rearm(newRig(t).config()); err == nil || !strings.Contains(err.Error(), "has not run in") {
		t.Fatalf("rearmed an outbox the sentinel never ran in: %v", err)
	}
}

// An arming record is read only as the sentinel signed it, and only when
// it is well formed.
func TestArmingRecordsVerifyOnlyAsSigned(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	base := Arming{
		Sentinel: KeyID(key.Public()), ArmedAt: time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC),
		Wires: []ArmedWire{
			{Wire: "path", Target: "/etc/vault-genome/canary", Baseline: strings.Repeat("a", 64)},
			{Wire: "probe", Target: "systemctl is-active trainer", Argv: []string{"systemctl", "is-active", "trainer"}},
		},
	}
	signed, err := SignArming(base, key)
	must(t, err)
	raw, err := encode(signed)
	must(t, err)
	got, err := ParseArming(raw, key.Public())
	must(t, err)
	if got.Digest() != signed.Digest() || got.Digest() != base.Digest() {
		t.Fatalf("the digest moved: %s, %s, %s", base.Digest(), signed.Digest(), got.Digest())
	}

	// The digest names who armed, when, which wires and with what — and
	// nothing else: not the signature, not the chip's report.
	primary, _ := simulatedPrimary(t, "primary-v1")
	attested, err := AttestArming(base, primary, tee.ProviderSimulated)
	must(t, err)
	if attested, err = SignArming(attested, key); err != nil || attested.Digest() != base.Digest() {
		t.Fatalf("the chip's report moved the digest: %v", err)
	}
	for what, edit := range map[string]func(*Arming){
		"another moment":   func(a *Arming) { a.ArmedAt = a.ArmedAt.Add(time.Second) },
		"another baseline": func(a *Arming) { a.Wires[0].Baseline = strings.Repeat("b", 64) },
		"another path":     func(a *Arming) { a.Wires[0].Target += "2" },
		"a wire fewer":     func(a *Arming) { a.Wires = a.Wires[:1] },
		"another order":    func(a *Arming) { a.Wires[0], a.Wires[1] = a.Wires[1], a.Wires[0] },
		"one it replaces":  func(a *Arming) { a.Replaces = strings.Repeat("c", 64) },
	} {
		a := base
		a.Wires = append([]ArmedWire(nil), base.Wires...)
		edit(&a)
		if a.Digest() == base.Digest() {
			t.Errorf("%s: the digest did not move", what)
		}
	}

	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	if _, err := ParseArming(raw, other.Public()); err == nil {
		t.Fatal("read under another key")
	}
	if _, err := ParseArming(append(raw, []byte("{}")...), key.Public()); err == nil {
		t.Fatal("read with trailing data")
	}
	var loose map[string]any
	must(t, json.Unmarshal(raw, &loose))
	loose["note"] = "unknown field"
	extra, err := json.Marshal(loose)
	must(t, err)
	if _, err := ParseArming(extra, key.Public()); err == nil {
		t.Fatal("read with a field this build does not know")
	}

	for what, edit := range map[string]func(*Arming){
		"no moment":                func(a *Arming) { a.ArmedAt = time.Time{} },
		"no sentinel":              func(a *Arming) { a.Sentinel = "sentinel" },
		"a wire of no kind":        func(a *Arming) { a.Wires[0].Wire = "camera" },
		"a path with no digest":    func(a *Arming) { a.Wires[0].Baseline = "" },
		"a path that is relative":  func(a *Arming) { a.Wires[0].Target = "canary" },
		"a path with a command":    func(a *Arming) { a.Wires[0].Argv = []string{"true"} },
		"a probe with no command":  func(a *Arming) { a.Wires[1].Argv = nil },
		"a probe with a digest":    func(a *Arming) { a.Wires[1].Baseline = strings.Repeat("a", 64) },
		"a probe named otherwise":  func(a *Arming) { a.Wires[1].Target = "something else" },
		"a wire with no target":    func(a *Arming) { a.Wires[1].Target = "" },
		"a wire named twice":       func(a *Arming) { a.Wires = append(a.Wires, a.Wires[0]) },
		"a malformed predecessor":  func(a *Arming) { a.Replaces = "abc" },
		"an attestation of no TEE": func(a *Arming) { a.Attestation = &Attestation{Kind: "abacus", Evidence: []byte{1}} },
		"too many wires": func(a *Arming) {
			a.Wires = nil
			for i := 0; i <= MaxArmedWires; i++ {
				a.Wires = append(a.Wires, ArmedWire{Wire: "path", Target: "/canary/" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + strings.Repeat("y", i/26), Baseline: strings.Repeat("a", 64)})
			}
		},
	} {
		a := base
		a.Wires = append([]ArmedWire(nil), base.Wires...)
		edit(&a)
		if _, err := SignArming(a, key); err == nil {
			t.Errorf("%s: signed", what)
		}
	}

	// An arming of no tripwires is an arming: a sentinel may watch none.
	none := base
	none.Wires = []ArmedWire{}
	if _, err := SignArming(none, key); err != nil {
		t.Fatal(err)
	}
}

// A heartbeat and a compromise report that name an arming are of the
// schema that says so, and of no other; without one they are what they
// always were.
func TestWordsNameTheirArmingBySchema(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	at := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	arming := strings.Repeat("d", 64)
	h := Heartbeat{Sentinel: KeyID(key.Public()), Seq: 1, At: at, StartedAt: at, Status: StatusWatching}
	plain, err := SignHeartbeat(h, key)
	must(t, err)
	h.Arming = arming
	armed, err := SignHeartbeat(h, key)
	must(t, err)
	if plain.Schema != HeartbeatSchema || armed.Schema != HeartbeatSchemaV3 {
		t.Fatalf("heartbeat schemas %q and %q", plain.Schema, armed.Schema)
	}
	c := Compromise{Sentinel: KeyID(key.Public()), DetectedAt: at, Tripped: []Trip{{Wire: "path", Target: "/canary", Got: "missing"}}}
	plainC, err := SignCompromise(c, key)
	must(t, err)
	c.Arming = arming
	armedC, err := SignCompromise(c, key)
	must(t, err)
	if plainC.Schema != CompromiseSchema || armedC.Schema != CompromiseSchemaV2 {
		t.Fatalf("compromise schemas %q and %q", plainC.Schema, armedC.Schema)
	}

	for what, bad := range map[string]signable{
		"a v3 heartbeat with no arming":   func() Heartbeat { x := plain; x.Schema = HeartbeatSchemaV3; return x }(),
		"a v1 heartbeat with an arming":   func() Heartbeat { x := armed; x.Schema = HeartbeatSchema; return x }(),
		"a heartbeat's malformed arming":  func() Heartbeat { x := armed; x.Arming = "abc"; return x }(),
		"a v2 report with no arming":      func() Compromise { x := plainC; x.Schema = CompromiseSchemaV2; return x }(),
		"a v1 report with an arming":      func() Compromise { x := armedC; x.Schema = CompromiseSchema; return x }(),
		"a report's malformed arming":     func() Compromise { x := armedC; x.Arming = "abc"; return x }(),
		"a report of a schema not known":  func() Compromise { x := plainC; x.Schema = "vault-genome/compromise/v9"; return x }(),
		"a heartbeat of a schema unknown": func() Heartbeat { x := plain; x.Schema = "vault-genome/heartbeat/v9"; return x }(),
	} {
		if err := bad.validate(); err == nil {
			t.Errorf("%s: valid", what)
		}
	}
}

// A wire takes the record of itself and of no other wire: a path its own
// path's, a probe its own command's.
func TestAWireAdoptsOnlyItsOwnRecord(t *testing.T) {
	dir := t.TempDir()
	one, two := filepath.Join(dir, "one"), filepath.Join(dir, "two")
	write(t, one, "one")
	write(t, two, "two")
	path := &PathWire{Path: one}
	must(t, path.Arm())
	armed := path.Armed()
	probe := &ProbeWire{Argv: []string{"test", "-f", one}}
	must(t, probe.Arm())

	again := &PathWire{Path: one}
	must(t, again.Adopt(armed))
	if again.Check() != nil {
		t.Fatal("a path armed with its own record fired")
	}
	for what, err := range map[string]error{
		"a path, the record of another path":       (&PathWire{Path: two}).Adopt(armed),
		"a path, the record of a probe":            (&PathWire{Path: one}).Adopt(probe.Armed()),
		"a probe, the record of another command":   (&ProbeWire{Argv: []string{"test", "-f", two}}).Adopt(probe.Armed()),
		"a probe, the record of a shorter command": (&ProbeWire{Argv: []string{"test", "-f", one, "-a", "-r", one}}).Adopt(probe.Armed()),
		"a probe, the record of a path":            (&ProbeWire{Argv: []string{"test", "-f", one}}).Adopt(armed),
	} {
		if err == nil {
			t.Errorf("%s: taken", what)
		}
	}
	if err := (&ProbeWire{Argv: []string{"test", "-f", one}}).Adopt(probe.Armed()); err != nil {
		t.Fatalf("a probe, its own record: %v", err)
	}

	// A path given relative is the same wire as its absolute name.
	t.Chdir(dir)
	relative := &PathWire{Path: "one"}
	if got := relative.Armed().Target; !filepath.IsAbs(got) || filepath.Base(got) != "one" {
		t.Fatalf("a relative path is armed as %q", got)
	}
	must(t, relative.Arm())
	if err := (&PathWire{Path: relative.Armed().Target}).Adopt(relative.Armed()); err != nil {
		t.Fatalf("the absolute name of a path armed by its relative one: %v", err)
	}
}

// An outbox the sentinel has run in and that holds no arming record — the
// record is gone, or the outbox is of a release that kept none — is not
// left without a way: a start refuses it and says what to do, and what it
// says works. With the sentinel stopped, rearm arms it; the new arming
// replaces none and names none, and the sentinel starts on it.
func TestRearmArmsAnOutboxThatHoldsNoArmingRecord(t *testing.T) {
	r := newRig(t)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	wires := func() []Wire { return []Wire{&PathWire{Path: canary}} }
	s := r.sentinel(wires()...)
	r.tickFor(s, 3*time.Second)
	must(t, os.Remove(filepath.Join(r.outbox, ArmingFile)))

	// The sentinel says what the operator is to do.
	_, err := New(r.config(wires()...))
	if err == nil || !strings.Contains(err.Error(), "`acpctl sentinel rearm`") {
		t.Fatalf("a start where the arming record is gone: %v", err)
	}
	if _, err := Arm(r.config(wires()...)); err == nil || !strings.Contains(err.Error(), "`acpctl sentinel rearm`") {
		t.Fatalf("arm where the sentinel has run and the record is gone: %v", err)
	}
	// Not while it may be running: its last heartbeat says `watching`.
	if _, err := Rearm(r.config(wires()...)); err == nil || !strings.Contains(err.Error(), `says "watching", not "stopped"`) {
		t.Fatalf("rearmed under a sentinel that was not stopped: %v", err)
	}
	must(t, s.heartbeat(StatusStopped))
	r.clock.advance(time.Minute)
	a, err := Rearm(r.config(wires()...))
	must(t, err)
	if a.Replaces != "" || len(a.Wires) != 1 || !a.ArmedAt.Equal(r.clock.now()) || r.arming().Digest() != a.Digest() {
		t.Fatalf("the arming of an outbox that held none: %+v", a)
	}
	for name := range outboxFiles(t, r.outbox) {
		if strings.HasPrefix(name, "arming-") {
			t.Fatalf("a record kept as replaced where none was: %s", name)
		}
	}
	started, err := New(r.config(wires()...))
	must(t, err)
	if started.Arming() != a.Digest() {
		t.Fatalf("the sentinel stands on %s, not on the arming rearm made (%s)", started.Arming(), a.Digest())
	}
	if _, done := r.tickFor(started, 2*time.Second); done {
		t.Fatal("the sentinel fired on what it was armed with")
	}

	// A file that stands where the record does and is none of the
	// sentinel's is kept, under a name that says so, and not named.
	must(t, started.heartbeat(StatusStopped))
	forged := []byte(`{"schema":"vault-genome/sentinel-arming/v1","note":"not the sentinel's"}`)
	must(t, os.WriteFile(filepath.Join(r.outbox, ArmingFile), forged, 0o644))
	if _, err := New(r.config(wires()...)); err == nil || !strings.Contains(err.Error(), "does not check out") {
		t.Fatalf("a start over a file that is not the arming record: %v", err)
	}
	r.clock.advance(time.Minute)
	again, err := Rearm(r.config(wires()...))
	must(t, err)
	if again.Replaces != "" || again.Digest() == a.Digest() {
		t.Fatalf("the arming made over a file that was no record names %q", again.Replaces)
	}
	kept := 0
	for name := range outboxFiles(t, r.outbox) {
		if strings.HasPrefix(name, "arming-unverified-") {
			raw, err := os.ReadFile(filepath.Join(r.outbox, name))
			must(t, err)
			if !bytes.Equal(raw, forged) {
				t.Fatalf("%s is not the file that stood there", name)
			}
			kept++
		}
	}
	if kept != 1 {
		t.Fatalf("%d files kept of what stood where the arming record does; want the one", kept)
	}
	if _, err := New(r.config(wires()...)); err != nil {
		t.Fatalf("a start on the arming made over it: %v", err)
	}
}
