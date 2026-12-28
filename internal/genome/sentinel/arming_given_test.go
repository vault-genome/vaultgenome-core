// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// A fleet server's sentinel is armed once, before the policy names its
// arming (ADR 0044, decision 1), and each turn of the ring has an outbox
// of its own: the sentinel stands, in the outbox of every turn, on the
// arming record it is given — the same digest, the same baseline — and
// holds its tripwires to it as a start holds them to the record it finds.
// What changed since the arming fires at the first tick. A record of
// another key, one that does not decode, or other tripwires than its own,
// it does not stand on; in an outbox that holds another record than the
// one given it does not start — the policy names the one given, and a
// sentinel on another reports what the custodians do not count —, and
// one that holds the record given it stands on as it is; and one it ran
// in whose record is gone it does not start in, given one or not. Arm and
// Rearm make an arming, and are given none.
func TestSentinel_StandsOnTheArmingItIsGiven(t *testing.T) {
	r := newRig(t)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	armedAt := filepath.Join(t.TempDir(), "armed")
	acfg := r.config(&PathWire{Path: canary})
	acfg.Outbox = armedAt
	armed, err := Arm(acfg)
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(armedAt, ArmingFile))
	must(t, err)

	// The outbox of a turn: the given record, as it is, and its digest.
	r.clock.advance(time.Hour)
	cfg := r.config(&PathWire{Path: canary})
	cfg.Arming = raw
	s, err := New(cfg)
	must(t, err)
	if s.Arming() != armed.Digest() {
		t.Fatalf("the sentinel stands on %s; it was given %s", s.Arming(), armed.Digest())
	}
	if got, err := os.ReadFile(filepath.Join(r.outbox, ArmingFile)); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("the outbox's arming record is not the one given: %v", err)
	}
	r.tickFor(s, 3*time.Second)
	if h := r.heartbeat(); h.Arming != armed.Digest() {
		t.Fatalf("the heartbeat names the arming %s", h.Arming)
	}
	// Started again, it stands on the record it finds there.
	again, err := New(cfg)
	must(t, err)
	if again.Arming() != armed.Digest() {
		t.Fatalf("started again on %s", again.Arming())
	}

	// The next turn's outbox: the canary changed since the arming fires at
	// the first tick — the baseline is the arming's, not what is there now.
	write(t, canary, "touched after the arming")
	next := r.config(&PathWire{Path: canary})
	next.Outbox, next.Arming = filepath.Join(t.TempDir(), "turn-2"), raw
	ns, err := New(next)
	must(t, err)
	if res, done := r.tickFor(ns, 0); !done || res.Outcome != OutcomeCompromised {
		t.Fatalf("a canary changed since the arming: %+v (done %v)", res, done)
	}
	write(t, canary, "do not touch")

	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	ocfg := r.config(&PathWire{Path: canary})
	ocfg.Key, ocfg.Outbox = other, filepath.Join(t.TempDir(), "other")
	otherArmed, err := Arm(ocfg)
	must(t, err)
	otherRaw, err := os.ReadFile(filepath.Join(ocfg.Outbox, ArmingFile))
	must(t, err)
	_ = otherArmed
	probe := &ProbeWire{Argv: []string{"/bin/true"}, Timeout: time.Second}
	for name, tc := range map[string]struct {
		given []byte
		wires []Wire
		want  string
	}{
		"another sentinel's record": {otherRaw, []Wire{&PathWire{Path: canary}}, "the arming record given does not check out"},
		"no record at all":          {[]byte("{"), []Wire{&PathWire{Path: canary}}, "the arming record given does not check out"},
		"a tripwire it was not armed with": {raw, []Wire{&PathWire{Path: canary}, probe},
			"is not one this sentinel was armed with"},
		"without a tripwire it was armed with": {raw, nil, "is started without it"},
	} {
		c := r.config(tc.wires...)
		c.Outbox, c.Arming = filepath.Join(t.TempDir(), "outbox"), tc.given
		if _, err := New(c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
		if _, err := os.Stat(filepath.Join(c.Outbox, ArmingFile)); err == nil {
			t.Errorf("%s: an arming record was written", name)
		}
	}

	// A given record that does not check out, where the outbox holds its
	// record: no start.
	broken := cfg
	broken.Arming = []byte("{")
	if _, err := New(broken); err == nil || !strings.Contains(err.Error(), "the arming record given does not check out") {
		t.Fatalf("started again, given a record that does not check out: %v", err)
	}

	// An outbox that holds another arming record than the one given: no
	// start, and the record stays as it is. Given the record it holds, it
	// stands on that one.
	own := r.config(&PathWire{Path: canary})
	own.Outbox = filepath.Join(t.TempDir(), "own")
	ownArmed, err := Arm(own)
	must(t, err)
	ownRaw, err := os.ReadFile(filepath.Join(own.Outbox, ArmingFile))
	must(t, err)
	own.Arming = raw
	if _, err := New(own); err == nil || !strings.Contains(err.Error(), "holds the arming "+ownArmed.Digest()+", and this start is given the arming "+armed.Digest()) {
		t.Fatalf("an outbox armed of its own, given another arming: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(own.Outbox, ArmingFile)); err != nil || !bytes.Equal(got, ownRaw) {
		t.Fatalf("the outbox's arming record is not the one it held: %v", err)
	}
	own.Arming = ownRaw
	os2, err := New(own)
	must(t, err)
	if os2.Arming() != ownArmed.Digest() {
		t.Fatalf("an outbox armed of its own, given its record, stands on %s, want %s", os2.Arming(), ownArmed.Digest())
	}
	// One it ran in whose record is gone: no start, given one or not.
	must(t, os.Remove(filepath.Join(r.outbox, ArmingFile)))
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "holds this sentinel's records and no arming record") {
		t.Fatalf("an outbox it ran in, its arming record gone, given one: %v", err)
	}

	// Arm and Rearm make an arming; they are given none.
	for name, do := range map[string]func(Config) (Arming, error){"arm": Arm, "rearm": Rearm} {
		c := r.config(&PathWire{Path: canary})
		c.Outbox, c.Arming = filepath.Join(t.TempDir(), name), raw
		if _, err := do(c); err == nil || !strings.Contains(err.Error(), "an arming record to stand on is a start's") {
			t.Errorf("%s given an arming record: %v", name, err)
		}
	}
}

// An outbox that holds a seal record, and nothing else of the sentinel's, is one
// that it ran in, whatever the folder is called: it is not armed on what is found
// there now. One that is not there yet is; and of one that cannot be listed
// nobody knows.
func TestArm_KnowsAnOutboxThatTheSentinelRanIn(t *testing.T) {
	r := newRig(t)
	canary := filepath.Join(t.TempDir(), "canary")
	write(t, canary, "do not touch")
	in := func(outbox string) Config {
		cfg := r.config(&PathWire{Path: canary})
		cfg.Outbox = outbox
		return cfg
	}
	for _, name := range []string{"outbox", "out[box", "out[a]box"} {
		outbox := filepath.Join(t.TempDir(), name)
		must(t, os.Mkdir(outbox, 0o700))
		write(t, filepath.Join(outbox, RecordName(3)), "spoiled")
		if _, err := Arm(in(outbox)); err == nil || !strings.Contains(err.Error(), "holds this sentinel's records and no arming record") {
			t.Errorf("%s: armed on what was found there: %v", name, err)
		}
	}
	if _, err := Arm(in(filepath.Join(t.TempDir(), "new"))); err != nil {
		t.Errorf("one that is not there yet: %v", err)
	}
	if os.Geteuid() == 0 {
		return // root lists every folder
	}
	closed := t.TempDir()
	write(t, filepath.Join(closed, RecordName(3)), "spoiled")
	must(t, os.Chmod(closed, 0o300))
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	if _, err := Arm(in(closed)); err == nil || !strings.Contains(err.Error(), "whether it has run in "+closed+" before cannot be told: open "+closed) {
		t.Errorf("one that cannot be listed: %v", err)
	}
}

// An arming says whether tripwires are its own — each once, in any order,
// none put in and none taken out — as a start holds them to it, and adopts
// nothing in saying so: a fleet server holds its configured tripwires to
// the arming its policy names when it starts.
func TestArming_FitsItsOwnTripwires(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	a1, a2 := filepath.Join(dir, "canary-1"), filepath.Join(dir, "canary-2")
	write(t, a1, "one")
	write(t, a2, "two")
	probe := []string{"sh", "-c", "exit 0"}
	cfg := r.config(&PathWire{Path: a1}, &PathWire{Path: a2}, &ProbeWire{Argv: probe, Timeout: time.Second})
	cfg.Outbox = filepath.Join(t.TempDir(), "armed")
	armed, err := Arm(cfg)
	must(t, err)
	fresh := &PathWire{Path: a2}
	if err := armed.Fits([]Wire{&ProbeWire{Argv: probe, Timeout: time.Second}, fresh, &PathWire{Path: a1}}); err != nil {
		t.Fatalf("its own tripwires, in another order: %v", err)
	}
	if got := fresh.Armed(); got.Baseline != "" {
		t.Fatalf("saying so adopted what the wire was armed with: %+v", got)
	}
	for name, tc := range map[string]struct {
		wires []Wire
		want  string
	}{
		"one put in":    {[]Wire{&PathWire{Path: a1}, &PathWire{Path: a2}, &ProbeWire{Argv: probe}, &PathWire{Path: filepath.Join(dir, "canary-3")}}, "is not one this sentinel was armed with"},
		"one taken out": {[]Wire{&PathWire{Path: a1}, &ProbeWire{Argv: probe}}, "is started without it"},
		"one twice":     {[]Wire{&PathWire{Path: a1}, &PathWire{Path: a1}, &PathWire{Path: a2}, &ProbeWire{Argv: probe}}, "is given twice"},
		"none":          {nil, "is started without it"},
	} {
		if err := armed.Fits(tc.wires); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}
