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
// it does not stand on; an outbox that holds its own record it stands on
// as it is; and one it ran in whose record is gone it does not start in,
// given one or not. Arm and Rearm make an arming, and are given none.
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

	// An outbox that holds its own arming record: that record stands.
	own := r.config(&PathWire{Path: canary})
	own.Outbox = filepath.Join(t.TempDir(), "own")
	ownArmed, err := Arm(own)
	must(t, err)
	own.Arming = raw
	os2, err := New(own)
	must(t, err)
	if os2.Arming() != ownArmed.Digest() {
		t.Fatalf("an outbox armed of its own stands on %s, want %s", os2.Arming(), ownArmed.Digest())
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
