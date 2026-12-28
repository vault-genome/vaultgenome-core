// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"strings"
	"testing"
)

// A word that names the generation restored, in the turn after a move,
// names beside it the alarm the move was made on (ADR 0044, decision 6):
// its kind, the sentinel it came from, and the SHA-256 of that sentinel's
// record, under the custodian's signature with the rest. A custodian that
// follows by such words learns from them what the genome moved away from.
// A word that names no alarm is a word as before; one that names an alarm
// with no generation restored, in no turn, or not by all three, is no
// word.
func TestWordNamesTheAlarmOfTheMove(t *testing.T) {
	r := newWordRig(t)
	turn := uint64(1)
	restored := RestoredGeneration{Generation: 4, BundleSHA256: strings.Repeat("e4", 32)}
	cause := MoveCause{Trigger: "compromise-report", Sentinel: "sentinel-" + strings.Repeat("ab", 8), EvidenceSHA256: strings.Repeat("c1", 32)}
	w := r.word()
	w.Turn, w.Primary, w.Restored, w.Cause = &turn, 2, &restored, &cause
	raw := r.said(w)

	c := r.check
	c.Turn, c.Restored = &turn, &restored
	got, _, err := ParseWord(raw, c)
	if err != nil || got.Cause == nil || *got.Cause != cause {
		t.Fatalf("a word that names the alarm of the move: %+v, %v", got.Cause, err)
	}
	// It is under the signature: another alarm in its place is no word of
	// this custodian's.
	if _, _, err := ParseWord([]byte(strings.Replace(string(raw), "compromise-report", "heartbeat-timeout", 1)), c); err == nil {
		t.Fatal("a word whose alarm was changed after it was signed is taken")
	}
	// A word that names none is a word as before.
	none := r.word()
	none.Turn, none.Primary, none.Restored = &turn, 2, &restored
	plain := r.said(none)
	if strings.Contains(string(plain), "cause") {
		t.Fatalf("a word that names no alarm says: %s", plain)
	}
	if got, _, err := ParseWord(plain, c); err != nil || got.Cause != nil {
		t.Fatalf("a word that names no alarm: %+v, %v", got.Cause, err)
	}

	// What is no word.
	for name, change := range map[string]func(*Word){
		"beside no generation restored":    func(w *Word) { w.Restored = nil },
		"in no turn":                       func(w *Word) { w.Turn = nil },
		"of no kind":                       func(w *Word) { w.Cause.Trigger = "" },
		"of a kind that is no name":        func(w *Word) { w.Cause.Trigger = "Compromise report" },
		"of a kind of one letter":          func(w *Word) { w.Cause.Trigger = "c" },
		"of a kind that ends in no letter": func(w *Word) { w.Cause.Trigger = "compromise-" },
		"of a kind too long to be one":     func(w *Word) { w.Cause.Trigger = strings.Repeat("a", 65) },
		"from no sentinel":                 func(w *Word) { w.Cause.Sentinel = "" },
		"from what is no sentinel":         func(w *Word) { w.Cause.Sentinel = "fleet-server-1" },
		"by no record":                     func(w *Word) { w.Cause.EvidenceSHA256 = "" },
		"by what is no SHA-256":            func(w *Word) { w.Cause.EvidenceSHA256 = "c1" },
	} {
		bad, named := w, cause
		bad.Cause = &named
		change(&bad)
		bad.Schema = bad.schema()
		if err := bad.form(); err == nil || !strings.Contains(err.Error(), "the alarm a move was made on") {
			t.Errorf("a word that names an alarm %s: %v", name, err)
		}
		if _, err := AttestWord(bad, r.chip, "simulated"); err == nil {
			t.Errorf("a word that names an alarm %s is attested", name)
		}
	}
	// The longest kind that is one, and the shortest.
	for _, kind := range []string{strings.Repeat("a", 64), "ab"} {
		ok, named := w, cause
		named.Trigger = kind
		ok.Cause = &named
		ok.Schema = ok.schema()
		if err := ok.form(); err != nil {
			t.Errorf("an alarm of a kind of %d letters: %v", len(kind), err)
		}
	}
	if err := cause.Check(); err != nil {
		t.Errorf("the alarm by itself: %v", err)
	}
}
