// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"slices"
	"testing"
	"time"
)

// sealedEvery is a chain of n generations, the first sealed at start and
// each next one every after it.
func sealedEvery(start time.Time, every time.Duration, n int) []SealRecord {
	out := make([]SealRecord, n)
	for i := range out {
		out[i] = SealRecord{Generation: uint64(i), SealedAt: start.Add(time.Duration(i) * every)}
	}
	return out
}

func generationsOf(chain []SealRecord) []uint64 {
	out := make([]uint64, len(chain))
	for i, rec := range chain {
		out[i] = rec.Generation
	}
	return out
}

// sealedAt is a chain sealed at those moments, numbered in their order.
func sealedAt(at ...time.Time) []SealRecord {
	out := make([]SealRecord, len(at))
	for i, t := range at {
		out[i] = SealRecord{Generation: uint64(i), SealedAt: t}
	}
	return out
}

// segmentAfter is the first moment of the segment after the one t falls
// in, by the rule's own segments.
func segmentAfter(r Retention, t time.Time) time.Time {
	s := r.segment(t)
	lo, hi := t.UnixNano(), t.Add(r.Quarantine).UnixNano()+1
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		if r.segment(time.Unix(0, mid)) > s {
			hi = mid
		} else {
			lo = mid
		}
	}
	return time.Unix(0, hi)
}

// With no quarantine there is no anchor: what is named is the newest Retain
// and the standby's window.
func TestRetention_WithNoQuarantine(t *testing.T) {
	r := Retention{Retain: 2}
	chain := sealedEvery(time.Unix(1_800_000_000, 0), time.Second, 100)
	if _, ok := r.Anchor(chain, chain[99].SealedAt); ok {
		t.Fatal("an anchor with no quarantine")
	}
	if got := r.Named(chain, chain[99].SealedAt, 0, false); !slices.Equal(got, []uint64{98, 99}) {
		t.Fatalf("named %v", got)
	}
	if got := r.Named(chain, chain[99].SealedAt, 40, true); !slices.Equal(got, []uint64{39, 40, 98, 99}) {
		t.Fatalf("named with the standby at 40: %v", got)
	}
	if got := r.Named(nil, time.Time{}, 0, false); got != nil {
		t.Fatalf("named of no chain: %v", got)
	}
}

// The anchor is the first of the run the newest generation sealed by the
// cutoff is in — a generation sealed at the cutoff is one —: of a chain
// sealed on, the first of that one's segment. A failover goes back from the
// newest sealed by the cutoff by less than a segment's width.
func TestRetention_TheAnchorIsTheFirstOfTheRunOfTheNewestByTheCutoff(t *testing.T) {
	r := Retention{Retain: 2, Quarantine: 58 * time.Second} // a segment a second
	start := time.Unix(1_800_000_000, 0)
	chain := sealedEvery(start, 100*time.Millisecond, 200) // ten to a segment
	for _, c := range []struct {
		cutoff time.Duration
		want   uint64
	}{
		{5*time.Second + 350*time.Millisecond, 50},
		{5 * time.Second, 50}, // generation 50 is sealed at the cutoff
		{5*time.Second - time.Nanosecond, 40},
		{19*time.Second + 999*time.Millisecond, 190},
		{60 * time.Second, 190},
	} {
		cutoff := start.Add(c.cutoff)
		got, ok := r.Anchor(chain, cutoff)
		if !ok || got != c.want {
			t.Fatalf("cutoff +%s: the anchor is %d (%v), want %d", c.cutoff, got, ok, c.want)
		}
		newest := chain[newestBy(chain, cutoff)]
		if back := newest.SealedAt.Sub(chain[got].SealedAt); back < 0 || back >= time.Second {
			t.Fatalf("cutoff +%s: the anchor is %s before the newest sealed by then", c.cutoff, back)
		}
	}
	if _, ok := r.Anchor(chain, start.Add(-time.Second)); ok {
		t.Fatal("an anchor with nothing sealed by the cutoff")
	}
	// Records of one date: the first by number.
	same := []SealRecord{{Generation: 7, SealedAt: start}, {Generation: 8, SealedAt: start}, {Generation: 9, SealedAt: start}}
	if got, _ := r.Anchor(same, start); got != 7 {
		t.Fatalf("of three of one date the anchor is %d", got)
	}
}

// As the cutoff moves on the anchor moves on and never back — with the
// sentinel's clock set back between two seals too.
func TestRetention_TheAnchorNeverMovesBack(t *testing.T) {
	r := Retention{Retain: 2, Quarantine: 58 * time.Second}
	start := time.Unix(1_800_000_000, 0)
	chain := sealedEvery(start, 300*time.Millisecond, 100)
	for i := 50; i < 60; i++ {
		chain[i].SealedAt = chain[i].SealedAt.Add(-4 * time.Second) // the clock set back
	}
	last := uint64(0)
	for cutoff := start; cutoff.Before(start.Add(40 * time.Second)); cutoff = cutoff.Add(37 * time.Millisecond) {
		got, ok := r.Anchor(chain, cutoff)
		if !ok {
			continue
		}
		if got < last {
			t.Fatalf("at the cutoff +%s the anchor moved back from %d to %d", cutoff.Sub(start), last, got)
		}
		last = got
	}
	if last == 0 {
		t.Fatal("the anchor never moved")
	}
}

// The window from a cutoff to the sentinel's last word, a quarantine long,
// touches no more segments than their count and one, wherever the cutoff
// falls — the last nanoseconds of a segment too, for a quarantine of no
// whole number of nanoseconds a segment.
func TestRetention_TheWindowTouchesNoMoreSegmentsThanTheirCountAndOne(t *testing.T) {
	for _, r := range []Retention{
		{Retain: 3, Quarantine: time.Hour},
		{Retain: 2, Quarantine: 24 * time.Hour},
		{Retain: 30, Quarantine: 7 * time.Second},
		{Retain: 2, Quarantine: 58 * time.Second},
	} {
		n := r.segments()
		at := time.Unix(1_800_000_000, 0)
		for range 5 {
			at = segmentAfter(r, at)
			for back := int64(1); back <= n+2; back++ {
				cutoff := at.Add(-time.Duration(back))
				if touched := r.segment(cutoff.Add(r.Quarantine)) - r.segment(cutoff.Add(time.Nanosecond)) + 1; touched > n+1 {
					t.Fatalf("retain %d, quarantine %s: from %d ns before a segment's end the window touches %d segments of %d", r.Retain, r.Quarantine, back, touched, n)
				}
			}
		}
	}
}

// What is named is never more than a word names, however many generations
// are sealed: a burst of thousands in one segment, thousands over the whole
// quarantine, and records dated past the sentinel's last word. It holds the
// anchor, the newest Retain and the standby's window always; of a burst in
// one segment its first; and while the clock runs on, the first of every
// run from the anchor on.
func TestRetention_NamedIsNeverMoreThanAWordNames(t *testing.T) {
	r := Retention{Retain: 3, Quarantine: time.Hour}
	start := time.Unix(1_800_000_000, 0)
	width := time.Hour / 56
	for name, chain := range map[string][]SealRecord{
		"thousands over the quarantine": sealedEvery(start, 900*time.Millisecond, 5000),
		"a burst in one segment":        append(sealedEvery(start, width, 70), sealedEvery(start.Add(70*width), time.Microsecond, 3000)...),
		"dated past the last word":      sealedEvery(start, 2*width, 300),
	} {
		for i := range chain {
			chain[i].Generation = uint64(i)
		}
		lastWord := chain[len(chain)-1].SealedAt
		if name == "dated past the last word" {
			// The sentinel's last word, as a custodian knows it, long before
			// most of the records: their runs are more than a word has room
			// for.
			lastWord = start.Add(100 * width)
		}
		cutoff := lastWord.Add(-r.Quarantine)
		whole := uint64(len(chain) / 2)
		got := r.Named(chain, cutoff, whole, true)
		if len(got) > MaxWordHeld {
			t.Fatalf("%s: %d named", name, len(got))
		}
		anchor, ok := r.Anchor(chain, cutoff)
		must := []uint64{whole, whole - 1, whole - 2}
		must = append(must, generationsOf(chain[len(chain)-r.Retain:])...)
		if ok {
			must = append(must, anchor)
		}
		for _, g := range must {
			if !slices.Contains(got, g) {
				t.Fatalf("%s: %d is not named (%d named; anchor %d %v)", name, g, len(got), anchor, ok)
			}
		}
		if !slices.IsSorted(got) {
			t.Fatalf("%s: named out of the chain's order", name)
		}
		if name == "a burst in one segment" && !slices.Contains(got, 70) {
			t.Fatalf("the first of the burst's run is not named: %v", got)
		}
		if name == "thousands over the quarantine" {
			for i := r.anchorAt(chain, cutoff); i < len(chain); i++ {
				if r.first(chain, i) && !slices.Contains(got, chain[i].Generation) {
					t.Fatalf("the first of a run from the anchor on, %d, is not named (%d named)", chain[i].Generation, len(got))
				}
			}
		}
	}
}

// The fullest window a running clock leaves: nothing sealed in the
// cutoff's segment before the cutoff, which falls in that segment's last
// nanoseconds; something sealed in every segment the window touches; the
// newest Retain apart from the first of the last of them, and the
// standby's window apart from all. What is named is then a word's room,
// and every first of a run from the anchor on is in it. With segments a
// width rounded down the window touched a segment more, and with the
// newest sealed by the cutoff named beside the anchor a word had no room
// for one more: the latest run was left out, and a machine a re-dealing
// brought in did not hold it.
func TestRetention_InTheFullestWindowEveryRunIsNamed(t *testing.T) {
	r := Retention{Retain: 3, Quarantine: time.Hour} // 56 segments, of no whole number of nanoseconds
	start := time.Unix(1_800_000_000, 0)
	k0 := segmentAfter(r, start) // the anchor's segment
	k1 := segmentAfter(r, k0)    // the cutoff's
	cutoff := segmentAfter(r, k1).Add(-20 * time.Nanosecond)
	lastWord := cutoff.Add(r.Quarantine)
	at := []time.Time{start.Add(-3 * time.Hour), start.Add(-2 * time.Hour), start.Add(-time.Hour), // the standby's window
		k0.Add(time.Nanosecond), k0.Add(2 * time.Nanosecond), // the anchor, and the newest by the cutoff
		cutoff.Add(10 * time.Nanosecond)} // within the window, in the cutoff's segment
	var firsts []uint64
	firsts = append(firsts, 5)
	for s := segmentAfter(r, cutoff); !s.After(lastWord); s = segmentAfter(r, s) {
		firsts = append(firsts, uint64(len(at)))
		at = append(at, s.Add(time.Nanosecond))
	}
	last := at[len(at)-1]
	for i := 2; i <= 5; i++ { // the newest Retain, apart from the last run's first
		at = append(at, last.Add(time.Duration(i)*time.Nanosecond))
	}
	chain := sealedAt(at...)
	if chain[len(chain)-1].SealedAt.After(lastWord) {
		t.Fatal("the chain is dated past the last word")
	}
	anchor, ok := r.Anchor(chain, cutoff)
	if !ok || anchor != 3 {
		t.Fatalf("the anchor is %d %v", anchor, ok)
	}
	got := r.Named(chain, cutoff, 2, true)
	if len(got) != MaxWordHeld {
		t.Fatalf("%d named, of a word's %d: %v", len(got), MaxWordHeld, got)
	}
	for _, g := range firsts {
		if !slices.Contains(got, g) {
			t.Fatalf("the first of a run, %d, is not named: %v", g, got)
		}
	}
	if slices.Contains(got, 4) {
		t.Fatalf("the newest by the cutoff, not the first of its run, is named: %v", got)
	}
}

// What a failover under the quarantine restores at a later cutoff — the
// newest of what it may restore, sealed by that cutoff — was named at
// every opening before it, of what was sealed by then: a machine a
// re-dealing brought in holds it. Chains sealed on at a steady pace, a
// burst after a quiet, a chain still younger than the quarantine at the
// opening, and one whose clock was set back once. So an opening names the
// first of every run while nothing is sealed by its cutoff, and the standby
// names the first of a run, not the newest by the cutoff: no opening need
// have named that one.
func TestRetention_WhatAFailoverRestoresLaterWasNamedAtEveryOpeningBefore(t *testing.T) {
	r := Retention{Retain: 2, Quarantine: 58 * time.Second} // a segment a second
	start := time.Unix(1_800_000_000, 0)
	burst := append(sealedEvery(start, 20*time.Second, 10), sealedEvery(start.Add(200*time.Second), 50*time.Millisecond, 400)...)
	setBack := sealedEvery(start, 2500*time.Millisecond, 120)
	for i := 40; i < 44; i++ {
		setBack[i].SealedAt = setBack[i].SealedAt.Add(-3 * time.Second)
	}
	for name, chain := range map[string][]SealRecord{
		"steady":                 sealedEvery(start, 700*time.Millisecond, 400),
		"a burst after quiet":    burst,
		"younger at the opening": sealedEvery(start, 300*time.Millisecond, 150),
		"the clock set back":     setBack,
	} {
		chain = append([]SealRecord(nil), chain...)
		for i := range chain {
			chain[i].Generation = uint64(i)
		}
		end := chain[len(chain)-1].SealedAt.Add(2 * r.Quarantine)
		upTo := func(at time.Time) []SealRecord {
			n := 0
			for n < len(chain) && !chain[n].SealedAt.After(at) {
				n++
			}
			return chain[:n]
		}
		checked := 0
		for opening := start.Add(time.Second); opening.Before(end); opening = opening.Add(3700 * time.Millisecond) {
			was := upTo(opening)
			if len(was) == 0 {
				continue
			}
			named := r.Named(was, opening.Add(-r.Quarantine), was[len(was)-1].Generation, true)
			for failover := opening; failover.Before(end); failover = failover.Add(1300 * time.Millisecond) {
				now := upTo(failover)
				cutoff := failover.Add(-r.Quarantine)
				may := r.Choosable(now, now[len(now)-1].Generation, true)
				pick := -1
				for i := len(now) - 1; i >= 0; i-- {
					if may[now[i].Generation] && !now[i].SealedAt.After(cutoff) {
						pick = i
						break
					}
				}
				if pick < 0 || pick >= len(was) {
					continue // nothing to restore, or sealed after the opening: dealt to the set it left
				}
				checked++
				if !slices.Contains(named, now[pick].Generation) {
					t.Fatalf("%s: the opening at +%s named %v; the failover at +%s restores %d", name, opening.Sub(start), named, failover.Sub(start), now[pick].Generation)
				}
			}
		}
		if checked == 0 {
			t.Fatalf("%s: no failover restored what an opening before it had", name)
		}
	}
}

// A failover under the quarantine may restore the first of every run, the
// newest Retain and the standby's window — not a generation within a run.
func TestRetention_WhatAFailoverMayRestore(t *testing.T) {
	r := Retention{Retain: 2, Quarantine: 58 * time.Second}
	start := time.Unix(1_800_000_000, 0)
	chain := sealedEvery(start, 400*time.Millisecond, 30) // runs of two or three
	may := r.Choosable(chain, 12, true)
	for i, rec := range chain {
		want := r.first(chain, i) || rec.Generation >= 28 || rec.Generation == 11 || rec.Generation == 12
		if may[rec.Generation] != want {
			t.Fatalf("generation %d: may %v, want %v (%v)", rec.Generation, may[rec.Generation], want, may)
		}
	}
}

// A retain_generations the policy refuses under a quarantine — more than
// MaxWordHeld leaves room for with segments — neither stops the rule nor
// has it name more than a word names.
func TestRetention_ARetainThePolicyRefusesBreaksNothing(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	chain := sealedEvery(start, 30*time.Second, 400)
	for _, retain := range []int{31, 32} {
		r := Retention{Retain: retain, Quarantine: time.Hour}
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("retain %d: %v", retain, p)
				}
			}()
			cutoff := chain[len(chain)-1].SealedAt.Add(-r.Quarantine)
			if got := r.Named(chain, cutoff, 100, true); len(got) > MaxWordHeld {
				t.Fatalf("retain %d: %d named", retain, len(got))
			}
			if _, ok := r.Anchor(chain, cutoff); !ok {
				t.Fatalf("retain %d: no anchor", retain)
			}
		}()
	}
}

// Segments before the Unix epoch are as wide as after it: a moment just
// before it falls in another segment than the epoch itself.
func TestRetention_SegmentsBeforeTheEpochAreAsWide(t *testing.T) {
	r := Retention{Retain: 2, Quarantine: 58 * time.Second}
	if r.segment(time.Unix(0, -1)) == r.segment(time.Unix(0, 0)) {
		t.Fatal("a nanosecond before the epoch falls in the epoch's segment")
	}
	if r.segment(time.Unix(-1, 0)) != r.segment(time.Unix(0, -1)) {
		t.Fatal("the second before the epoch is not one segment")
	}
}

// With more runs than a word has room for — a clock that dated each later
// seal earlier, all after the cutoff —, the runs left out are the latest
// in time, not the latest by number: the earliest after the cutoff are the
// next a failover may come to.
func TestRetention_WithNoRoomTheRunsLatestInTimeAreLeftOut(t *testing.T) {
	r := Retention{Retain: 2, Quarantine: 58 * time.Second} // a segment a second
	start := time.Unix(1_800_000_000, 0)
	at := []time.Time{start}
	for i := 1; i <= 200; i++ {
		at = append(at, start.Add(time.Duration(300-i)*time.Second)) // each later seal dated earlier
	}
	chain := sealedAt(at...)
	got := r.Named(chain, start.Add(500*time.Millisecond), 0, false)
	if len(got) != MaxWordHeld || !slices.Contains(got, 0) {
		t.Fatalf("%d named: %v", len(got), got)
	}
	for _, g := range []uint64{199, 200, 198, 150} { // the newest two, and runs early in time
		if !slices.Contains(got, g) {
			t.Fatalf("%d is not named: %v", g, got)
		}
	}
	if slices.Contains(got, 1) || slices.Contains(got, 50) { // runs late in time
		t.Fatalf("a run late in time is named: %v", got)
	}
}
