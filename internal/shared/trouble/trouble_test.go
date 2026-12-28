// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package trouble

import (
	"testing"
	"time"
)

// The tries of one thing, one after another, and which of them a log hears
// of.
func TestSaid(t *testing.T) {
	const well = "it went well"
	var (
		s   Said
		now = time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	)
	for i, try := range []struct {
		after  time.Duration
		reason string
		said   bool
		what   string
	}{
		{0, well, false, "nothing stood in the way"},
		{0, "refused", true, "it begins"},
		{2 * time.Second, "refused", false, "it stands"},
		{3 * time.Hour, "refused", false, "it stands for hours"},
		{2 * time.Second, "no answer", true, "it has become something else"},
		{2 * time.Second, "reset, port 1", true, "it has become something else again"},
		{2 * time.Second, "reset, port 2", true, "and again: the third line within a minute"},
		{2 * time.Second, "reset, port 3", false, "the fourth, too soon"},
		{53 * time.Second, "reset, port 4", false, "a second too soon"},
		{time.Second, "reset, port 5", true, "a minute after the first of the three"},
		{59 * time.Second, "reset, port 6", false, "a second too soon"},
		{time.Second, "reset, port 7", true, "a minute after the last line"},
		{2 * time.Second, well, true, "it is over"},
		{2 * time.Second, well, false, "it was over"},
		{2 * time.Second, "reset, port 7", false, "it begins again, too soon after the last line"},
		{2 * time.Second, well, false, "it is over, and nobody was told of it"},
		{52 * time.Second, "reset, port 7", true, "it begins again, a minute after the last line"},
		{-time.Hour, "refused", true, "something else, by a clock that was set back"},
		{0, well, true, "it is over"},
		{time.Hour, "", true, "it begins, and nobody says why"},
		{time.Hour, "", false, "it stands, and nobody says why"},
		{0, well, true, "it is over"},
		{0, "refused", true, "after hours, the first of three at once"},
		{0, "no answer", true, "the second"},
		{0, "refused", true, "the third"},
		{0, "no answer", false, "the fourth"},
	} {
		now = now.Add(try.after)
		said := false
		if try.reason == well {
			said = s.Over()
		} else {
			said = s.New(try.reason, now)
		}
		if said != try.said {
			t.Errorf("try %d (%s): said %t", i, try.what, said)
		}
	}
}

// The questions of two kinds, one after another, and which of them a log hears
// of: the same reason is said again, and one kind takes nothing from the other.
func TestKinds(t *testing.T) {
	var (
		k   Kinds
		now = time.Date(2026, time.December, 27, 12, 0, 0, 0, time.UTC)
	)
	for i, asked := range []struct {
		after time.Duration
		kind  string
		said  bool
	}{
		{0, "disk", true}, {time.Second, "disk", true}, {time.Second, "disk", true},
		{time.Second, "disk", false}, {time.Second, "disk", false},
		{0, "chip", true}, {0, "chip", true}, {0, "chip", true}, {0, "chip", false},
		{56 * time.Second, "disk", true}, {time.Second, "disk", false}, {58 * time.Second, "disk", false}, {time.Second, "disk", true},
	} {
		now = now.Add(asked.after)
		if said := k.New(asked.kind, "the same", now); said != asked.said {
			t.Errorf("question %d, of the %s: said %t", i, asked.kind, said)
		}
	}
}
