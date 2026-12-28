// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"cmp"
	"slices"
	"time"
)

// Retention is what a custodian keeps of a sentinel's chain and names of
// it, and what a failover under the operator's policy may restore of it
// (ADR 0042, decisions 6 and 9), as every custodian and the standby count
// it alike: from the sentinel's records, under its signature, and from
// nothing of their own.
//
// A quarantine is a span of time, and what the protocol carries is a count
// of generations: a word names at most MaxWordHeld, and so does an opening
// of a re-dealing. Under a quarantine a failover restores a generation
// sealed no later than the cutoff — the sentinel's last word, less the
// quarantine —, and the generations sealed after the cutoff may be any
// number. So time is cut into segments of one width, counted from the Unix
// epoch and the same for every reader: the quarantine over
// MaxWordHeld − 2 − 2·Retain, rounded up. A run is what the chain seals in
// one segment, one generation after another by number; its first stands
// for it. A failover under the quarantine restores the anchor — the first
// of the run the newest generation sealed by the cutoff is in —, and so
// goes back from that one by less than a segment's width. The window from
// the cutoff to the sentinel's last word touches no more segments than
// their count and one: while the sentinel's clock runs on, what a
// custodian names — the newest Retain, the standby's window of Retain, the
// anchor and the first of every later run — is never more than a word
// names.
type Retention struct {
	// Retain is the policy's retain_generations.
	Retain int
	// Quarantine is the policy's quarantine; none, when it has none.
	Quarantine time.Duration
}

// segments is how many segments a quarantine is cut into: one at the
// least, for a retain_generations the policy refuses under a quarantine.
func (r Retention) segments() int64 { return max(int64(MaxWordHeld-2-2*r.Retain), 1) }

// segment is the segment a moment falls in. The width is the quarantine
// over segments, rounded up: rounded down, the window from the cutoff to
// the sentinel's last word could touch one segment more, and the first of
// its run would find no room.
func (r Retention) segment(at time.Time) int64 {
	n := r.segments()
	width := max((int64(r.Quarantine)+n-1)/n, 1)
	t := at.UnixNano()
	s := t / width
	if t%width < 0 { // a moment before the epoch: floored, as one after it
		s--
	}
	return s
}

// newestBy is the place in the chain of the newest generation sealed no
// later than the cutoff — the highest number, for the sentinel numbers its
// generations —, or -1 when none is.
func newestBy(chain []SealRecord, cutoff time.Time) int {
	at := -1
	for i, rec := range chain {
		if !rec.SealedAt.After(cutoff) {
			at = i
		}
	}
	return at
}

// first says whether the generation at place i of the chain is the first
// of its run: the first of the chain, or sealed in another segment than
// the one before it.
func (r Retention) first(chain []SealRecord, i int) bool {
	return i == 0 || r.segment(chain[i-1].SealedAt) != r.segment(chain[i].SealedAt)
}

// anchorAt is the place in the chain of the anchor, or -1 when there is
// none.
func (r Retention) anchorAt(chain []SealRecord, cutoff time.Time) int {
	if r.Quarantine <= 0 {
		return -1
	}
	at := newestBy(chain, cutoff)
	for at > 0 && !r.first(chain, at) {
		at--
	}
	return at
}

// Anchor is what a failover under the quarantine restores of the chain at
// that cutoff, of what every custodian keeps and names: the first of the
// run the newest generation sealed by the cutoff is in. A custodian keeps
// everything from the anchor on; a standby whose copy of the outbox knows
// an earlier last word of the sentinel than a custodian does — and so an
// earlier cutoff, within the run — names the same. As the cutoff moves on
// the anchor moves on and never back, whatever the sentinel's clock did
// between two seals: the newest sealed by the cutoff only moves on, and so
// does the first of its run. False with no quarantine, or when nothing is
// sealed by the cutoff.
func (r Retention) Anchor(chain []SealRecord, cutoff time.Time) (uint64, bool) {
	at := r.anchorAt(chain, cutoff)
	if at < 0 {
		return 0, false
	}
	return chain[at].Generation, true
}

// window is the generation the standby said it holds whole and the
// Retain − 1 before it, as the chain has them.
func (r Retention) window(chain []SealRecord, whole uint64) []uint64 {
	for i, rec := range chain {
		if rec.Generation != whole {
			continue
		}
		var out []uint64
		for _, w := range chain[max(0, i-r.Retain+1) : i+1] {
			out = append(out, w.Generation)
		}
		return out
	}
	return nil
}

// Named are the generations of the chain a custodian names when it holds
// more than a word names — in its word, as what it holds, and in an
// opening of a re-dealing —, in the order of the chain: the newest Retain;
// the generation the standby said it holds whole, when it has said one,
// and the Retain − 1 before it; and under the quarantine the anchor and
// the first of every later run — of every run, while nothing is sealed by
// the cutoff. So every generation a failover under the quarantine may
// restore, at this cutoff or a later one, is named (Choosable), and a
// machine a re-dealing brings in holds it. Never more than MaxWordHeld:
// were the sentinel's clock set back, or to date records past its last
// word, the runs latest in time are the ones left out — never the newest
// Retain, the standby's window, nor the anchor, which no later run
// precedes in time.
func (r Retention) Named(chain []SealRecord, cutoff time.Time, whole uint64, saidWhole bool) []uint64 {
	if len(chain) == 0 {
		return nil
	}
	keep := map[uint64]bool{}
	name := func(g uint64) {
		if len(keep) < MaxWordHeld {
			keep[g] = true
		}
	}
	for _, rec := range chain[max(0, len(chain)-r.Retain):] {
		name(rec.Generation)
	}
	if saidWhole {
		for _, g := range r.window(chain, whole) {
			name(g)
		}
	}
	if r.Quarantine > 0 {
		// The first of every run from the anchor on, in the order of time,
		// while there is room. What is sealed after the newest by the cutoff
		// is sealed after the cutoff: no run after the anchor's is of an
		// earlier segment.
		from := r.anchorAt(chain, cutoff)
		var firsts []int
		for i := max(from, 0); i < len(chain); i++ {
			if r.first(chain, i) {
				firsts = append(firsts, i)
			}
		}
		slices.SortStableFunc(firsts, func(a, b int) int {
			return cmp.Compare(r.segment(chain[a].SealedAt), r.segment(chain[b].SealedAt))
		})
		for _, i := range firsts {
			name(chain[i].Generation)
		}
	}
	var out []uint64
	for _, rec := range chain {
		if keep[rec.Generation] {
			out = append(out, rec.Generation)
		}
	}
	return out
}

// Choosable are the generations a failover under the quarantine may
// restore of the chain: the first of every run, the newest Retain, and the
// generation the standby holds whole, when it holds one, and the
// Retain − 1 before it. Of them the standby names the newest it holds
// whole that was sealed by the cutoff, and steps back through them; every
// custodian keeps and names each it may come to (Named). The newest
// generation sealed by the cutoff may be none of them, and a machine a
// re-dealing brought in may not hold it.
func (r Retention) Choosable(chain []SealRecord, whole uint64, saidWhole bool) map[uint64]bool {
	out := map[uint64]bool{}
	for i, rec := range chain {
		if r.first(chain, i) {
			out[rec.Generation] = true
		}
	}
	for _, rec := range chain[max(0, len(chain)-r.Retain):] {
		out[rec.Generation] = true
	}
	if saidWhole {
		for _, g := range r.window(chain, whole) {
			out[g] = true
		}
	}
	return out
}
