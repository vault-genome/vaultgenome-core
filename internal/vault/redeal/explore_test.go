// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package redeal

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The rules of this package are held here to what they are for, by
// walking every order in which the machines of a small deployment can act.
//
// A scenario names the holders of the sharings of one set — one sharing
// for each generation the set holds —, the re-dealings of them that may be
// under way at once, and how each machine behaves. A machine that keeps
// the rules does, at any moment and in any order, whatever a Holder allows
// it: open, deal a generation, accept the openings, have a re-dealing
// stand, take its share of a generation whose dealings are all there,
// accept it, put it in force. A loose machine keeps no rule: it opens and
// deals if it is a dealer, and signs an acceptance, or a record that a
// re-dealing stands for it, of whatever the dealings are there for,
// whenever it likes — a machine of the reserve in an attacker's hands, a
// holder that was cut off and comes back, one that is slow or dead.
// Whatever a machine has signed is seen by every other at once. That
// covers every delay of every record: no rule asks for the absence of a
// record, so a machine that has not yet seen one does nothing it could not
// also do having seen it, and each such run is among those walked here.
//
// For the same reason what a loose machine may sign is taken as signed the
// moment it may be: nothing it signs takes anything from a machine that
// keeps the rules, nothing ever stops it from signing later, and no claim
// below reads its part. A run in which it signs later, or never, is a run
// walked here in which the others did not use what it signed.
//
// And machines that have the same part in every re-dealing of a scenario
// are told apart by nothing, as the generations are by nothing: of the
// states that differ only in which of such machines is which, or which
// generation is which, one is walked.
//
// At every state reached:
//
//   - of every generation, the holders the scenario is about hold shares
//     of one sharing among them — the old one, or one re-dealing's —
//     enough to give the key;
//   - no machine that keeps the rules has two re-dealings stand for it,
//     and no two dealers of a re-dealing have two different re-dealings
//     stand for them, one of them that one: the set does not fall apart;
//   - of two re-dealings that have one place in the order, and a machine
//     that keeps the rules in the new set of both, one stands for a
//     machine that keeps the rules and the other for none;
//   - no two re-dealings can each be shown to stand, by the records of as
//     many members of its new set as give a key: a reader of the lineage —
//     a sentinel, a machine of the reserve — is shown one set;
//   - a holder puts a generation in force only in the re-dealing that
//     stands for it; one that destroyed its old share of a generation
//     holds its share of that re-dealing's sharing, and no other;
//
// and from every state a state is still reachable in which a re-dealing
// stands for all who deal in it and keep the rules, with every generation
// in force for them: the rules never lock the holders out of finishing —
// but where a scenario says the limit of the rules (scenario.limit). There
// the states from which none can come to stand are of that limit alone —
// no re-dealing stands for a holder that keeps the rules, and each holds
// its old share of every generation — and the walk reaches one: the limit
// is not said of nothing.

type machine struct {
	id    ID
	rules bool // it keeps the rules; a loose machine keeps none
	holds bool // it holds its share of every generation's sharing being replaced
}

type scenario struct {
	name     string
	machines []machine
	attempts []Attempt
	// gens are the generations the set holds: none, when it holds no share
	// yet.
	gens []string
	// about are the holders whose shares must give the key at every
	// state; of them, need hold shares of one sharing.
	about []ID
	need  int
	// alike are machines that have the same part in every re-dealing of the
	// scenario, and keep the rules alike.
	alike []ID
	// long: its walk is of more than a hundred thousand states, and is left
	// out under the race detector, which finds nothing in a walk of one
	// goroutine and slows it sixteen times.
	long bool
	// limit, where it is not empty, says the limit of the rules this
	// scenario reaches (redeal.go, "What the rules do not give").
	limit string
	// same are the ways to rename the machines among those alike and the
	// generations among themselves, the way that renames nothing first.
	same []renaming
	// holders are the machines' Holders, made once and filled anew for
	// every state.
	holders []*Holder
}

// state is every machine's part, as flags, machine after machine: of each
// generation, whether it holds its old share; of each re-dealing, whether
// it opened it, accepted its openings, and has it stand; and of each
// generation in each re-dealing, whether it dealt it, holds its share of
// the new sharing, accepted it, and put it in force.
type state []bool

// The flags of a machine of a re-dealing, and of a generation in one.
const (
	fOpen = iota
	fAgree
	fStand
	ofAttempt
)

const (
	fDealt = iota
	fShare
	fAccept
	fForce
	ofGeneration
)

func (sc *scenario) width() int {
	return len(sc.gens) + len(sc.attempts)*(ofAttempt+ofGeneration*len(sc.gens))
}

func (sc *scenario) old(s state, i, k int) *bool { return &s[i*sc.width()+k] }

func (sc *scenario) of(s state, flag, i, r int) *bool {
	return &s[i*sc.width()+len(sc.gens)+r*(ofAttempt+ofGeneration*len(sc.gens))+flag]
}

func (sc *scenario) in(s state, flag, i, r, k int) *bool {
	return &s[i*sc.width()+len(sc.gens)+r*(ofAttempt+ofGeneration*len(sc.gens))+ofAttempt+k*ofGeneration+flag]
}

func (sc *scenario) start() state {
	s := make(state, len(sc.machines)*sc.width())
	for i, m := range sc.machines {
		for k := range sc.gens {
			*sc.old(s, i, k) = m.holds
		}
	}
	sc.settle(s)
	return s
}

// settle writes into s what the loose machines have signed there: its
// opening and its dealings, for one that is a dealer — a share only when it
// holds one —, and every signature the dealings are there for.
func (sc *scenario) settle(s state) {
	for i, m := range sc.machines {
		if m.rules {
			continue
		}
		for r, a := range sc.attempts {
			if has(a.Dealers, m.id) {
				*sc.of(s, fOpen, i, r) = true
				for k := range sc.gens {
					*sc.in(s, fDealt, i, r, k) = *sc.old(s, i, k)
				}
			}
		}
	}
	for i, m := range sc.machines {
		if m.rules {
			continue
		}
		for r, a := range sc.attempts {
			if !has(a.Members, m.id) {
				continue
			}
			opened := sc.allOpened(s, r)
			*sc.of(s, fAgree, i, r), *sc.of(s, fStand, i, r) = opened, opened
			for k := range sc.gens {
				dealt := sc.allDealt(s, r, k)
				*sc.in(s, fAccept, i, r, k), *sc.in(s, fForce, i, r, k) = dealt, dealt
			}
		}
	}
}

func (s state) clone() state { return append(state{}, s...) }

// renaming says which machine stands for each, and which generation.
type renaming struct{ machine, gen []int }

func orders(n int) [][]int {
	if n == 0 {
		return [][]int{{}}
	}
	var out [][]int
	for _, rest := range orders(n - 1) {
		for at := 0; at <= len(rest); at++ {
			o := append(append(append([]int{}, rest[:at]...), n-1), rest[at:]...)
			out = append(out, o)
		}
	}
	return out
}

// renamings returns the ways to rename what nothing tells apart.
func (sc *scenario) renamings() []renaming {
	if sc.same != nil {
		return sc.same
	}
	var alike []int
	for _, id := range sc.alike {
		alike = append(alike, sc.index(id))
	}
	for _, mo := range orders(len(alike)) {
		machine := make([]int, len(sc.machines))
		for i := range machine {
			machine[i] = i
		}
		for a, b := range mo {
			machine[alike[a]] = alike[b]
		}
		for _, gen := range orders(len(sc.gens)) {
			r := renaming{machine: machine, gen: gen}
			plain := true
			for i, j := range machine {
				plain = plain && i == j
			}
			for i, j := range gen {
				plain = plain && i == j
			}
			if plain {
				sc.same = append([]renaming{r}, sc.same...)
			} else {
				sc.same = append(sc.same, r)
			}
		}
	}
	return sc.same
}

// class names the state and every state that differs from it only by a
// renaming: the least of their keys.
func (sc *scenario) class(s state) string {
	best := s.key()
	same := sc.renamings()
	if len(same) == 1 {
		return best
	}
	t := make(state, len(s))
	for _, re := range same[1:] {
		for i := range sc.machines {
			for k := range sc.gens {
				*sc.old(t, re.machine[i], re.gen[k]) = *sc.old(s, i, k)
			}
			for r := range sc.attempts {
				for f := 0; f < ofAttempt; f++ {
					*sc.of(t, f, re.machine[i], r) = *sc.of(s, f, i, r)
				}
				for k := range sc.gens {
					for f := 0; f < ofGeneration; f++ {
						*sc.in(t, f, re.machine[i], r, re.gen[k]) = *sc.in(s, f, i, r, k)
					}
				}
			}
		}
		if k := t.key(); k < best {
			best = k
		}
	}
	return best
}

func (s state) key() string {
	b := make([]byte, (len(s)+7)/8)
	for i, v := range s {
		if v {
			b[i/8] |= 1 << (i % 8)
		}
	}
	return string(b)
}

func (sc *scenario) index(id ID) int {
	for i, m := range sc.machines {
		if m.id == id {
			return i
		}
	}
	panic("no machine " + id)
}

// holder is machine i's part at state s, with every record the others
// have signed. The Holder is the machine's one, filled anew: every flag a
// state has is written, set or not.
func (sc *scenario) holder(s state, i int) *Holder {
	if sc.holders == nil {
		sc.holders = make([]*Holder, len(sc.machines))
	}
	h := sc.holders[i]
	if h == nil {
		var err error
		if h, err = NewHolder(sc.machines[i].id, nil, sc.attempts...); err != nil {
			panic(err)
		}
		sc.holders[i] = h
	}
	for r, a := range sc.attempts {
		p := h.Seen[a.Rank]
		for _, m := range a.Members {
			j := sc.index(m)
			p.Agreed[m], p.Stands[m] = *sc.of(s, fAgree, j, r), *sc.of(s, fStand, j, r)
			for k, g := range sc.gens {
				p.accepted(g)[m] = *sc.in(s, fAccept, j, r, k)
			}
		}
	}
	sc.own(s, i, h)
	return h
}

// own writes machine i's own part at state s into its Holder: what an act
// of its own changes, and nothing of what the others signed.
func (sc *scenario) own(s state, i int, h *Holder) {
	for k, g := range sc.gens {
		h.Old[g] = *sc.old(s, i, k)
	}
	for r, a := range sc.attempts {
		p := h.Seen[a.Rank]
		p.Opened = *sc.of(s, fOpen, i, r)
		if has(a.Members, h.Me) {
			p.Agreed[h.Me], p.Stands[h.Me] = *sc.of(s, fAgree, i, r), *sc.of(s, fStand, i, r)
		}
		for k, g := range sc.gens {
			p.Dealt[g], p.Share[g], p.InForce[g] = *sc.in(s, fDealt, i, r, k), *sc.in(s, fShare, i, r, k), *sc.in(s, fForce, i, r, k)
			if has(a.Members, h.Me) {
				p.accepted(g)[h.Me] = *sc.in(s, fAccept, i, r, k)
			}
		}
	}
}

// put writes machine i's own part back from its Holder.
func (sc *scenario) put(s state, i int, h *Holder) {
	for k, g := range sc.gens {
		*sc.old(s, i, k) = h.Old[g]
	}
	for r, a := range sc.attempts {
		p := h.Seen[a.Rank]
		*sc.of(s, fOpen, i, r), *sc.of(s, fAgree, i, r), *sc.of(s, fStand, i, r) = p.Opened, p.Agreed[h.Me], p.Stands[h.Me]
		for k, g := range sc.gens {
			*sc.in(s, fDealt, i, r, k), *sc.in(s, fShare, i, r, k) = p.Dealt[g], p.Share[g]
			*sc.in(s, fAccept, i, r, k), *sc.in(s, fForce, i, r, k) = p.Accepted[g][h.Me], p.InForce[g]
		}
	}
}

// allOpened says whether every dealer of re-dealing r has opened it, and
// allDealt whether every one of them has dealt generation k in it.
func (sc *scenario) allOpened(s state, r int) bool {
	for _, d := range sc.attempts[r].Dealers {
		if !*sc.of(s, fOpen, sc.index(d), r) {
			return false
		}
	}
	return true
}

func (sc *scenario) allDealt(s state, r, k int) bool {
	for _, d := range sc.attempts[r].Dealers {
		if !*sc.in(s, fDealt, sc.index(d), r, k) {
			return false
		}
	}
	return true
}

// The acts of a machine that keeps the rules.
const (
	aOpen = iota
	aAgree
	aStand
	aDeal
	aJoin
	aAccept
	aForce
)

// step is one act of machine who, in re-dealing r and — when it is of a
// generation — of generation k, and the state it leads to.
type step struct {
	who, act, r, k int8
	to             state
}

// say names a step, for the acts that led to what the walk found.
func (sc *scenario) say(st step) string {
	who, rank := sc.machines[st.who].id, sc.attempts[st.r].Rank
	switch st.act {
	case aOpen:
		return fmt.Sprintf("%s opens %d", who, rank)
	case aAgree:
		return fmt.Sprintf("%s accepts the openings of %d", who, rank)
	case aStand:
		return fmt.Sprintf("%s has %d stand", who, rank)
	case aDeal:
		return fmt.Sprintf("%s deals %s in %d", who, sc.gens[st.k], rank)
	case aJoin:
		return fmt.Sprintf("%s takes its share of %s in %d", who, sc.gens[st.k], rank)
	case aAccept:
		return fmt.Sprintf("%s accepts %s in %d", who, sc.gens[st.k], rank)
	}
	return fmt.Sprintf("%s puts %s in force in %d", who, sc.gens[st.k], rank)
}

// next returns every state one act of one machine that keeps the rules
// away. What an act does to the machine's part is what its Holder does.
func (sc *scenario) next(s state) []step {
	var out []step
	for i, m := range sc.machines {
		if !m.rules {
			continue
		}
		h := sc.holder(s, i)
		for r, a := range sc.attempts {
			act := func(what, k int, do func() error) {
				if err := do(); err != nil {
					panic(fmt.Sprintf("%s was allowed and failed: %v", sc.say(step{who: int8(i), act: int8(what), r: int8(r), k: int8(k)}), err))
				}
				c := s.clone()
				sc.put(c, i, h)
				sc.settle(c)
				out = append(out, step{who: int8(i), act: int8(what), r: int8(r), k: int8(k), to: c})
				sc.own(s, i, h)
			}
			if h.MayOpen(a.Rank) == nil {
				act(aOpen, 0, func() error { return h.Open(a.Rank) })
			}
			if !*sc.of(s, fAgree, i, r) && sc.allOpened(s, r) && h.MayAgree(a.Rank) == nil {
				act(aAgree, 0, func() error { return h.Agree(a.Rank) })
			}
			if h.MayStand(a.Rank) == nil {
				act(aStand, 0, func() error { return h.Stand(a.Rank) })
			}
			for k, gen := range sc.gens {
				if h.MayDeal(a.Rank, gen) == nil {
					act(aDeal, k, func() error { return h.Deal(a.Rank, gen) })
				}
				if has(a.Members, m.id) && sc.allDealt(s, r, k) && !*sc.in(s, fShare, i, r, k) && !*sc.in(s, fForce, i, r, k) {
					// Join does what it may: it is tried on the Holder, and what it
					// did is the act.
					if h.Join(a.Rank, gen) == nil {
						act(aJoin, k, func() error { return nil })
					}
				}
				if !*sc.in(s, fAccept, i, r, k) && h.MayAccept(a.Rank, gen) == nil {
					act(aAccept, k, func() error { return h.Accept(a.Rank, gen) })
				}
				if h.MayPutInForce(a.Rank, gen) == nil {
					act(aForce, k, func() error { _, err := h.PutInForce(a.Rank, gen); return err })
				}
			}
		}
	}
	return out
}

// standing returns the re-dealing that stands for machine i, or -1; -2
// when two do.
func (sc *scenario) standing(s state, i int) int {
	at := -1
	for r := range sc.attempts {
		if *sc.of(s, fStand, i, r) {
			if at >= 0 {
				return -2 // never, for a machine that keeps the rules
			}
			at = r
		}
	}
	return at
}

// broken says what of the scenario's claims does not hold at s, if any.
func (sc *scenario) broken(s state) string {
	// Of every generation, the holders the scenario is about hold shares of
	// one sharing, enough of them.
	for k, gen := range sc.gens {
		enough := 0
		for _, id := range sc.about {
			if *sc.old(s, sc.index(id), k) {
				enough++
			}
		}
		held := enough >= sc.need
		for r := range sc.attempts {
			n := 0
			for _, id := range sc.about {
				if *sc.in(s, fShare, sc.index(id), r, k) {
					n++
				}
			}
			held = held || n >= sc.need
		}
		if !held {
			return fmt.Sprintf("the holders %v hold no %d shares of one sharing of %s", sc.about, sc.need, gen)
		}
	}
	for i, m := range sc.machines {
		if !m.rules {
			continue
		}
		at := sc.standing(s, i)
		if at == -2 {
			return fmt.Sprintf("two re-dealings stand for %s", m.id)
		}
		for k, gen := range sc.gens {
			in := false
			for r := range sc.attempts {
				if !*sc.in(s, fForce, i, r, k) {
					continue
				}
				in = true
				if r != at {
					return fmt.Sprintf("%s put %s in force in a re-dealing that does not stand for it", m.id, gen)
				}
			}
			// What a machine that keeps the rules holds of a generation once
			// it has put it in force.
			if in {
				if *sc.old(s, i, k) {
					return fmt.Sprintf("%s put %s in force and kept its old share", m.id, gen)
				}
				for r := range sc.attempts {
					if *sc.in(s, fShare, i, r, k) != (r == at) {
						return fmt.Sprintf("%s put %s in force in the re-dealing of rank %d and its shares of it are not that one alone", m.id, gen, sc.attempts[at].Rank)
					}
				}
			} else if m.holds && !*sc.old(s, i, k) {
				return fmt.Sprintf("%s destroyed its old share of %s with the generation not in force", m.id, gen)
			}
		}
	}
	// No two dealers of a re-dealing with two re-dealings standing for them,
	// one of them that one.
	for r, a := range sc.attempts {
		on, elsewhere := false, false
		for _, d := range a.Dealers {
			i := sc.index(d)
			if !sc.machines[i].rules {
				continue
			}
			switch at := sc.standing(s, i); {
			case at == r:
				on = true
			case at >= 0 && sc.attempts[at].Order < a.Order:
				elsewhere = true
			}
		}
		if on && elsewhere {
			return fmt.Sprintf("of the dealers of the re-dealing of rank %d it stands for one, and an earlier one for another", a.Rank)
		}
	}
	// No two re-dealings can each be shown to stand: by the records of as
	// many members of its new set as give a key, a loose machine's among
	// them.
	shown := -1
	for r, a := range sc.attempts {
		n := 0
		for _, m := range a.Members {
			if *sc.of(s, fStand, sc.index(m), r) {
				n++
			}
		}
		if n >= sc.need {
			if shown >= 0 {
				return fmt.Sprintf("the re-dealings of ranks %d and %d can each be shown to stand, by %d members", sc.attempts[shown].Rank, a.Rank, sc.need)
			}
			shown = r
		}
	}
	// Of two re-dealings of one place in the order with a machine that
	// keeps the rules in both new sets, at most one stands for any machine
	// that keeps the rules.
	for r, a := range sc.attempts {
		for q, b := range sc.attempts {
			if q <= r || a.Order != b.Order {
				continue
			}
			shared := false
			for _, m := range a.Members {
				shared = shared || (has(b.Members, m) && sc.machines[sc.index(m)].rules)
			}
			if !shared {
				continue
			}
			one, other := false, false
			for i, m := range sc.machines {
				if m.rules {
					one, other = one || sc.standing(s, i) == r, other || sc.standing(s, i) == q
				}
			}
			if one && other {
				return fmt.Sprintf("the re-dealings of ranks %d and %d have one place in the order, and each stands for a machine that keeps the rules", a.Rank, b.Rank)
			}
		}
	}
	return ""
}

// done says whether a re-dealing stands for every one of its dealers that
// keeps the rules, with every generation in force for them.
func (sc *scenario) done(s state) bool {
	for r, a := range sc.attempts {
		all, any := true, false
		for _, d := range a.Dealers {
			i := sc.index(d)
			if !sc.machines[i].rules {
				continue
			}
			any = true
			if sc.standing(s, i) != r {
				all = false
			}
			for k := range sc.gens {
				if !*sc.in(s, fForce, i, r, k) {
					all = false
				}
			}
		}
		if all && any {
			return true
		}
	}
	return false
}

// atTheLimit says whether a state is of the limit of the rules: no
// re-dealing stands for a holder that keeps the rules, and each of them
// holds its old share of every generation — nothing was destroyed, and its
// old sharing opens every generation still.
func (sc *scenario) atTheLimit(s state) bool {
	for i, m := range sc.machines {
		if !m.rules || !m.holds {
			continue
		}
		if sc.standing(s, i) >= 0 {
			return false
		}
		for k := range sc.gens {
			if !*sc.old(s, i, k) {
				return false
			}
		}
	}
	return true
}

// walk visits every state the scenario can reach. It returns how many,
// and the first claim found broken with the acts that led there; the acts
// that lead to a state from which no re-dealing can come to stand whole,
// but of the scenario's limit; and how many states of that limit it found.
func (sc *scenario) walk() (states int, broken string, stuck string, limited int) {
	type node struct {
		s    state
		from int32
		by   step // the act that first led here; its state is not kept twice
	}
	type edge struct{ from, to int32 }
	first := sc.start()
	nodes := []node{{s: first, from: -1}}
	seen := map[string]int32{sc.class(first): 0}
	var edges []edge
	path := func(n int32) string {
		var acts []string
		for ; nodes[n].from >= 0; n = nodes[n].from {
			acts = append(acts, sc.say(nodes[n].by))
		}
		for i, j := 0, len(acts)-1; i < j; i, j = i+1, j-1 {
			acts[i], acts[j] = acts[j], acts[i]
		}
		return strings.Join(acts, "; ")
	}
	for n := int32(0); int(n) < len(nodes); n++ {
		if b := sc.broken(nodes[n].s); b != "" {
			return len(nodes), b + " — after: " + path(n), "", 0
		}
		for _, st := range sc.next(nodes[n].s) {
			k := sc.class(st.to)
			m, ok := seen[k]
			if !ok {
				m = int32(len(nodes))
				seen[k] = m
				by := st
				by.to = nil
				nodes = append(nodes, node{s: st.to, from: n, by: by})
			}
			edges = append(edges, edge{n, m})
		}
	}
	// From every state, a state where a re-dealing stands whole is
	// reachable: walked backwards from those states, over the states one
	// act before each.
	begin := make([]int32, len(nodes)+1)
	for _, e := range edges {
		begin[e.to+1]++
	}
	for n := range nodes {
		begin[n+1] += begin[n]
	}
	before, fill := make([]int32, len(edges)), append([]int32{}, begin[:len(nodes)]...)
	for _, e := range edges {
		before[fill[e.to]] = e.from
		fill[e.to]++
	}
	can := make([]bool, len(nodes))
	var queue []int32
	for n := range nodes {
		if sc.done(nodes[n].s) {
			can[n] = true
			queue = append(queue, int32(n))
		}
	}
	for len(queue) > 0 {
		n := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, p := range before[begin[n]:begin[n+1]] {
			if !can[p] {
				can[p] = true
				queue = append(queue, p)
			}
		}
	}
	for n := range nodes {
		if can[n] {
			continue
		}
		if sc.limit != "" && sc.atTheLimit(nodes[n].s) {
			limited++
			continue
		}
		return len(nodes), "", path(int32(n)), limited
	}
	return len(nodes), "", "", limited
}

// The deployments walked. In each, 1, 2 and 3 hold the sharings, two of
// three — in the last, 1 to 4, three of four —; R1, R2 and R3 are machines
// of the reserve, in the operator's order.
func scenarios() []scenario {
	replaceBy := func(rank int, lost ID, by ID) Attempt {
		a := Attempt{Rank: rank, Order: rank, Leaves: lost}
		for _, id := range []ID{"1", "2", "3"} {
			if id != lost {
				a.Dealers = append(a.Dealers, id)
				a.Members = append(a.Members, id)
			}
		}
		a.Members = append(a.Members, by)
		return a
	}
	// inPlaceOf is replaceBy with the re-dealing's place in the order
	// apart from its rank: two of one place have two ranks.
	inPlaceOf := func(rank, order int, lost ID, by ID) Attempt {
		a := replaceBy(rank, lost, by)
		a.Order = order
		return a
	}
	renewal := Attempt{Rank: 0, Dealers: []ID{"1", "2", "3"}, Members: []ID{"1", "2", "3"}}
	holder := func(id ID, rules bool) machine { return machine{id: id, rules: rules, holds: true} }
	reserve := func(id ID) machine { return machine{id: id} }
	// keeps is a machine of the reserve that keeps the rules.
	keeps := func(id ID) machine { return machine{id: id, rules: true} }
	one := []string{"g"}
	return []scenario{
		{
			name:     "holder 1 lost; the first machine of the reserve, and the second when the first does not answer",
			machines: []machine{holder("2", true), holder("3", true), reserve("R1"), reserve("R2")},
			attempts: []Attempt{replaceBy(1, "1", "R1"), replaceBy(2, "1", "R2")},
			gens:     one, about: []ID{"2", "3"}, need: 2, alike: []ID{"2", "3"},
		},
		{
			name:     "the same, of a set that holds no share yet",
			machines: []machine{holder("2", true), holder("3", true), reserve("R1"), reserve("R2")},
			attempts: []Attempt{replaceBy(1, "1", "R1"), replaceBy(2, "1", "R2")},
			about:    []ID{"2", "3"}, need: 2, alike: []ID{"2", "3"},
		},
		{
			name:     "the same, of a set that holds two generations, each dealt apart",
			machines: []machine{holder("2", true), holder("3", true), reserve("R1"), reserve("R2")},
			attempts: []Attempt{replaceBy(1, "1", "R1"), replaceBy(2, "1", "R2")},
			gens:     []string{"g", "h"}, about: []ID{"2", "3"}, need: 2, alike: []ID{"2", "3"}, long: true,
		},
		{
			name:     "a renewal under way when holder 1 is lost, or cut off and back; then the reserve",
			machines: []machine{holder("1", false), holder("2", true), holder("3", true), reserve("R1"), reserve("R2")},
			attempts: []Attempt{renewal, replaceBy(1, "1", "R1"), replaceBy(2, "1", "R2")},
			gens:     one, about: []ID{"2", "3"}, need: 2, alike: []ID{"2", "3"}, long: true,
		},
		{
			name:     "a renewal among three holders that all keep the rules, and a replacement of holder 1 begun beside it",
			machines: []machine{holder("1", true), holder("2", true), holder("3", true), reserve("R1")},
			attempts: []Attempt{renewal, replaceBy(1, "1", "R1")},
			gens:     one, about: []ID{"1", "2", "3"}, need: 2, alike: []ID{"2", "3"},
		},
		{
			name:     "two replacements that name different holders lost: 1 by R1, and 3 by R2",
			machines: []machine{holder("1", true), holder("2", true), holder("3", true), reserve("R1"), reserve("R2")},
			attempts: []Attempt{replaceBy(1, "1", "R1"), replaceBy(2, "3", "R2")},
			gens:     one, about: []ID{"1", "2", "3"}, need: 2,
		},
		{
			name:     "holder 1 lost; three machines of the reserve, one after another",
			machines: []machine{holder("2", true), holder("3", true), reserve("R1"), reserve("R2"), reserve("R3")},
			attempts: []Attempt{replaceBy(1, "1", "R1"), replaceBy(2, "1", "R2"), replaceBy(3, "1", "R3")},
			gens:     one, about: []ID{"2", "3"}, need: 2, alike: []ID{"2", "3"}, long: true,
		},
		{
			name: "three of four: holder 1 lost, the three that stay all deal; two machines of the reserve",
			machines: []machine{
				{id: "2", rules: true, holds: true}, {id: "3", rules: true, holds: true}, {id: "4", rules: true, holds: true},
				reserve("R1"), reserve("R2"),
			},
			attempts: []Attempt{
				{Rank: 1, Order: 1, Leaves: "1", Dealers: []ID{"2", "3", "4"}, Members: []ID{"2", "3", "4", "R1"}},
				{Rank: 2, Order: 2, Leaves: "1", Dealers: []ID{"2", "3", "4"}, Members: []ID{"2", "3", "4", "R2"}},
			},
			gens: one, about: []ID{"2", "3", "4"}, need: 3, alike: []ID{"2", "3", "4"},
		},
		// Two re-dealings of one place in the order: the first machine of
		// the reserve would come into one place of the set, or into
		// another. A holder comes to keep such a re-dealing on the question
		// of one other holder — one that is astray, or one that held a
		// machine lost that came back —, and it is not kept from the one
		// the others then begin.
		{
			name:     "holder 1, astray, names 3 lost; 2 and 3 name 1 lost: the first machine of the reserve into two places",
			machines: []machine{holder("1", false), holder("2", true), holder("3", true), keeps("R1")},
			attempts: []Attempt{inPlaceOf(1, 1, "3", "R1"), inPlaceOf(2, 1, "1", "R1")},
			gens:     one, about: []ID{"2", "3", "R1"}, need: 2,
		},
		{
			name:     "the same, with the machine of the reserve astray and the three holders keeping the rules",
			machines: []machine{holder("1", true), holder("2", true), holder("3", true), reserve("R1")},
			attempts: []Attempt{inPlaceOf(1, 1, "3", "R1"), inPlaceOf(2, 1, "1", "R1")},
			gens:     one, about: []ID{"1", "2", "3"}, need: 2,
		},
		{
			name:     "each of three holders named lost by the two others: the first machine of the reserve into three places",
			machines: []machine{holder("1", true), holder("2", true), holder("3", true), reserve("R1")},
			attempts: []Attempt{inPlaceOf(1, 1, "1", "R1"), inPlaceOf(2, 1, "2", "R1"), inPlaceOf(3, 1, "3", "R1")},
			gens:     one, about: []ID{"1", "2", "3"}, need: 2, long: true,
			limit: "each holder accepted the openings of a re-dealing that leaves another holder out, and each re-dealing waits for the acceptance of one that gave its own to another side",
		},
		{
			name:     "the first machine of the reserve into two places, and the second into one of them",
			machines: []machine{holder("1", false), holder("2", true), holder("3", true), keeps("R1"), reserve("R2")},
			attempts: []Attempt{inPlaceOf(1, 1, "3", "R1"), inPlaceOf(2, 1, "1", "R1"), inPlaceOf(3, 2, "1", "R2")},
			gens:     one, about: []ID{"2", "3", "R1"}, need: 2, long: true,
		},
		// Four holders, and two places: holders 1 and 4 each named lost by
		// the holders that stay without it. Holders 2 and 3 stay in both
		// re-dealings, and two of them may choose two sides.
		{
			name:     "four holders; 1 and 4 each named lost: the first machine of the reserve into two places",
			machines: []machine{holder("1", true), holder("2", true), holder("3", true), holder("4", true), keeps("R1")},
			attempts: []Attempt{
				{Rank: 1, Order: 1, Leaves: "1", Dealers: []ID{"2", "3", "4"}, Members: []ID{"2", "3", "4", "R1"}},
				{Rank: 2, Order: 1, Leaves: "4", Dealers: []ID{"1", "2", "3"}, Members: []ID{"1", "2", "3", "R1"}},
			},
			gens: one, about: []ID{"1", "2", "3", "4"}, need: 3, long: true,
			limit: "holders 2 and 3, of both new sets, accepted the openings of two sides",
		},
	}
}

func TestEveryOrderOfActsKeepsTheKeysAndTheSet(t *testing.T) {
	for _, sc := range scenarios() {
		if sc.long && raceDetector {
			t.Logf("%s: not walked under the race detector", sc.name)
			continue
		}
		states, broken, stuck, limited := sc.walk()
		t.Logf("%s: %d states", sc.name, states)
		require.Emptyf(t, broken, "%s", sc.name)
		require.Emptyf(t, stuck, "%s: no re-dealing can come to stand whole any more after: %s", sc.name, stuck)
		require.Greater(t, states, 40, sc.name)
		if sc.limit != "" {
			// The limit is reached, and is all there is past what can finish.
			require.Positivef(t, limited, "%s: the limit said is never reached: %s", sc.name, sc.limit)
			t.Logf("%s: %d states of the limit: %s; nothing destroyed, the old sharing opens every generation", sc.name, limited, sc.limit)
		}
	}
}

// What the walk is worth: with a rule taken out of a copy of the rules it
// finds the run that loses a key. Here the copy is in the test — a holder
// for which a re-dealing stands on the acceptances of its openings alone,
// whatever it has opened since — and the breaks of the package's own code
// are held the same way from outside (the test must fail when a rule is
// taken out of redeal.go).
func TestTheWalkFindsAKeyLostWhenTheRuleIsLeftOut(t *testing.T) {
	sc := scenarios()[0]
	careless := func(s state, i, r int) bool { // the certificate of the openings, and nothing of what it opened later
		if sc.standing(s, i) != -1 {
			return false
		}
		for _, m := range sc.attempts[r].Members {
			if !*sc.of(s, fAgree, sc.index(m), r) {
				return false
			}
		}
		return true
	}
	first := sc.start()
	seen := map[string]bool{sc.class(first): true}
	queue := []state{first}
	lost := ""
	for len(queue) > 0 && lost == "" {
		s := queue[0]
		queue = queue[1:]
		var nexts []state
		for _, st := range sc.next(s) {
			nexts = append(nexts, st.to)
		}
		for i, m := range sc.machines {
			for r := range sc.attempts {
				if m.rules && careless(s, i, r) {
					c := s.clone()
					*sc.of(c, fStand, i, r) = true
					sc.settle(c)
					nexts = append(nexts, c)
				}
			}
		}
		for _, n := range nexts {
			if k := sc.class(n); !seen[k] {
				seen[k] = true
				if b := sc.broken(n); strings.Contains(b, "hold no 2 shares of one sharing of g") {
					lost = b
					break
				}
				queue = append(queue, n)
			}
		}
	}
	require.NotEmpty(t, lost, "without the rule, two holders end with shares of two sharings of a generation")
}

func TestHolder_TheRulesOneByOne(t *testing.T) {
	first := Attempt{Rank: 1, Order: 1, Dealers: []ID{"2", "3"}, Members: []ID{"2", "3", "R1"}}
	second := Attempt{Rank: 2, Order: 2, Dealers: []ID{"2", "3"}, Members: []ID{"2", "3", "R2"}}
	h, err := NewHolder("2", []string{"g", "h"}, first, second)
	require.NoError(t, err)
	require.Error(t, h.Add(first), "a rank names one new set")
	require.Error(t, h.Add(Attempt{Rank: 3}), "a re-dealing with nobody in it")
	for _, err := range []error{h.MayOpen(7), h.MayDeal(7, "g"), h.Join(7, "g"), h.MayAccept(7, "g"), h.MayAgree(7), h.MayStand(7),
		h.MayPutInForce(7, "g"), h.Accepted(7, "g", "3"), h.Agreed(7, "3"), h.Stood(7, "3")} {
		require.ErrorContains(t, err, "no re-dealing of rank 7 is known")
	}

	// opening: once, by a dealer. Dealing a generation: in a re-dealing it
	// has opened, once, and a share it holds.
	require.ErrorContains(t, h.MayDeal(1, "g"), "has not opened")
	require.NoError(t, h.Open(1))
	require.ErrorContains(t, h.Open(1), "opened once")
	require.NoError(t, h.Deal(1, "g"))
	require.ErrorContains(t, h.Deal(1, "g"), "dealt once")
	require.ErrorContains(t, h.MayDeal(1, "another"), "holds no share")
	other, err := NewHolder("R1", nil, first)
	require.NoError(t, err)
	require.ErrorContains(t, other.MayOpen(1), "does not deal")
	require.ErrorContains(t, other.MayDeal(1, "g"), "has not opened")

	// accepting a generation: with the share of its new sharing, and not
	// before; and that generation, not another
	require.ErrorContains(t, h.MayAccept(1, "g"), "no checked share")
	require.NoError(t, h.Join(1, "g"))
	require.NoError(t, h.Accept(1, "g"))
	require.ErrorContains(t, h.Accept(1, "h"), "no checked share of h")
	stranger, err := NewHolder("1", []string{"g"}, first)
	require.NoError(t, err)
	for _, err := range []error{stranger.Join(1, "g"), stranger.MayAccept(1, "g"), stranger.MayAgree(1), stranger.MayStand(1), stranger.MayPutInForce(1, "g"),
		h.Accepted(1, "g", "1"), h.Agreed(1, "1"), h.Stood(1, "1")} {
		require.ErrorContains(t, err, "no member")
	}

	// standing: on the acceptances of the openings by all members
	require.ErrorContains(t, h.MayStand(1), "no acceptance of its openings by 2")
	require.NoError(t, h.Agree(1))
	require.ErrorContains(t, h.MayStand(1), "no acceptance of its openings by 3")
	require.NoError(t, h.Agreed(1, "3"))
	require.ErrorContains(t, h.MayStand(1), "no acceptance of its openings by R1")
	require.NoError(t, h.Agreed(1, "R1"))
	require.NoError(t, h.MayStand(1))

	// ... unless it has opened a later one: then behind another of its dealers
	require.NoError(t, h.Open(2))
	require.ErrorContains(t, h.MayStand(1), "has opened the re-dealing of rank 2")
	require.NoError(t, h.Stood(1, "R1"))
	require.ErrorContains(t, h.MayStand(1), "has opened the re-dealing of rank 2", "a machine that does not deal in the later one is nobody to go behind")
	require.NoError(t, h.Stood(1, "3"))
	require.NoError(t, h.MayStand(1))

	// until one stands it takes part in both; what it gives of a generation
	// meanwhile is every share it holds of it
	require.ErrorContains(t, h.MayPutInForce(1, "g"), "does not stand")
	require.NoError(t, h.Deal(2, "g"))
	require.NoError(t, h.Join(2, "g"))
	require.NoError(t, h.Join(2, "h"))
	old, ranks := h.Gives("g")
	require.True(t, old)
	require.Equal(t, []int{1, 2}, ranks)
	_, standing := h.Standing()
	require.False(t, standing)
	require.NoError(t, h.Stand(1))
	at, standing := h.Standing()
	require.True(t, standing)
	require.Equal(t, 1, at)
	require.ErrorContains(t, h.Stand(1), "stands for 2 already")
	require.ErrorContains(t, h.MayStand(2), "stands for 2 already")

	// a generation in force: where the re-dealing stands, with the share,
	// on the acceptances of all members for it
	require.ErrorContains(t, h.MayPutInForce(2, "g"), "does not stand")
	require.ErrorContains(t, h.MayPutInForce(1, "h"), "no checked share of h")
	require.ErrorContains(t, h.MayPutInForce(1, "g"), "no acceptance of g by 3")
	require.NoError(t, h.Accepted(1, "g", "3"))
	require.NoError(t, h.Accepted(1, "h", "R1"))
	require.ErrorContains(t, h.MayPutInForce(1, "g"), "no acceptance of g by R1", "the acceptance of another generation is not this one's")
	require.NoError(t, h.Accepted(1, "g", "R1"))
	destroyed, err := h.PutInForce(1, "g")
	require.NoError(t, err)
	require.Equal(t, []int{2}, destroyed)
	_, err = h.PutInForce(1, "g")
	require.ErrorContains(t, err, "in force in the re-dealing of rank 1 already")
	old, ranks = h.Gives("g")
	require.False(t, old)
	require.Equal(t, []int{1}, ranks)
	// the other generation is as it was: the old share, and the share of
	// the re-dealing that does not stand
	old, ranks = h.Gives("h")
	require.True(t, old)
	require.Equal(t, []int{2}, ranks)

	// and from then on: no part in any other re-dealing of the set
	third := Attempt{Rank: 3, Order: 3, Dealers: []ID{"2", "3"}, Members: []ID{"2", "3", "R3"}}
	require.NoError(t, h.Add(third))
	for _, err := range []error{h.MayOpen(3), h.MayDeal(2, "h"), h.Join(2, "g"), h.MayAgree(2), h.MayAgree(3)} {
		require.ErrorContains(t, err, "the re-dealing of rank 1 stands for 2: it takes part in no other")
	}
	// in the one that stands it goes on with the other generation, and
	// deals no share it has destroyed
	require.ErrorContains(t, h.MayDeal(1, "g"), "holds no share")
	require.NoError(t, h.Deal(1, "h"))
	require.NoError(t, h.Join(1, "h"))
	require.NoError(t, h.Accept(1, "h"))
	require.NoError(t, h.Accepted(1, "h", "3"))
	destroyed, err = h.PutInForce(1, "h")
	require.NoError(t, err)
	require.Equal(t, []int{2}, destroyed)
	old, ranks = h.Gives("h")
	require.False(t, old)
	require.Equal(t, []int{1}, ranks)

	// A machine of the reserve holds no old share: the re-dealing stands for
	// it on the same acceptances, and it puts a generation in force on its.
	for _, m := range first.Members {
		require.NoError(t, other.Agreed(1, m))
	}
	require.NoError(t, other.Stand(1))
	require.NoError(t, other.Join(1, "g"))
	for _, m := range first.Members {
		require.NoError(t, other.Accepted(1, "g", m))
	}
	destroyed, err = other.PutInForce(1, "g")
	require.NoError(t, err)
	require.Empty(t, destroyed)
}

// Of the re-dealings of a set that leave different holders out — the
// replacements of different machines — a holder accepts the openings of
// those that leave one holder out, for good: a re-dealing stands on that
// act of every member of its new set, and this holder's goes to one side.
// It knows more than one of them, and opens, deals and takes its share in
// each as far as it may. One it can accept the openings of no more it does
// not open, and one it opened before holds nothing back. The machine that
// comes in accepts the openings after every holder that deals in the
// re-dealing.
func TestHolder_TheOpeningsOfOneSideAccepted(t *testing.T) {
	// Holder 2 of three. Holder 1 named 3 lost, and holders 2 and 3 named 1
	// lost: the first machine of the reserve into the place of 3, or of 1;
	// and the second machine of the reserve after it, into either.
	into3 := Attempt{Rank: 1, Order: 1, Leaves: "3", Dealers: []ID{"1", "2"}, Members: []ID{"1", "2", "R1"}}
	into1 := Attempt{Rank: 2, Order: 1, Leaves: "1", Dealers: []ID{"2", "3"}, Members: []ID{"2", "3", "R1"}}
	next1 := Attempt{Rank: 3, Order: 2, Leaves: "1", Dealers: []ID{"2", "3"}, Members: []ID{"2", "3", "R2"}}
	next3 := Attempt{Rank: 4, Order: 2, Leaves: "3", Dealers: []ID{"1", "2"}, Members: []ID{"1", "2", "R2"}}
	h, err := NewHolder("2", []string{"g"}, into3, into1, next1, next3)
	require.NoError(t, err)
	// It takes part in both of the first place as far as it may, and opens
	// one of the next that leaves 3 out.
	for _, rank := range []int{1, 2} {
		require.NoError(t, h.Open(rank))
		require.NoError(t, h.Deal(rank, "g"))
		require.NoError(t, h.Join(rank, "g"))
		require.NoError(t, h.Accept(rank, "g"))
		require.NoError(t, h.MayAgree(rank))
	}
	require.NoError(t, h.Open(4))
	// Its acceptance of the openings goes to the side that leaves 1 out,
	// and from then on to no re-dealing that leaves another holder out; to
	// another of its own side it still may.
	require.NoError(t, h.Agree(2))
	require.ErrorContains(t, h.MayAgree(1), "has accepted the openings of the re-dealing of rank 2, which leaves 1 out, and this one leaves 3 out")
	require.ErrorContains(t, h.Agree(1), "it accepts the openings of those that leave one holder out")
	require.NoError(t, h.MayAgree(3), "another of its side")
	// One of the other side it opens no more.
	other := Attempt{Rank: 5, Order: 3, Leaves: "3", Dealers: []ID{"1", "2"}, Members: []ID{"1", "2", "R3"}}
	require.NoError(t, h.Add(other))
	require.ErrorContains(t, h.MayOpen(5), "which leaves 1 out, and this one leaves 3 out")
	// The others' acceptances of the one it did not accept change nothing:
	// it does not stand for this machine without its own.
	for _, m := range []ID{"1", "R1"} {
		require.NoError(t, h.Agreed(1, m))
	}
	require.Error(t, h.MayStand(1))
	// The one it accepted stands for it on the acceptances of all: what it
	// opened of the other side — of a later place in the order, too —
	// holds it back from nothing.
	for _, m := range []ID{"3", "R1"} {
		require.NoError(t, h.Agreed(2, m))
	}
	require.NoError(t, h.MayStand(2))
	require.NoError(t, h.Stand(2))
	at, standing := h.Standing()
	require.True(t, standing)
	require.Equal(t, 2, at)

	// The machine that comes in accepts the openings after every holder that
	// deals in the re-dealing.
	in, err := NewHolder("R1", nil, into1)
	require.NoError(t, err)
	require.ErrorContains(t, in.MayAgree(2), "accepts its openings after every holder that deals in it: 2 has not")
	require.NoError(t, in.Agreed(2, "2"))
	require.ErrorContains(t, in.MayAgree(2), "3 has not")
	require.NoError(t, in.Agreed(2, "3"))
	require.NoError(t, in.MayAgree(2))
}

// What the walk is worth for the rule of one side: with it taken out of a
// copy of the rules — a holder that accepts the openings of every
// re-dealing whose openings are all there — the walk finds, of two
// replacements that name different holders lost, both standing by as many
// members as give a key: two lineages of one set, either of which a reader
// can be shown.
func TestTheWalkFindsTwoLineagesWhenTheSideRuleIsLeftOut(t *testing.T) {
	var sc scenario
	for _, c := range scenarios() {
		if strings.HasPrefix(c.name, "two replacements that name different holders lost") {
			sc = c
		}
	}
	require.NotEmpty(t, sc.name)
	first := sc.start()
	seen := map[string]bool{sc.class(first): true}
	queue := []state{first}
	apart := ""
	for len(queue) > 0 && apart == "" {
		s := queue[0]
		queue = queue[1:]
		var nexts []state
		for _, st := range sc.next(s) {
			nexts = append(nexts, st.to)
		}
		for i, m := range sc.machines {
			for r, a := range sc.attempts {
				// The careless acceptance: a member, the openings all there,
				// none standing for it yet, whatever it accepted before.
				if m.rules && has(a.Members, m.id) && !*sc.of(s, fAgree, i, r) && sc.allOpened(s, r) && sc.standing(s, i) == -1 {
					c := s.clone()
					*sc.of(c, fAgree, i, r) = true
					sc.settle(c)
					nexts = append(nexts, c)
				}
			}
		}
		for _, n := range nexts {
			if k := sc.class(n); !seen[k] {
				seen[k] = true
				if b := sc.broken(n); strings.Contains(b, "can each be shown to stand") {
					apart = b
					break
				}
				queue = append(queue, n)
			}
		}
	}
	require.NotEmpty(t, apart, "without the rule of one side, two re-dealings of one set each come to stand")
}
