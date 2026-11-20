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
// A scenario names the holders of one sharing, the re-dealings of it that
// may be under way at once, and how each machine behaves. A machine that
// keeps the rules does, at any moment and in any order, whatever a Holder
// allows it: deal, take its share of a re-dealing whose dealings are all
// there, accept, put in force. A loose machine keeps no rule: it deals if
// it is a dealer, and signs an acceptance or a record of "in force" for
// any re-dealing whose dealings are there, whenever it likes — a machine
// of the reserve in an attacker's hands, a holder that was cut off and
// comes back, one that is slow or dead. Whatever a machine has signed is
// seen by every other at once. That covers every delay of every record:
// no rule asks for the absence of a record, so a machine that has not yet
// seen one does nothing it could not also do having seen it, and each such
// run is among those walked here.
//
// At every state reached:
//
//   - the holders the scenario is about hold shares of one sharing among
//     them — the old one, or one re-dealing's — enough to give the key;
//   - no two dealers of a re-dealing have put two different re-dealings in
//     force, one of them that one;
//   - a holder that destroyed its old share holds the share of the one
//     re-dealing it put in force, and no other;
//
// and from every state a state is still reachable in which a re-dealing
// stands for all who deal in it and keep the rules: the rules never lock
// the holders out of finishing.

type machine struct {
	id    ID
	rules bool // it keeps the rules; a loose machine keeps none
	holds bool // it holds a share of the sharing being replaced
}

type scenario struct {
	name     string
	machines []machine
	attempts []Attempt
	// about are the holders whose shares must give the key at every
	// state; of them, need hold shares of one sharing.
	about []ID
	need  int
}

// state is every machine's part, as flags: by machine, then by re-dealing.
type state struct {
	old    []bool
	dealt  [][]bool
	share  [][]bool
	accept [][]bool
	force  [][]bool
}

func (sc *scenario) start() *state {
	n, r := len(sc.machines), len(sc.attempts)
	s := &state{old: make([]bool, n)}
	grid := func() [][]bool {
		g := make([][]bool, n)
		for i := range g {
			g[i] = make([]bool, r)
		}
		return g
	}
	s.dealt, s.share, s.accept, s.force = grid(), grid(), grid(), grid()
	for i, m := range sc.machines {
		s.old[i] = m.holds
	}
	return s
}

func (s *state) clone() *state {
	c := &state{old: append([]bool{}, s.old...)}
	cp := func(g [][]bool) [][]bool {
		out := make([][]bool, len(g))
		for i := range g {
			out[i] = append([]bool{}, g[i]...)
		}
		return out
	}
	c.dealt, c.share, c.accept, c.force = cp(s.dealt), cp(s.share), cp(s.accept), cp(s.force)
	return c
}

func (s *state) key() string {
	var b strings.Builder
	bit := func(v bool) {
		if v {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	for i := range s.old {
		bit(s.old[i])
		for _, g := range [][][]bool{s.dealt, s.share, s.accept, s.force} {
			for _, v := range g[i] {
				bit(v)
			}
		}
		b.WriteByte(' ')
	}
	return b.String()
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
// have signed.
func (sc *scenario) holder(s *state, i int) *Holder {
	h, err := NewHolder(sc.machines[i].id, s.old[i], sc.attempts...)
	if err != nil {
		panic(err)
	}
	for r, a := range sc.attempts {
		p := h.Seen[a.Rank]
		p.Dealt, p.Share = s.dealt[i][r], s.share[i][r]
		for _, m := range a.Members {
			j := sc.index(m)
			if s.accept[j][r] {
				p.Accepted[m] = true
			}
			if s.force[j][r] {
				p.InForce[m] = true
			}
		}
	}
	return h
}

// put writes machine i's own part back from its Holder.
func (sc *scenario) put(s *state, i int, h *Holder) {
	s.old[i] = h.Old
	for r, a := range sc.attempts {
		p := h.Seen[a.Rank]
		s.dealt[i][r], s.share[i][r] = p.Dealt, p.Share
		s.accept[i][r], s.force[i][r] = p.Accepted[h.Me], p.InForce[h.Me]
	}
}

// allDealt says whether every dealer of re-dealing r has dealt.
func (sc *scenario) allDealt(s *state, r int) bool {
	for _, d := range sc.attempts[r].Dealers {
		if !s.dealt[sc.index(d)][r] {
			return false
		}
	}
	return true
}

type step struct {
	what string
	to   *state
}

// next returns every state one act of one machine away.
func (sc *scenario) next(s *state) []step {
	var out []step
	for i, m := range sc.machines {
		for r, a := range sc.attempts {
			if !m.rules {
				// A loose machine: its dealing if it is a dealer and holds a share, and
				// any signature once the dealings are there.
				if has(a.Dealers, m.id) && s.old[i] && !s.dealt[i][r] {
					c := s.clone()
					c.dealt[i][r] = true
					out = append(out, step{fmt.Sprintf("%s deals in %d", m.id, a.Rank), c})
				}
				if has(a.Members, m.id) && sc.allDealt(s, r) {
					if !s.accept[i][r] {
						c := s.clone()
						c.accept[i][r] = true
						out = append(out, step{fmt.Sprintf("%s accepts %d", m.id, a.Rank), c})
					}
					if !s.force[i][r] {
						c := s.clone()
						c.force[i][r] = true
						out = append(out, step{fmt.Sprintf("%s says %d is in force", m.id, a.Rank), c})
					}
				}
				continue
			}
			h := sc.holder(s, i)
			act := func(what string, do func(*Holder) error) {
				g := sc.holder(s, i)
				if err := do(g); err != nil {
					panic(fmt.Sprintf("%s was allowed and failed: %v", what, err))
				}
				c := s.clone()
				sc.put(c, i, g)
				out = append(out, step{what, c})
			}
			if h.MayDeal(a.Rank) == nil {
				act(fmt.Sprintf("%s deals in %d", m.id, a.Rank), func(g *Holder) error { return g.Deal(a.Rank) })
			}
			if has(a.Members, m.id) && sc.allDealt(s, r) && !s.share[i][r] && !s.force[i][r] {
				g := sc.holder(s, i)
				if g.Join(a.Rank) == nil {
					c := s.clone()
					sc.put(c, i, g)
					out = append(out, step{fmt.Sprintf("%s takes its share of %d", m.id, a.Rank), c})
				}
			}
			if !s.accept[i][r] && h.MayAccept(a.Rank) == nil {
				act(fmt.Sprintf("%s accepts %d", m.id, a.Rank), func(g *Holder) error { return g.Accept(a.Rank) })
			}
			if h.MayPutInForce(a.Rank) == nil {
				act(fmt.Sprintf("%s puts %d in force", m.id, a.Rank), func(g *Holder) error { _, err := g.PutInForce(a.Rank); return err })
			}
		}
	}
	return out
}

// standing returns the re-dealing machine i has put in force, or -1.
func (sc *scenario) standing(s *state, i int) int {
	at := -1
	for r := range sc.attempts {
		if s.force[i][r] {
			if at >= 0 {
				return -2 // two: never, for a machine that keeps the rules
			}
			at = r
		}
	}
	return at
}

// broken says what of the scenario's claims does not hold at s, if any.
func (sc *scenario) broken(s *state) string {
	// The holders the scenario is about hold shares of one sharing, enough of them.
	enough := 0
	for _, id := range sc.about {
		if s.old[sc.index(id)] {
			enough++
		}
	}
	held := enough >= sc.need
	for r := range sc.attempts {
		n := 0
		for _, id := range sc.about {
			if s.share[sc.index(id)][r] {
				n++
			}
		}
		held = held || n >= sc.need
	}
	if !held {
		return fmt.Sprintf("the holders %v hold no %d shares of one sharing", sc.about, sc.need)
	}
	for i, m := range sc.machines {
		if !m.rules {
			continue
		}
		at := sc.standing(s, i)
		if at == -2 {
			return fmt.Sprintf("%s has put two re-dealings in force", m.id)
		}
		// What a machine that keeps the rules holds once a re-dealing stands for it.
		if at >= 0 {
			if s.old[i] {
				return fmt.Sprintf("%s put a re-dealing in force and kept its old share", m.id)
			}
			for r := range sc.attempts {
				if s.share[i][r] != (r == at) {
					return fmt.Sprintf("%s put the re-dealing of rank %d in force and its shares are not that one alone", m.id, sc.attempts[at].Rank)
				}
			}
		} else if m.holds && !s.old[i] {
			return fmt.Sprintf("%s destroyed its old share with no re-dealing in force", m.id)
		}
	}
	// No two dealers of a re-dealing in force on two re-dealings, one of them that one.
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
			case at >= 0 && sc.attempts[at].Rank < a.Rank:
				elsewhere = true
			}
		}
		if on && elsewhere {
			return fmt.Sprintf("of the dealers of the re-dealing of rank %d one has put it in force and another an earlier one", a.Rank)
		}
	}
	return ""
}

// done says whether a re-dealing stands for every one of its dealers that
// keeps the rules.
func (sc *scenario) done(s *state) bool {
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
		}
		if all && any {
			return true
		}
	}
	return false
}

// walk visits every state the scenario can reach. It returns how many,
// and the first claim found broken with the acts that led there; and the
// acts that lead to a state from which no re-dealing can come to stand.
func (sc *scenario) walk() (states int, broken string, stuck string) {
	type node struct {
		s    *state
		from int
		what string
	}
	first := sc.start()
	nodes := []node{{first, -1, ""}}
	seen := map[string]int{first.key(): 0}
	var back [][]int // back[n]: the states one act before n
	back = append(back, nil)
	path := func(n int) string {
		var acts []string
		for ; nodes[n].from >= 0; n = nodes[n].from {
			acts = append(acts, nodes[n].what)
		}
		for i, j := 0, len(acts)-1; i < j; i, j = i+1, j-1 {
			acts[i], acts[j] = acts[j], acts[i]
		}
		return strings.Join(acts, "; ")
	}
	for n := 0; n < len(nodes); n++ {
		if b := sc.broken(nodes[n].s); b != "" {
			return len(nodes), b + " — after: " + path(n), ""
		}
		for _, st := range sc.next(nodes[n].s) {
			k := st.to.key()
			m, ok := seen[k]
			if !ok {
				m = len(nodes)
				seen[k] = m
				nodes = append(nodes, node{st.to, n, st.what})
				back = append(back, nil)
			}
			back[m] = append(back[m], n)
		}
	}
	// From every state, a state where a re-dealing stands is reachable.
	can := make([]bool, len(nodes))
	var queue []int
	for n := range nodes {
		if sc.done(nodes[n].s) {
			can[n] = true
			queue = append(queue, n)
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, p := range back[n] {
			if !can[p] {
				can[p] = true
				queue = append(queue, p)
			}
		}
	}
	for n := range nodes {
		if !can[n] {
			return len(nodes), "", path(n)
		}
	}
	return len(nodes), "", ""
}

// The deployments walked. In each, 1, 2 and 3 hold the sharing, two of
// three; R1 and R2 are machines of the reserve, in the operator's order.
func scenarios() []scenario {
	replaceBy := func(rank int, lost ID, by ID) Attempt {
		a := Attempt{Rank: rank}
		for _, id := range []ID{"1", "2", "3"} {
			if id != lost {
				a.Dealers = append(a.Dealers, id)
				a.Members = append(a.Members, id)
			}
		}
		a.Members = append(a.Members, by)
		return a
	}
	renewal := Attempt{Rank: 0, Dealers: []ID{"1", "2", "3"}, Members: []ID{"1", "2", "3"}}
	holder := func(id ID, rules bool) machine { return machine{id: id, rules: rules, holds: true} }
	reserve := func(id ID) machine { return machine{id: id} }
	return []scenario{
		{
			name:     "holder 1 lost; the first machine of the reserve, and the second when the first does not answer",
			machines: []machine{holder("2", true), holder("3", true), reserve("R1"), reserve("R2")},
			attempts: []Attempt{replaceBy(1, "1", "R1"), replaceBy(2, "1", "R2")},
			about:    []ID{"2", "3"}, need: 2,
		},
		{
			name:     "a renewal under way when holder 1 is lost, or cut off and back; then the reserve",
			machines: []machine{holder("1", false), holder("2", true), holder("3", true), reserve("R1"), reserve("R2")},
			attempts: []Attempt{renewal, replaceBy(1, "1", "R1"), replaceBy(2, "1", "R2")},
			about:    []ID{"2", "3"}, need: 2,
		},
		{
			name:     "a renewal among three holders that all keep the rules, and a replacement of holder 1 begun beside it",
			machines: []machine{holder("1", true), holder("2", true), holder("3", true), reserve("R1")},
			attempts: []Attempt{renewal, replaceBy(1, "1", "R1")},
			about:    []ID{"1", "2", "3"}, need: 2,
		},
		{
			name:     "two replacements that name different holders lost: 1 by R1, and 3 by R2",
			machines: []machine{holder("1", true), holder("2", true), holder("3", true), reserve("R1"), reserve("R2")},
			attempts: []Attempt{replaceBy(1, "1", "R1"), replaceBy(2, "3", "R2")},
			about:    []ID{"1", "2", "3"}, need: 2,
		},
		{
			name:     "holder 1 lost; three machines of the reserve, one after another",
			machines: []machine{holder("2", true), holder("3", true), reserve("R1"), reserve("R2"), reserve("R3")},
			attempts: []Attempt{replaceBy(1, "1", "R1"), replaceBy(2, "1", "R2"), replaceBy(3, "1", "R3")},
			about:    []ID{"2", "3"}, need: 2,
		},
		{
			name: "three of four: holder 1 lost, the three that stay all deal; two machines of the reserve",
			machines: []machine{
				{id: "2", rules: true, holds: true}, {id: "3", rules: true, holds: true}, {id: "4", rules: true, holds: true},
				reserve("R1"), reserve("R2"),
			},
			attempts: []Attempt{
				{Rank: 1, Dealers: []ID{"2", "3", "4"}, Members: []ID{"2", "3", "4", "R1"}},
				{Rank: 2, Dealers: []ID{"2", "3", "4"}, Members: []ID{"2", "3", "4", "R2"}},
			},
			about: []ID{"2", "3", "4"}, need: 3,
		},
	}
}

func TestEveryOrderOfActsKeepsTheKeyAndLetsAReDealingStand(t *testing.T) {
	for _, sc := range scenarios() {
		states, broken, stuck := sc.walk()
		t.Logf("%s: %d states", sc.name, states)
		require.Emptyf(t, broken, "%s", sc.name)
		require.Emptyf(t, stuck, "%s: no re-dealing can come to stand any more after: %s", sc.name, stuck)
		require.Greater(t, states, 100, sc.name)
	}
}

// What the walk is worth: with a rule taken out of a copy of the rules it
// finds the run that loses the key. Here the copy is in the test — a
// holder that puts a re-dealing in force whatever it has dealt since —
// and the breaks of the package's own code are held the same way from
// outside (the test must fail when a rule is taken out of redeal.go).
func TestTheWalkFindsAKeyLostWhenTheRuleIsLeftOut(t *testing.T) {
	sc := scenarios()[0]
	careless := func(s *state, i, r int) bool { // the certificate, and nothing of what was dealt later
		if !s.share[i][r] || sc.standing(s, i) != -1 {
			return false
		}
		for _, m := range sc.attempts[r].Members {
			if !s.accept[sc.index(m)][r] {
				return false
			}
		}
		return true
	}
	seen := map[string]bool{}
	queue := []*state{sc.start()}
	lost := ""
	for len(queue) > 0 && lost == "" {
		s := queue[0]
		queue = queue[1:]
		var nexts []*state
		for _, st := range sc.next(s) {
			nexts = append(nexts, st.to)
		}
		for i, m := range sc.machines {
			for r := range sc.attempts {
				if m.rules && careless(s, i, r) {
					c := s.clone()
					c.force[i][r], c.old[i] = true, false
					for o := range sc.attempts {
						c.share[i][o] = o == r
					}
					nexts = append(nexts, c)
				}
			}
		}
		for _, n := range nexts {
			if k := n.key(); !seen[k] {
				seen[k] = true
				if b := sc.broken(n); strings.Contains(b, "hold no 2 shares of one sharing") {
					lost = b
					break
				}
				queue = append(queue, n)
			}
		}
	}
	require.NotEmpty(t, lost, "without the rule, two holders end with shares of two sharings")
}

func TestHolder_TheRulesOneByOne(t *testing.T) {
	first := Attempt{Rank: 1, Dealers: []ID{"2", "3"}, Members: []ID{"2", "3", "R1"}}
	second := Attempt{Rank: 2, Dealers: []ID{"2", "3"}, Members: []ID{"2", "3", "R2"}}
	h, err := NewHolder("2", true, first, second)
	require.NoError(t, err)
	require.Error(t, h.Add(first), "a rank names one new set")
	require.Error(t, h.Add(Attempt{Rank: 3}), "a re-dealing with nobody in it")
	require.Error(t, h.MayDeal(7), "a re-dealing that is not known")
	require.Error(t, h.Join(7))
	require.Error(t, h.MayAccept(7))
	require.Error(t, h.MayPutInForce(7))
	require.Error(t, h.Accepted(7, "3"))
	require.Error(t, h.InForce(7, "3"))

	// dealing: once, by a dealer, while the share is held
	require.NoError(t, h.Deal(1))
	require.ErrorContains(t, h.Deal(1), "once")
	other, err := NewHolder("R1", false, first)
	require.NoError(t, err)
	require.ErrorContains(t, other.MayDeal(1), "does not deal")

	// accepting: with the share of the new sharing, and not before
	require.ErrorContains(t, h.MayAccept(1), "no checked share")
	require.NoError(t, h.Join(1))
	require.NoError(t, h.Accept(1))
	stranger, err := NewHolder("1", true, first)
	require.NoError(t, err)
	require.ErrorContains(t, stranger.Join(1), "no member")
	require.ErrorContains(t, stranger.MayAccept(1), "no member")
	require.ErrorContains(t, stranger.MayPutInForce(1), "no member")
	require.ErrorContains(t, h.Accepted(1, "1"), "no member")
	require.ErrorContains(t, h.InForce(1, "1"), "no member")

	// in force: on the acceptances of all members
	require.ErrorContains(t, h.MayPutInForce(1), "no acceptance of 3")
	require.NoError(t, h.Accepted(1, "3"))
	require.ErrorContains(t, h.MayPutInForce(1), "no acceptance of R1")
	require.NoError(t, h.Accepted(1, "R1"))
	require.NoError(t, h.MayPutInForce(1))

	// ... unless it has dealt in a later one: then behind another of its dealers
	require.NoError(t, h.Deal(2))
	require.ErrorContains(t, h.MayPutInForce(1), "has dealt in the re-dealing of rank 2")
	require.NoError(t, h.InForce(1, "R1"))
	require.ErrorContains(t, h.MayPutInForce(1), "has dealt in the re-dealing of rank 2", "a machine that does not deal in the later one is nobody to go behind")
	require.NoError(t, h.InForce(1, "3"))
	require.NoError(t, h.MayPutInForce(1))

	// what it gives meanwhile, and what it destroys
	require.NoError(t, h.Join(2))
	old, ranks := h.Gives()
	require.True(t, old)
	require.Equal(t, []int{1, 2}, ranks)
	destroyed, err := h.PutInForce(1)
	require.NoError(t, err)
	require.Equal(t, []int{2}, destroyed)
	at, standing := h.Standing()
	require.True(t, standing)
	require.Equal(t, 1, at)
	old, ranks = h.Gives()
	require.False(t, old)
	require.Equal(t, []int{1}, ranks)

	// and after: nothing more of that sharing
	require.ErrorContains(t, h.MayPutInForce(2), "stands for 2 already")
	require.ErrorContains(t, h.Join(2), "another re-dealing of the sharing stands")
	third := Attempt{Rank: 3, Dealers: []ID{"2", "3"}, Members: []ID{"2", "3", "R3"}}
	require.NoError(t, h.Add(third))
	require.ErrorContains(t, h.MayDeal(3), "destroyed", "the share that would be dealt is gone")
	require.ErrorContains(t, h.Deal(3), "destroyed")
	require.Error(t, h.Accept(3))
	_, err = h.PutInForce(3)
	require.Error(t, err)
}
