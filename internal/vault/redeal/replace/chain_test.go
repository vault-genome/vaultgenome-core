// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// inTurn is the chain a sentinel sealed in a turn of a fleet's ring.
func inTurn(sentinelID string, turn uint64) Chain { return Chain{Sentinel: sentinelID, Turn: &turn} }

// After a failover a custodian tends two chains, and a re-dealing deals the
// generations of both in one: the number in a genome key's ID says how old
// the generation is in its own chain alone. So a machine's records of its
// shares in a re-dealing — that it accepted them, and that it put them in
// force — name for each generation the chain it is of, by the ID of its
// sentinel and, under a fleet, the turn it was sealed in: what its keeper's
// count then goes by.
//
// The machine's own log says first: the record of the share it took names
// the sentinel that dealt it, and the turn. A machine that comes to hold a
// generation by the re-dealing has no such record, and has the chain from
// its dealers: each names it in its dealing, from its own log, and the
// machine takes it when every dealing its share is joined from names one,
// and all the same — the same sentinel, in the same turn. Where a dealer
// names none, or two name two, it names none: one sentinel in two turns is
// two chains.
func TestRecords_NameTheChainOfEachGeneration(t *testing.T) {
	const a, b = "sentinel-aaaaaaaaaaaaaaaa", "sentinel-bbbbbbbbbbbbbbbb"
	// knows is what a machine's own log has of the chain of each of the
	// rig's two generations.
	type knows [2]Chain
	for name, c := range map[string]struct {
		in, two, three knows // the machine that comes in, and the two dealers
		want           knows // what the records of the machine that comes in name
	}{
		"what both dealers name is taken, and what one of them does not name is not": {
			two: knows{{Sentinel: a}, {Sentinel: b}}, three: knows{{Sentinel: a}, {}}, want: knows{{Sentinel: a}, {}}},
		"what the dealers name apart is not taken, and the machine's own log is before what they name": {
			in: knows{{}, {Sentinel: b}}, two: knows{{Sentinel: a}, {Sentinel: a}}, three: knows{{Sentinel: b}, {Sentinel: a}}, want: knows{{}, {Sentinel: b}}},
		"one sentinel's chain of one turn is taken with its turn, and of two turns it is two chains": {
			two: knows{inTurn(a, 1), inTurn(a, 1)}, three: knows{inTurn(a, 1), inTurn(a, 2)}, want: knows{inTurn(a, 1), {}}},
		"a sentinel in a turn and the same sentinel in none are two chains": {
			two: knows{inTurn(a, 0), {Sentinel: b}}, three: knows{{Sentinel: a}, {Sentinel: b}}, want: knows{{}, {Sentinel: b}}},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			p := x.parties()
			require.Len(t, x.kids, 2)
			for place, k := range map[uint32]knows{1: c.in, 2: c.two, 3: c.three} {
				p[place].chain = func(keyID string) Chain {
					if g := slices.Index(x.kids, keyID); g >= 0 {
						return k[g]
					}
					return Chain{}
				}
			}
			// The two custodians that stay deal by their own acts, the machine
			// that comes in takes what they deal, and the re-dealing comes to
			// stand with both generations in force.
			x.replaced(p)
			named := func(gens []RedealtGeneration) knows {
				require.Len(t, gens, 2)
				require.Equal(t, x.kids, []string{gens[0].KeyID, gens[1].KeyID})
				return knows{{Sentinel: gens[0].Sentinel, Turn: gens[0].Turn}, {Sentinel: gens[1].Sentinel, Turn: gens[1].Turn}}
			}
			for place, want := range map[uint32]knows{1: c.want, 2: c.two, 3: c.three} {
				// That it accepted the shares of the two generations.
				var of []RedealtPayload
				for _, r := range p[place].redealt() {
					if len(r.Generations) > 0 {
						of = append(of, r)
					}
				}
				require.Len(t, of, 1)
				require.Equal(t, want, named(of[0].Generations), "the acceptance on the log of the machine in place %d", place)
				// That it put them in force.
				stood := p[place].stood()
				require.Len(t, stood, 2)
				require.Empty(t, stood[0].Generations)
				require.Equal(t, want, named(stood[1].Generations), "the record in force of the machine in place %d", place)
			}
		})
	}
}

// What a machine that comes in takes from its dealers is what every dealing
// its acceptance is of names — its share is joined from all of them. An
// acceptance of a dealing the machine does not keep is of a dealer whose
// word it has not, and nothing is taken; nor of an acceptance that is of no
// dealing at all.
func TestChains_AreWhatEveryDealingOfTheAcceptanceNames(t *testing.T) {
	a := inTurn("sentinel-aaaaaaaaaaaaaaaa", 3)
	x := newRig(t)
	p := x.parties()
	p[2].chain = func(string) Chain { return a }
	p[3].chain = p[2].chain
	x.replaced(p)
	m := p[1].member()
	var of statement.Acceptance
	for _, s := range p[1].said(kept.Acceptance) {
		var got statement.Acceptance
		require.NoError(t, json.Unmarshal(s.Raw, &got))
		if s.Place == 1 && len(got.Generations) > 0 {
			of = got
		}
	}
	require.Len(t, of.Generations, 2)
	require.Len(t, of.Dealings, 2)
	both := map[string]Chain{x.kids[0]: a, x.kids[1]: a}
	chains, err := m.chains(of)
	require.NoError(t, err)
	require.Equal(t, both, chains)

	more := of
	more.Dealings = append(slices.Clone(of.Dealings), statement.DealingRef{Place: 3, SHA256: strings.Repeat("ab", 32)})
	chains, err = m.chains(more)
	require.NoError(t, err)
	require.Empty(t, chains, "of a dealing more, which the machine does not keep")

	none := of
	none.Dealings = nil
	chains, err = m.chains(none)
	require.NoError(t, err)
	require.Empty(t, chains, "of no dealing")

	// Its own log is asked first, and what it says of a generation stands
	// whatever the acceptance is of.
	own := inTurn("sentinel-bbbbbbbbbbbbbbbb", 1)
	p[1].chain = func(keyID string) Chain {
		if keyID == x.kids[0] {
			return own
		}
		return Chain{}
	}
	chains, err = p[1].member().chains(none)
	require.NoError(t, err)
	require.Equal(t, map[string]Chain{x.kids[0]: own}, chains)
}

// A dealer names in its dealing the chain its own log has each generation
// of (Member.Chain) — its sentinel and, under a fleet, its turn —, and none
// of a generation its log says nothing of.
func TestDeal_NamesTheChainItsDealerHasOnItsLog(t *testing.T) {
	a := inTurn("sentinel-aaaaaaaaaaaaaaaa", 2)
	x := newRig(t)
	p := x.parties()
	p[2].chain = func(keyID string) Chain {
		if keyID == x.kids[0] {
			return a
		}
		return Chain{}
	}
	bids := p[2].bids(p)
	_, err := p[2].member().Open(bids)
	require.NoError(t, err)
	dealt, err := p[2].member().Deal(bids, x.kids)
	require.NoError(t, err)
	require.Len(t, dealt, 1)
	d, err := statement.ReadDealing(dealt[0])
	require.NoError(t, err)
	require.Len(t, d.Generations, 2)
	require.Equal(t, []string{a.Sentinel, ""}, []string{d.Generations[0].Sentinel, d.Generations[1].Sentinel})
	require.NotNil(t, d.Generations[0].Turn)
	require.Equal(t, uint64(2), *d.Generations[0].Turn)
	require.Nil(t, d.Generations[1].Turn)
	said := p[2].said(kept.Dealing)
	require.Len(t, said, 2, "its opening, and the dealing of the two generations")
}

// Two chains are one only when they are of one sentinel in one turn, or of
// one sentinel and no turn.
func TestChain_IsOneSentinelInOneTurn(t *testing.T) {
	const a, b = "sentinel-aaaaaaaaaaaaaaaa", "sentinel-bbbbbbbbbbbbbbbb"
	for name, c := range map[string]struct {
		x, y Chain
		same bool
	}{
		"one sentinel, no turn":              {Chain{Sentinel: a}, Chain{Sentinel: a}, true},
		"one sentinel, one turn":             {inTurn(a, 4), inTurn(a, 4), true},
		"one sentinel, two turns":            {inTurn(a, 4), inTurn(a, 5), false},
		"one sentinel, a turn and none":      {inTurn(a, 0), Chain{Sentinel: a}, false},
		"two sentinels, one turn":            {inTurn(a, 4), inTurn(b, 4), false},
		"none and none":                      {Chain{}, Chain{}, true},
		"a sentinel's chain and none at all": {Chain{Sentinel: a}, Chain{}, false},
	} {
		require.Equal(t, c.same, c.x.Same(c.y), name)
		require.Equal(t, c.same, c.y.Same(c.x), name)
	}
	require.False(t, Chain{}.Named())
	require.True(t, inTurn(a, 0).Named())
}
