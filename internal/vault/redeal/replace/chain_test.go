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

// After a failover a custodian tends two chains, and a re-dealing deals the
// generations of both in one: the number in a genome key's ID says how old
// the generation is in its own chain alone. So a machine's records of its
// shares in a re-dealing — that it accepted them, and that it put them in
// force — name for each generation the chain it is of, by the ID of its
// sentinel: what its keeper's count then goes by.
//
// The machine's own log says first: the record of the share it took names
// the sentinel that dealt it. A machine that comes to hold a generation by
// the re-dealing has no such record, and has the chain from its dealers:
// each names it in its dealing, from its own log, and the machine takes it
// when every dealing its share is joined from names one, and all the same.
// Where a dealer names none, or two name two, it names none.
func TestRecords_NameTheChainOfEachGeneration(t *testing.T) {
	const a, b = "sentinel-aaaaaaaaaaaaaaaa", "sentinel-bbbbbbbbbbbbbbbb"
	// knows is what a machine's own log has of the chain of each of the
	// rig's two generations.
	type knows [2]string
	for name, c := range map[string]struct {
		in, two, three knows // the machine that comes in, and the two dealers
		want           knows // what the records of the machine that comes in name
	}{
		"what both dealers name is taken, and what one of them does not name is not": {
			two: knows{a, b}, three: knows{a, ""}, want: knows{a, ""}},
		"what the dealers name apart is not taken, and the machine's own log is before what they name": {
			in: knows{"", b}, two: knows{a, a}, three: knows{b, a}, want: knows{"", b}},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			p := x.parties()
			require.Len(t, x.kids, 2)
			for place, k := range map[uint32]knows{1: c.in, 2: c.two, 3: c.three} {
				p[place].chain = func(keyID string) string {
					if g := slices.Index(x.kids, keyID); g >= 0 {
						return k[g]
					}
					return ""
				}
			}
			// The two custodians that stay deal by their own acts, the machine
			// that comes in takes what they deal, and the re-dealing comes to
			// stand with both generations in force.
			x.replaced(p)
			named := func(gens []RedealtGeneration) knows {
				require.Len(t, gens, 2)
				require.Equal(t, x.kids, []string{gens[0].KeyID, gens[1].KeyID})
				return knows{gens[0].Sentinel, gens[1].Sentinel}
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
	const a = "sentinel-aaaaaaaaaaaaaaaa"
	x := newRig(t)
	p := x.parties()
	p[2].chain = func(string) string { return a }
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
	both := map[string]string{x.kids[0]: a, x.kids[1]: a}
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
	p[1].chain = func(keyID string) string {
		if keyID == x.kids[0] {
			return "sentinel-bbbbbbbbbbbbbbbb"
		}
		return ""
	}
	chains, err = p[1].member().chains(none)
	require.NoError(t, err)
	require.Equal(t, map[string]string{x.kids[0]: "sentinel-bbbbbbbbbbbbbbbb"}, chains)
}

// A dealer names in its dealing the chain its own log has each generation
// of (Member.Chain), and none of a generation its log says nothing of.
func TestDeal_NamesTheChainItsDealerHasOnItsLog(t *testing.T) {
	const a = "sentinel-aaaaaaaaaaaaaaaa"
	x := newRig(t)
	p := x.parties()
	p[2].chain = func(keyID string) string {
		if keyID == x.kids[0] {
			return a
		}
		return ""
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
	require.Equal(t, []string{a, ""}, []string{d.Generations[0].Sentinel, d.Generations[1].Sentinel})
	said := p[2].said(kept.Dealing)
	require.Len(t, said, 2, "its opening, and the dealing of the two generations")
}
