// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// from fetches a parcel's statements by their digests, as its maker gives
// them, and counts what it was asked for.
type from struct {
	p     Parcel
	asked map[string]int
	// not, when set, is what a statement of that digest does not come with;
	// as is what comes in its place.
	not map[string]error
	as  map[string][]byte
}

func (f *from) fetch(digest string, n int) ([]byte, error) {
	if f.asked == nil {
		f.asked = map[string]int{}
	}
	f.asked[digest]++
	if err := f.not[digest]; err != nil {
		return nil, err
	}
	if raw, ok := f.as[digest]; ok {
		return raw, nil
	}
	raw, ok := f.p.Statement(digest)
	if !ok {
		return nil, fmt.Errorf("no statement %.12s", digest)
	}
	if len(raw) > n {
		return nil, fmt.Errorf("more than %d bytes", n)
	}
	return raw, nil
}

// onTheWire is the contents of a parcel as they go over the wire, read back.
func onTheWire(t *testing.T, p Parcel) Contents {
	t.Helper()
	raw, err := json.Marshal(p.Contents())
	require.NoError(t, err)
	c, err := ParseContents(raw, p.Redealing)
	require.NoError(t, err)
	return c
}

// A parcel is fetched by its contents, statement by statement, and what is
// fetched is the parcel: every statement of it, by kind, digest and length,
// an accusation with the dealing it accuses, and the dealings of the other
// dealer that the parcel's maker took. Taking what was fetched takes
// what taking the parcel takes; and once taken, nothing of the parcel is
// missing, and nothing is fetched again.
func TestContents_AParcelIsFetchedByItsContents(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	w := x.wire(p, 1, 0, 0)
	for rounds := 0; !w.done(); rounds++ {
		require.Less(t, rounds, 50, "the re-dealing did not come to stand")
		x.clock.Step(time.Second)
		w.round()
	}
	last := w.round()
	// The parcel of a custodian that stays: its opening and its dealing, its
	// acceptances, its records that they are in force; and the opening and
	// the dealing of the other custodian that stays, which it took.
	parcel := last[2].Parcel
	require.Len(t, parcel.Dealings, 2)
	require.Len(t, parcel.Acceptances, 2)
	require.Len(t, parcel.InForce, 2)
	require.Len(t, parcel.Taken, 2)
	for _, raw := range parcel.Taken {
		d, err := statement.ReadDealing(raw)
		require.NoError(t, err)
		require.Equal(t, uint32(3), d.Place, "a dealing of the other custodian that stays")
	}
	c := onTheWire(t, parcel)
	require.Equal(t, parcel.Redealing.ID(), c.Redealing.ID())
	kinds := map[kept.Kind]int{}
	for _, it := range c.Items {
		kinds[it.Kind]++
		raw, ok := parcel.Statement(it.Digest)
		require.True(t, ok, "the statement %.12s", it.Digest)
		require.NoError(t, it.Admit(raw))
	}
	require.Equal(t, map[kept.Kind]int{kept.Dealing: 2, kept.Acceptance: 2, kept.InForce: 2, KindTaken: 2}, kinds)

	// A machine that came in fresh, of the same rig, keeps none of it.
	fresh := x.parties()
	missing, err := fresh[1].member().Missing(2, c)
	require.NoError(t, err)
	require.Equal(t, c.Items, missing)
	f := &from{p: parcel}
	fetched, not := c.Fetch(missing, f.fetch)
	require.Empty(t, not)
	require.Equal(t, parcel.Dealings, fetched.Dealings)
	require.Equal(t, parcel.Acceptances, fetched.Acceptances)
	require.Equal(t, parcel.InForce, fetched.InForce)
	require.Equal(t, parcel.Taken, fetched.Taken)
	require.Equal(t, ParcelSchema, fetched.Schema)
	require.Equal(t, parcel.Redealing.ID(), fetched.Redealing.ID())
	for digest, n := range f.asked {
		require.Equal(t, 1, n, "the statement %.12s fetched once", digest)
	}

	// Machine 1 has taken all of it on the wire: nothing is missing, and
	// nothing is fetched.
	missing, err = p[1].member().Missing(2, c)
	require.NoError(t, err)
	require.Empty(t, missing)
	// Nor of its own parcel, to custodian 3.
	missing, err = p[3].member().Missing(1, onTheWire(t, last[1].Parcel))
	require.NoError(t, err)
	require.Empty(t, missing)
}

// An accusation goes with the dealing it accuses: the contents name both,
// and what is fetched by them convicts the dealer at the machine that takes
// it. A dealing the fetching machine keeps as one it did not take is held
// too: it is not fetched again.
func TestContents_AnAccusationIsFetchedWithItsDealing(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealings := map[string][]byte{}
	for _, dealer := range []uint32{2, 3} {
		p[dealer].spoil = func(gens []statement.GenerationDealing, _ map[uint32]escrow.PublicKey) {
			gens[0].SubShares[0].Ciphertext[0] ^= 1
		}
		raw := p[dealer].deal(p, 0, 1)
		dealings[statement.Digest(raw)] = raw
		out, err := p[1].member().Dealt(raw)
		require.NoError(t, err)
		require.NotNil(t, out.Accusation)
	}
	out, err := p[1].member().Turn(nil, x.kids)
	require.NoError(t, err)
	require.Len(t, out.Parcel.Charges, 2)
	c := onTheWire(t, out.Parcel)
	accused := 0
	for _, it := range c.Items {
		if it.Kind != kept.Accusation {
			continue
		}
		accused++
		raw, ok := dealings[it.Of]
		require.True(t, ok, "the accusation names a dealing it accuses")
		require.NoError(t, it.AdmitAccused(raw))
	}
	require.Equal(t, 2, accused)
	for _, dealer := range []uint32{2, 3} {
		missing, err := p[dealer].member().Missing(1, c)
		require.NoError(t, err)
		fetched, not := c.Fetch(missing, (&from{p: out.Parcel}).fetch)
		require.Empty(t, not)
		require.Len(t, fetched.Charges, 2)
		require.Empty(t, p[dealer].member().Take(fetched))
		require.Len(t, p[dealer].faults(), 2, "custodian %d names both dealers", dealer)
		missing, err = p[dealer].member().Missing(1, c)
		require.NoError(t, err)
		require.Empty(t, missing, "custodian %d keeps both accusations, judged", dealer)
	}

	// Machine 1 keeps the two dealings as what it accused: a parcel of
	// custodian 2 that names its spoiled dealing has nothing of it missing.
	spoiled := Parcel{Schema: ParcelSchema, Redealing: x.r}
	for _, raw := range dealings {
		if d, err := statement.ReadDealing(raw); err == nil && d.Place == 2 {
			spoiled.Dealings = append(spoiled.Dealings, raw)
		}
	}
	require.Len(t, spoiled.Dealings, 1)
	missing, err := p[1].member().Missing(2, onTheWire(t, spoiled))
	require.NoError(t, err)
	require.Empty(t, missing)
}

// What did not come, or came as other bytes than its item names, is said
// and left out; what came of the rest is fetched all the same. An
// accusation whose dealing did not come goes without it: not at all.
func TestContents_WhatComesIsHeldToItsItem(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	out, err := p[2].member().Turn(p[2].bids(p), x.kids)
	require.NoError(t, err)
	parcel := out.Parcel
	require.Len(t, parcel.Dealings, 2)
	c := onTheWire(t, parcel)
	opening, dealing := c.Items[0], c.Items[1]

	for name, tc := range map[string]struct {
		f    *from
		want string
	}{
		"a statement that does not come": {&from{p: parcel, not: map[string]error{opening.Digest: errors.New("the member does not answer")}}, "the member does not answer"},
		"another statement in its place": {&from{p: parcel, as: map[string][]byte{opening.Digest: parcel.Dealings[1]}}, "bytes came for a statement of"},
		"bytes of its length that are not it": {&from{p: parcel, as: map[string][]byte{opening.Digest: func() []byte {
			b := append([]byte{}, parcel.Dealings[0]...)
			b[len(b)/2] ^= 1
			return b
		}()}}, "what came is not the statement"},
	} {
		fetched, not := c.Fetch(c.Items, tc.f.fetch)
		require.Len(t, not, 1, name)
		require.ErrorContains(t, not[0], tc.want, name)
		require.Equal(t, [][]byte{parcel.Dealings[1]}, fetched.Dealings, "%s: the other dealing is fetched", name)
	}
	require.NoError(t, dealing.Admit(parcel.Dealings[1]))

	// An accusation whose dealing does not come is not fetched at all.
	y := newRig(t)
	q := y.parties()
	y.spoiled(q, 1)
	turned, err := q[1].member().Turn(nil, y.kids)
	require.NoError(t, err)
	require.Len(t, turned.Parcel.Charges, 1)
	charges := onTheWire(t, turned.Parcel)
	var accusation Item
	for _, it := range charges.Items {
		if it.Kind == kept.Accusation {
			accusation = it
		}
	}
	require.NotEmpty(t, accusation.Of)
	fetched, not := charges.Fetch([]Item{accusation}, (&from{p: turned.Parcel, not: map[string]error{accusation.Of: errors.New("not now")}}).fetch)
	require.Len(t, not, 1)
	require.ErrorContains(t, not[0], "the dealing accused")
	require.Empty(t, fetched.Charges)
}

// The contents of a parcel are read as the protocol bounds them, and not
// past it: under their schema, of the re-dealing, each item of a kind a
// parcel holds, by a digest, of a length its kind allows, an accusation
// with the dealing it accuses, nothing named twice, and no more of a kind
// than one machine's parcel of the re-dealing holds — of the dealings of
// other dealers, as many as a machine keeps of each dealer.
func TestContents_WhatIsNotRead(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	out, err := p[2].member().Turn(p[2].bids(p), x.kids)
	require.NoError(t, err)
	good := out.Parcel.Contents()
	y, _ := x.second(p)
	digest := func(i int) string { return statement.Digest([]byte(fmt.Sprintf("statement %d", i))) }
	items := func(kind kept.Kind, n int) []Item {
		out := make([]Item, n)
		for i := range out {
			out[i] = Item{Kind: kind, Digest: digest(i), Bytes: 100}
			if kind == kept.Accusation {
				out[i].Of, out[i].OfBytes = digest(1000+i), 100
			}
		}
		return out
	}
	edit := func(f func(c *Contents)) []byte {
		c := good
		c.Items = append([]Item{}, good.Items...)
		f(&c)
		raw, err := json.Marshal(c)
		require.NoError(t, err)
		return raw
	}
	encoded := edit(func(*Contents) {})
	accused := Item{Kind: kept.Accusation, Digest: digest(1), Bytes: 100, Of: digest(2), OfBytes: 100}
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"longer than the contents of a parcel of the re-dealing": {append(encoded, []byte(strings.Repeat(" ", MaxContentsBytes(x.r)))...), "those of a parcel of this re-dealing are at most"},
		"something after them":                        {append(append([]byte{}, encoded...), []byte("{}")...), "trailing data"},
		"a brace after them":                          {append(append([]byte{}, encoded...), '}'), "trailing data"},
		"a bracket after them":                        {append(append([]byte{}, encoded...), ']'), "trailing data"},
		"a field they have none of":                   {[]byte(strings.Replace(string(encoded), `"items"`, `"extra":1,"items"`, 1)), "unknown field"},
		"another schema":                              {edit(func(c *Contents) { c.Schema = "vault-genome/custody-parcel-contents/v0" }), "contents of schema"},
		"another re-dealing's":                        {edit(func(c *Contents) { c.Redealing = y.r }), "of another re-dealing's parcel than this one"},
		"a kind a parcel holds none of":               {edit(func(c *Contents) { c.Items[0].Kind = kept.Refused }), `a statement of kind "refused"; a parcel holds none`},
		"more dealings than a parcel holds":           {edit(func(c *Contents) { c.Items = items(kept.Dealing, MaxDealings+1) }), `more statements of kind "dealing" than 65`},
		"more acceptances than a parcel holds":        {edit(func(c *Contents) { c.Items = items(kept.Acceptance, MaxAcceptances+1) }), `more statements of kind "acceptance" than 65`},
		"more records than a parcel holds":            {edit(func(c *Contents) { c.Items = items(kept.InForce, MaxInForce+1) }), `more statements of kind "in-force" than 65`},
		"more accusations than a parcel holds":        {edit(func(c *Contents) { c.Items = items(kept.Accusation, (len(x.r.To)-1)*MaxAccusationsOf+1) }), `more statements of kind "accusation" than 130`},
		"more dealings of others than a parcel holds": {edit(func(c *Contents) { c.Items = items(KindTaken, len(x.r.Dealers())*2*MaxDealings+1) }), `more statements of kind "taken" than 260`},
		"a dealing of another longer than one is": {edit(func(c *Contents) {
			c.Items = []Item{{Kind: KindTaken, Digest: digest(1), Bytes: statement.MaxDealingBytes + 1}}
		}), `a statement of kind "taken" of 4194305 bytes; one is 1 to 4194304`},
		"a dealing of another that accuses": {edit(func(c *Contents) { c.Items = []Item{{Kind: KindTaken, Digest: digest(1), Bytes: 100, Of: digest(9)}} }), `a statement of kind "taken" names a dealing it accuses`},
		"a digest that is none":             {edit(func(c *Contents) { c.Items[0].Digest = "abc" }), "the digest is none"},
		"a statement of no bytes":           {edit(func(c *Contents) { c.Items[0].Bytes = 0 }), `a statement of kind "dealing" of 0 bytes`},
		"a record longer than one is": {edit(func(c *Contents) {
			c.Items = []Item{{Kind: kept.InForce, Digest: digest(1), Bytes: statement.MaxBytes + 1}}
		}), `a statement of kind "in-force" of 65537 bytes; one is 1 to 65536`},
		"a dealing that accuses":                        {edit(func(c *Contents) { c.Items[0].Of = digest(9) }), `a statement of kind "dealing" names a dealing it accuses`},
		"an accusation of no dealing":                   {edit(func(c *Contents) { c.Items = []Item{{Kind: kept.Accusation, Digest: digest(1), Bytes: 100}} }), "an accusation names no dealing it accuses"},
		"an accusation of an empty dealing":             {edit(func(c *Contents) { a := accused; a.OfBytes = 0; c.Items = []Item{a} }), "an accusation of a dealing of 0 bytes"},
		"an accusation of a dealing longer than one is": {edit(func(c *Contents) { a := accused; a.OfBytes = statement.MaxDealingBytes + 1; c.Items = []Item{a} }), "an accusation of a dealing of 4194305 bytes"},
		"a statement named twice":                       {edit(func(c *Contents) { c.Items = append(c.Items, c.Items[0]) }), "names a statement named before it"},
	} {
		_, err := ParseContents(tc.raw, x.r)
		require.ErrorContains(t, err, tc.want, name)
	}
	// As many of each kind as a parcel holds are read.
	full := edit(func(c *Contents) {
		c.Items = nil
		for _, kind := range []kept.Kind{kept.Dealing, kept.Acceptance, kept.InForce} {
			for _, it := range items(kind, 65) {
				it.Digest = statement.Digest([]byte(string(kind) + it.Digest))
				c.Items = append(c.Items, it)
			}
		}
		c.Items = append(c.Items, items(kept.Accusation, (len(x.r.To)-1)*MaxAccusationsOf)...)
		for _, it := range items(KindTaken, len(x.r.Dealers())*2*MaxDealings) {
			it.Digest = statement.Digest([]byte("taken" + it.Digest))
			c.Items = append(c.Items, it)
		}
	})
	require.LessOrEqual(t, len(full), MaxContentsBytes(x.r))
	_, err = ParseContents(full, x.r)
	require.NoError(t, err)
	// And so are they with every item as long as an item is let be
	// (maxItemBytes): what the contents of a parcel may take is the head and
	// that much for each statement a parcel holds, of every kind.
	var most Contents
	require.NoError(t, json.Unmarshal(full, &most))
	head, err := json.Marshal(struct {
		Schema    string              `json:"schema"`
		Redealing statement.Redealing `json:"redealing"`
	}{most.Schema, most.Redealing})
	require.NoError(t, err)
	var b bytes.Buffer
	b.Write(head[:len(head)-1])
	b.WriteString(`,"items":[`)
	require.LessOrEqual(t, b.Len(), maxHeadBytes)
	for i, it := range most.Items {
		raw, err := json.Marshal(it)
		require.NoError(t, err)
		if i > 0 {
			b.WriteByte(',')
		}
		// Spaces before the closing brace: one item and its comma, as long as
		// an item is let be.
		b.Write(raw[:len(raw)-1])
		b.Write(bytes.Repeat([]byte(" "), maxItemBytes-1-len(raw)))
		b.WriteByte('}')
	}
	b.WriteString("]}")
	require.LessOrEqual(t, b.Len(), MaxContentsBytes(x.r))
	_, err = ParseContents(b.Bytes(), x.r)
	require.NoError(t, err)
}

// Of the dealings of other dealers a parcel's contents name, a machine
// fetches no more bytes at a time than one dealing may be, in the order
// named, those it keeps as any dealer's passed over and costing nothing: a
// maker that names what nobody dealt costs a round no more than that, and
// what is left comes at a later fetch. Statements of the other kinds are
// not counted against it; everything a fetch brings is counted against
// MaxFetchBytes, and an acceptance one dealing's worth long comes after
// the dealings that came first (finding A4-10).
// Of all a parcel's contents name that a machine does not keep, of every
// kind, a fetch brings the first, and no more than MaxFetchBytes in all, in
// the order named: a round holds what it fetches of every member until all
// have answered, and checks no signature before, so whoever answers for a
// parcel costs it no more than one item's worth (finding A4-10). The
// fetches after bring the rest; each brings at least the first, the
// largest item among them.
func TestContents_AFetchBringsNoMoreThanOneItemsWorth(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	digest := func(i int) string { return statement.Digest([]byte(fmt.Sprintf("statement %d", i))) }
	big := statement.MaxDealingBytes
	c := Contents{Schema: ContentsSchema, Redealing: x.r, Items: []Item{
		{Kind: kept.Dealing, Digest: digest(1), Bytes: big},
		{Kind: kept.Acceptance, Digest: digest(2), Bytes: big},
		{Kind: kept.Acceptance, Digest: digest(3), Bytes: big},
		{Kind: kept.InForce, Digest: digest(4), Bytes: 100},
		{Kind: kept.Accusation, Digest: digest(5), Bytes: statement.MaxBytes, Of: digest(6), OfBytes: big},
	}}
	size := func(items []Item) int {
		n := 0
		for _, it := range items {
			n += it.Bytes + it.OfBytes
		}
		return n
	}
	missing, err := p[1].member().Missing(3, c)
	require.NoError(t, err)
	require.Equal(t, []Item{c.Items[0], c.Items[3]}, missing)
	require.LessOrEqual(t, size(missing), MaxFetchBytes)
	// What is left comes, a fetch at a time, the largest item too.
	for _, want := range [][]Item{{c.Items[1]}, {c.Items[2]}, {c.Items[4]}} {
		var left []Item
		for _, it := range c.Items {
			if !slices.Contains(missing, it) {
				left = append(left, it)
			}
		}
		c.Items = left
		missing, err = p[1].member().Missing(3, c)
		require.NoError(t, err)
		require.Equal(t, want, missing)
		require.LessOrEqual(t, size(missing), MaxFetchBytes)
	}
	// The first comes whatever its length: no fetch is empty while
	// something is missing.
	over := Contents{Schema: ContentsSchema, Redealing: x.r, Items: []Item{
		{Kind: kept.Dealing, Digest: digest(7), Bytes: MaxFetchBytes + 1},
		{Kind: kept.InForce, Digest: digest(8), Bytes: 1},
	}}
	missing, err = p[1].member().Missing(3, over)
	require.NoError(t, err)
	require.Equal(t, over.Items[:1], missing)
}

func TestContents_TheDealingsOfOthersAreFetchedADealingsWorthAtATime(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	out, err := p[2].member().Turn(p[2].bids(p), x.kids)
	require.NoError(t, err)
	require.Empty(t, p[1].member().Take(out.Parcel))
	keeps := statement.Digest(out.Parcel.Dealings[0])
	digest := func(i int) string { return statement.Digest([]byte(fmt.Sprintf("dealing %d", i))) }
	c := Contents{Schema: ContentsSchema, Redealing: x.r, Items: []Item{
		{Kind: KindTaken, Digest: keeps, Bytes: MaxTakenBytes},
		{Kind: KindTaken, Digest: digest(1), Bytes: MaxTakenBytes - 10},
		{Kind: KindTaken, Digest: digest(2), Bytes: 11},
		{Kind: KindTaken, Digest: digest(3), Bytes: 10},
		{Kind: kept.Acceptance, Digest: digest(4), Bytes: MaxTakenBytes},
	}}
	missing, err := p[1].member().Missing(3, c)
	require.NoError(t, err)
	require.Equal(t, []Item{c.Items[1], c.Items[3]}, missing)
	// Once the first is kept, what was left comes.
	c.Items = c.Items[2:]
	missing, err = p[1].member().Missing(3, c)
	require.NoError(t, err)
	require.Equal(t, c.Items, missing)
}
