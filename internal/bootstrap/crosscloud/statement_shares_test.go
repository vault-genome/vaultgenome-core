// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"context"
	"fmt"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// sharesFixture is a fleet server that answers at once, and what it says
// of shares to an asker.
type sharesFixture struct {
	*statementFixture
	n byte
}

func makeSharesFixture(t *testing.T) *sharesFixture {
	t.Helper()
	return &sharesFixture{statementFixture: makeStatementFixture(t, func(c *Config) { c.Custody.Statement.Every = stdtime.Nanosecond })}
}

// says is the server's statement to an asker's next question, which asks
// what edit has it ask.
func (f *sharesFixture) says(asker sentinel.Asker, edit ...func(*sentinel.StatementQuery)) sentinel.Statement {
	f.t.Helper()
	f.n++
	f.clock.Step(stdtime.Millisecond)
	raw, err := f.receiver.HandleStatementQuery(f.asks(asker, number(f.n), edit...))
	require.NoError(f.t, err)
	s, err := f.reads(raw, asker, number(f.n))
	require.NoError(f.t, err)
	return s
}

// givesUp is the server's statement to the custodian's question that asks
// its share of that turn, under its decision, to be given up.
func (f *sharesFixture) givesUp(custodian uint32, turn uint64, decision string) sentinel.Statement {
	f.t.Helper()
	return f.says(custodianAsks(custodian), func(q *sentinel.StatementQuery) { q.GiveUp = &sentinel.GiveUpAsk{Turn: turn, DecisionID: decision} })
}

// decisionOf is the decision the fixture's custodian releases under.
func decisionOf(custodian uint32) string { return fmt.Sprintf("dec-of-custodian-%d", custodian) }

// releaseUnder is releaseIn under a decision the test names.
func (f *custodyFixture) releaseUnder(index uint32, decision string, ring *krt.Ring, gs ...genomeKey) error {
	req := kms.CoordinationRequest{
		DecisionID: ids.DecisionID(decision), DestinationKind: tee.ProviderSimulated, DestinationEndpoint: "https://standby.test",
		OpenFor: func() stdtime.Duration { return 10 * stdtime.Minute }, Ring: ring,
	}
	for _, g := range gs {
		req.KeysToRelease = append(req.KeysToRelease, g.material(index))
	}
	_, err := f.coords[index].CoordinateRestore(context.Background(), req)
	return err
}

// heldBy says whether the server holds anything of that custodian for a
// key: a share, or the place one was in.
func (f *custodyFixture) heldBy(kid ids.KeyID, custodian uint32) bool {
	f.receiver.mu.Lock()
	defer f.receiver.mu.Unlock()
	a := f.receiver.assemblies[kid]
	if a == nil {
		return false
	}
	_, has := a.held[custodian]
	return has
}

// A fleet server says what it holds of shares: for each key and each turn
// of the ring, the custodians whose shares those are, and whether the key
// was assembled from them — to a custodian and to a server of the fleet
// alike.
func TestStatement_SaysWhatTheServerHoldsOfShares(t *testing.T) {
	t.Parallel()
	f := makeSharesFixture(t)
	g := dealGenomeKey(t, 3)
	s := f.says(custodianAsks(2))
	require.Empty(t, s.Assembling, "a server with no share")
	require.Empty(t, s.GaveUp)

	// One share of turn 2, then another custodian's of turn 3 beside it.
	_, err := f.releaseIn(1, inTurn(2), g)
	require.NoError(t, err)
	want := []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{1}}}
	require.Equal(t, want, f.says(custodianAsks(2)).Assembling)
	require.Equal(t, want, f.says(thirdServerAsks).Assembling)
	_, err = f.releaseIn(2, inTurn(3), g)
	require.NoError(t, err)
	require.Equal(t, []sentinel.Assembling{
		{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{1}},
		{Turn: 3, KeyID: string(g.kid), Custodians: []uint32{2}},
	}, f.says(custodianAsks(3)).Assembling)

	// The third custodian's share of turn 3 gives the key: the server says
	// the key, the turn it was assembled in, and the two it was assembled
	// from; the share of the turn before is held no more.
	_, err = f.releaseIn(3, inTurn(3), g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	s = f.says(custodianAsks(1))
	require.Equal(t, []sentinel.Assembling{{Turn: 3, KeyID: string(g.kid), Custodians: []uint32{2, 3}, Assembled: true}}, s.Assembling)
	require.Empty(t, s.GaveUp)

	// When the decisions the key came under are closed, nothing is held.
	f.clock.Step(11 * stdtime.Minute)
	require.Empty(t, f.says(custodianAsks(1)).Assembling)
}

// A custodian asks the server to give up the share it released to it: the
// server erases a share it has assembled no key with,
// says so in the statement to that custodian, and takes no share under
// that decision afterwards — until a share could be kept no longer.
func TestStatement_AShareIsGivenUpAtItsCustodiansAsking(t *testing.T) {
	t.Parallel()
	f := makeSharesFixture(t)
	g := dealGenomeKey(t, 3)
	_, err := f.releaseIn(1, inTurn(2), g)
	require.NoError(t, err)
	require.Len(t, f.view(t).Keys[0].Held, 1)
	require.True(t, f.heldBy(g.kid, 1))

	first := f.clock.Now()
	s := f.givesUp(1, 2, decisionOf(1))
	require.Equal(t, []sentinel.GaveUp{{Custodian: 1, Turn: 2, DecisionID: decisionOf(1)}}, s.GaveUp)
	require.Empty(t, s.Assembling)
	for _, k := range f.view(t).Keys {
		require.Empty(t, k.Held, "the share that was given up is held")
	}
	require.False(t, f.heldBy(g.kid, 1), "the place of the share that was given up is kept after what is done with was erased")
	// It is said to the custodian whose share it was, at every question of
	// its — and to nobody else.
	require.Equal(t, s.GaveUp, f.says(custodianAsks(1)).GaveUp)
	require.Empty(t, f.says(custodianAsks(2)).GaveUp)
	require.Empty(t, f.says(thirdServerAsks).GaveUp)
	// Asked again, the answer is the same.
	require.Equal(t, s.GaveUp, f.givesUp(1, 2, decisionOf(1)).GaveUp)

	// A share under that decision that comes now is not taken, and nothing
	// goes on record against its custodian.
	_, err = f.releaseIn(1, inTurn(2), g)
	require.ErrorContains(t, err, `this server gave up custodian 1's share under decision "dec-of-custodian-1" at that custodian's asking`)
	for _, k := range f.view(t).Keys {
		require.Empty(t, k.Held)
		require.Empty(t, k.Refused)
	}
	// Another custodian's share is taken as before.
	_, err = f.releaseIn(3, inTurn(2), g)
	require.NoError(t, err)
	require.Equal(t, []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{3}}}, f.says(custodianAsks(1)).Assembling)

	// A share that was never here is given up too: one that is still on
	// its way is not taken when it comes.
	s = f.givesUp(2, 2, decisionOf(2))
	require.Equal(t, []sentinel.GaveUp{{Custodian: 2, Turn: 2, DecisionID: decisionOf(2)}}, s.GaveUp)
	_, err = f.releaseIn(2, inTurn(2), g)
	require.ErrorContains(t, err, "this server gave up custodian 2's share")
	require.Nil(t, f.registered.key(g.kid), "a key assembled with a share that was given up")

	// The mark stands as long as a share may be kept here, counted from
	// the first asking — asking again does not make it longer —, and no
	// longer.
	f.clock.Step(stdtime.Minute)
	require.Len(t, f.givesUp(1, 2, decisionOf(1)).GaveUp, 1)
	f.clock.Step(first.Add(DefaultShareLife).Sub(f.clock.Now()) - stdtime.Second)
	require.Len(t, f.says(custodianAsks(1)).GaveUp, 1)
	require.Len(t, f.says(custodianAsks(2)).GaveUp, 1)
	f.clock.Step(2 * stdtime.Second)
	require.Empty(t, f.says(custodianAsks(1)).GaveUp)
	require.Empty(t, f.says(custodianAsks(2)).GaveUp)
	// And a share under that decision is taken again.
	_, err = f.releaseIn(1, inTurn(2), dealGenomeKey(t, 5))
	require.NoError(t, err)
}

// What is not given up: a share a key was assembled with, and a share
// that is of another turn than the one asked of. Another custodian's share
// held beside it keeps no share here: each custodian's goes at its own
// asking. The statement shows what is held.
func TestStatement_WhatIsNotGivenUp(t *testing.T) {
	t.Parallel()

	// Assembled with it.
	f := makeSharesFixture(t)
	g := dealGenomeKey(t, 3)
	_, err := f.releaseIn(1, inTurn(2), g)
	require.NoError(t, err)
	_, err = f.releaseIn(3, inTurn(2), g)
	require.NoError(t, err)
	s := f.givesUp(1, 2, decisionOf(1))
	require.Empty(t, s.GaveUp)
	require.Equal(t, []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{1, 3}, Assembled: true}}, s.Assembling)
	require.Equal(t, g.key, f.registered.key(g.kid))

	// What was assembled stays also when a share of another key is given
	// up beside it.
	f = makeSharesFixture(t)
	g = dealGenomeKey(t, 3)
	next := dealGenomeKey(t, 4)
	_, err = f.releaseIn(2, inTurn(2), g)
	require.NoError(t, err)
	_, err = f.releaseIn(3, inTurn(2), g)
	require.NoError(t, err)
	_, err = f.releaseIn(1, inTurn(2), next)
	require.NoError(t, err)
	s = f.givesUp(1, 2, decisionOf(1))
	require.Equal(t, []sentinel.GaveUp{{Custodian: 1, Turn: 2, DecisionID: decisionOf(1)}}, s.GaveUp)
	require.Equal(t, []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{2, 3}, Assembled: true}}, s.Assembling)
	require.Equal(t, g.key, f.registered.key(g.kid))

	// A key assembled with the custodian's share under one decision does
	// not hold its share under another; nor does a key assembled with
	// another custodian's share under a decision of the same name.
	f = makeSharesFixture(t)
	g = dealGenomeKey(t, 3)
	next = dealGenomeKey(t, 4)
	require.NoError(t, f.releaseUnder(1, "the-first", inTurn(2), g))
	require.NoError(t, f.releaseUnder(3, "the-same-name", inTurn(2), g))
	require.Equal(t, g.key, f.registered.key(g.kid))
	require.NoError(t, f.releaseUnder(1, "the-second", inTurn(2), next))
	require.Equal(t, []sentinel.GaveUp{{Custodian: 1, Turn: 2, DecisionID: "the-second"}}, f.givesUp(1, 2, "the-second").GaveUp)
	require.NoError(t, f.releaseUnder(2, "the-same-name", inTurn(2), next))
	s = f.givesUp(2, 2, "the-same-name")
	require.Equal(t, []sentinel.GaveUp{{Custodian: 2, Turn: 2, DecisionID: "the-same-name"}}, s.GaveUp)
	require.Equal(t, []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{1, 3}, Assembled: true}}, s.Assembling)

	// A decision the custodian released nothing under here: it is marked,
	// and the share it holds under another decision of that custodian's
	// stays where it is.
	f = makeSharesFixture(t)
	g = dealGenomeKey(t, 3)
	_, err = f.releaseIn(1, inTurn(2), g)
	require.NoError(t, err)
	s = f.givesUp(1, 2, "a-decision-it-released-nothing-under")
	require.Equal(t, []sentinel.GaveUp{{Custodian: 1, Turn: 2, DecisionID: "a-decision-it-released-nothing-under"}}, s.GaveUp)
	require.Equal(t, []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{1}}}, s.Assembling)
	require.Len(t, f.view(t).Keys[0].Held, 1)
	// Also one of another turn than the share it holds is of.
	s = f.givesUp(1, 3, "another-of-turn-3")
	require.Equal(t, []sentinel.GaveUp{
		{Custodian: 1, Turn: 2, DecisionID: "a-decision-it-released-nothing-under"}, {Custodian: 1, Turn: 3, DecisionID: "another-of-turn-3"},
	}, s.GaveUp)
	require.Len(t, f.view(t).Keys[0].Held, 1)

	// Another custodian's share of the turn beside it — two sharings of
	// one key, one share of each, and no key yet — does not keep it here:
	// the share asked for is erased, and the other stays as it is.
	f = makeSharesFixture(t)
	g = dealGenomeKey(t, 3)
	again := dealKeyAs(t, g.key, g.kid)
	_, err = f.releaseIn(1, inTurn(2), g)
	require.NoError(t, err)
	_, err = f.releaseIn(3, inTurn(2), again)
	require.NoError(t, err)
	require.Nil(t, f.registered.key(g.kid))
	require.Equal(t, []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{1, 3}}}, f.says(custodianAsks(1)).Assembling)
	s = f.givesUp(1, 2, decisionOf(1))
	require.Equal(t, []sentinel.GaveUp{{Custodian: 1, Turn: 2, DecisionID: decisionOf(1)}}, s.GaveUp)
	require.Equal(t, []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{3}}}, s.Assembling)
	require.Len(t, f.view(t).Keys[0].Held, 1)
	// No share under that decision is taken from here on: the key does not
	// come of the share that stayed and one that custodian sends after.
	_, err = f.releaseIn(1, inTurn(2), again)
	require.ErrorContains(t, err, "this server gave up custodian 1's share under decision")
	require.Nil(t, f.registered.key(g.kid))
	// The other custodian's share goes at its own asking, and at no other's.
	s = f.givesUp(3, 2, decisionOf(3))
	require.Equal(t, []sentinel.GaveUp{{Custodian: 3, Turn: 2, DecisionID: decisionOf(3)}}, s.GaveUp)
	require.Empty(t, s.Assembling)

	// Asked of another turn than the share is of.
	f = makeSharesFixture(t)
	g = dealGenomeKey(t, 3)
	_, err = f.releaseIn(1, inTurn(2), g)
	require.NoError(t, err)
	s = f.givesUp(1, 3, decisionOf(1))
	require.Empty(t, s.GaveUp)
	require.Equal(t, []sentinel.Assembling{{Turn: 2, KeyID: string(g.kid), Custodians: []uint32{1}}}, s.Assembling)
	// Another custodian's share of another turn beside it does not hold it.
	_, err = f.releaseIn(2, inTurn(3), g)
	require.NoError(t, err)
	s = f.givesUp(1, 2, decisionOf(1))
	require.Equal(t, []sentinel.GaveUp{{Custodian: 1, Turn: 2, DecisionID: decisionOf(1)}}, s.GaveUp)
	require.Equal(t, []sentinel.Assembling{{Turn: 3, KeyID: string(g.kid), Custodians: []uint32{2}}}, s.Assembling)
}

// The restore of a key assembled here failed, and its server let go of it
// before the decisions it came under ended: the key is erased, and with it
// what was assembled of it, and each custodian whose share gave it may have
// the share given up at once. An assembly with another end is of shares
// released since, and one that gave no key yet is none a restore failed on:
// those stay.
func TestReceiver_AKeyWhoseRestoreFailedIsLetGo(t *testing.T) {
	t.Parallel()
	f := makeSharesFixture(t)
	g := dealGenomeKey(t, 3)
	until := f.clock.Now().Add(10 * stdtime.Minute) // releaseUnder's
	require.NoError(t, f.releaseUnder(1, decisionOf(1), inTurn(2), g))
	f.receiver.LetGo(g.kid, until)
	require.True(t, f.heldBy(g.kid, 1), "a share that gave no key was let go of")
	require.NoError(t, f.releaseUnder(3, decisionOf(3), inTurn(2), g))
	require.Equal(t, g.key, f.registered.key(g.kid))
	require.Empty(t, f.givesUp(1, 2, decisionOf(1)).GaveUp, "while the key is here its shares are not given up")

	f.receiver.LetGo(g.kid, until.Add(stdtime.Second))
	f.receiver.LetGo("genome-aaaaaaaaaaaa-g9-bbbbbbbbbbbb", until)
	require.Equal(t, g.key, f.registered.key(g.kid), "a key of another end was let go of")

	f.receiver.LetGo(g.kid, until)
	require.Nil(t, f.registered.key(g.kid), "the key is here still")
	require.Empty(t, f.says(custodianAsks(1)).Assembling)
	for _, custodian := range []uint32{1, 3} {
		require.Equal(t, []sentinel.GaveUp{{Custodian: custodian, Turn: 2, DecisionID: decisionOf(custodian)}}, f.givesUp(custodian, 2, decisionOf(custodian)).GaveUp)
	}

	// Shares released under decisions taken since give the key again.
	require.NoError(t, f.releaseUnder(1, "taken-since-1", inTurn(2), g))
	require.NoError(t, f.releaseUnder(2, "taken-since-2", inTurn(2), g))
	require.Equal(t, g.key, f.registered.key(g.kid))
}

// A custodian has no more shares marked as given up than a statement
// names; a question that asks a share to be given up has a pace of its
// own; and what a statement names of shares held is bounded too.
func TestStatement_GiveUpBounds(t *testing.T) {
	t.Parallel()
	f := makeSharesFixture(t)
	for i := range sentinel.MaxGaveUp {
		s := f.givesUp(1, 2, fmt.Sprintf("decision-%02d", i))
		require.Len(t, s.GaveUp, i+1)
	}
	s := f.givesUp(1, 2, "one-more")
	require.Len(t, s.GaveUp, sentinel.MaxGaveUp)
	require.Equal(t, "decision-00", s.GaveUp[0].DecisionID, "what was given up is said by turn and decision")
	require.Equal(t, "decision-31", s.GaveUp[sentinel.MaxGaveUp-1].DecisionID)
	// Another custodian's give-ups are counted by themselves, and are said
	// by turn first.
	require.Len(t, f.givesUp(2, 5, "a-of-the-later-turn").GaveUp, 1)
	require.Equal(t, []sentinel.GaveUp{
		{Custodian: 2, Turn: 3, DecisionID: "b-of-the-earlier-turn"}, {Custodian: 2, Turn: 5, DecisionID: "a-of-the-later-turn"},
	}, f.givesUp(2, 3, "b-of-the-earlier-turn").GaveUp)

	// Shares of two keys in one turn are said by key.
	two := makeSharesFixture(t)
	earlier, later := dealGenomeKey(t, 3), dealGenomeKey(t, 4)
	_, err := two.releaseIn(2, inTurn(2), later)
	require.NoError(t, err)
	_, err = two.releaseIn(1, inTurn(2), earlier)
	require.NoError(t, err)
	both := []sentinel.Assembling{{Turn: 2, KeyID: string(earlier.kid), Custodians: []uint32{1}}, {Turn: 2, KeyID: string(later.kid), Custodians: []uint32{2}}}
	if earlier.kid > later.kid {
		both[0], both[1] = both[1], both[0]
	}
	require.Equal(t, both, two.says(custodianAsks(3)).Assembling)

	// The pace: a custodian that has just been answered for its board is
	// answered at once when it asks a share to be given up, and not twice
	// within the pace.
	paced := makeStatementFixture(t)
	_, err = paced.receiver.HandleStatementQuery(paced.asks(custodianAsks(1), number(1)))
	require.NoError(t, err)
	giveUp := func(q *sentinel.StatementQuery) { q.GiveUp = &sentinel.GiveUpAsk{Turn: 2, DecisionID: decisionOf(1)} }
	_, err = paced.receiver.HandleStatementQuery(paced.asks(custodianAsks(1), number(2), giveUp))
	require.NoError(t, err)
	_, err = paced.receiver.HandleStatementQuery(paced.asks(custodianAsks(1), number(3), giveUp))
	require.ErrorContains(t, err, "one asker is answered once in")
	_, err = paced.receiver.HandleStatementQuery(paced.asks(custodianAsks(1), number(4)))
	require.ErrorContains(t, err, "one asker is answered once in")
	paced.clock.Step(DefaultStatementEvery)
	_, err = paced.receiver.HandleStatementQuery(paced.asks(custodianAsks(1), number(5), giveUp))
	require.NoError(t, err)

	// More keys and turns than a statement names: the latest are said.
	many := makeSharesFixture(t)
	many.receiver.mu.Lock()
	for turn := range uint64(sentinel.MaxAssembling + 3) {
		many.receiver.assemblyLocked("genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb").held[1] = nil
		a := many.receiver.assemblies["genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb"]
		if a.held[2] == nil {
			a.held[2] = map[string]*heldShare{}
		}
		n := turn
		a.held[2][fmt.Sprintf("sharing-%02d", turn)] = &heldShare{turn: &n, until: many.clock.Now().Add(stdtime.Hour)}
	}
	delete(many.receiver.assemblies["genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb"].held, 1)
	many.receiver.mu.Unlock()
	said := many.says(custodianAsks(1)).Assembling
	require.Len(t, said, sentinel.MaxAssembling)
	require.EqualValues(t, 3, said[0].Turn)
	require.EqualValues(t, sentinel.MaxAssembling+2, said[len(said)-1].Turn)
}
