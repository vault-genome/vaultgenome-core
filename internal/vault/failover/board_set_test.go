// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// placedSet is the set a re-dealing left when it put the first machine of
// the policy's reserve in place 3: custodians 1 and 2 of the policy, and
// that machine where custodian 3 stood. It returns the set, the machine,
// and the machine as the policy names it.
func placedSet(t *testing.T, r *ring) ([]Custodian, *custodian, Custodian) {
	t.Helper()
	spare := r.reserve[0]
	named, ok := r.pol.machine(string(spare.kid))
	if !ok {
		t.Fatalf("the policy names no machine %s", spare.kid)
	}
	in := named
	in.Index = 3
	set := slices.Clone(r.pol.Custody.Custodians)
	set[2] = in
	return set, spare, named
}

// A machine of the policy's reserve that a re-dealing put in a place keeps
// its board there (ADR 0044, decision 9): it asks from that place, under
// its own key, and reads the set in force as its keeper holds it. A
// custodian the policy names keeps its board in its own place, given it or
// not. No board is kept by a machine of the reserve without its place or
// past the places, by one that names another place than the one it was
// given, by a custodian given another place, under a key the policy does
// not name for it, or, under a policy that names a reserve, without the
// set in force to read.
func TestNewBoard_AMachineOfTheReserveKeepsItsBoardInItsPlace(t *testing.T) {
	r := newRing(t)
	r.provideReserve(1)
	set, spare, named := placedSet(t, r)
	inForce := func() ([]Custodian, CustodianVerifiers) { return set, nil }
	stop := func() (revocation.List, error) { return revocation.List{}, nil }
	good := func() BoardConfig {
		ask := r.machineAsks(spare, named, 3)
		ask.Set = inForce
		return BoardConfig{Ask: ask, Fleet: func(uint32, uint64) string { return "" },
			Events: logOf(spare), Stop: stop, Place: 3, Unserved: func(string, error) {}}
	}
	b, err := NewBoard(good())
	if err != nil || b.me.Index != 3 || b.me.SigningKeyID != named.SigningKeyID {
		t.Fatalf("the board of the machine in place 3: %v", err)
	}
	for _, place := range []uint32{0, 1} {
		ask := r.asksAs(1)
		ask.Set = inForce
		cfg := BoardConfig{Ask: ask, Fleet: func(uint32, uint64) string { return "" },
			Events: logOf(r.custodians[0]), Stop: stop, Place: place, Unserved: func(string, error) {}}
		if _, err := NewBoard(cfg); err != nil {
			t.Fatalf("custodian 1's board, given the place %d: %v", place, err)
		}
	}
	for name, tc := range map[string]struct {
		edit func(*BoardConfig)
		want string
	}{
		"a machine of the reserve without its place":        {func(c *BoardConfig) { c.Place = 0 }, "is kept by a custodian of policy serial"},
		"a machine of the reserve past the places":          {func(c *BoardConfig) { c.Place = 4 }, "is kept by a custodian of policy serial"},
		"a machine of the reserve that names another place": {func(c *BoardConfig) { c.Ask.Asker.Index = 2 }, "is kept by a custodian of policy serial"},
		"a custodian given another place": {func(c *BoardConfig) {
			c.Ask, c.Events, c.Place = r.asksAs(1), logOf(r.custodians[0]), 2
		}, "is kept by a custodian of policy serial"},
		"a key the policy does not name for it": {func(c *BoardConfig) { c.Ask.Key = r.pol.Custody.Custodians[0].SigningKey() }, "names another signing key"},
		"no set in force under a reserve":       {func(c *BoardConfig) { c.Ask.Set = nil }, "names a reserve, and a re-dealing changes its set"},
	} {
		cfg := good()
		tc.edit(&cfg)
		if b, err := NewBoard(cfg); err == nil || b != nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

// The documents of boards are held to the set in force: a question and a
// board of the machine of the reserve in place 3 are taken by the set the
// re-dealing left and refused by the policy's own; those of custodian 3,
// whose place it took, are refused by the set in force.
func TestBoardDocuments_AreHeldToTheSetInForce(t *testing.T) {
	r := newRing(t)
	r.provideReserve(1)
	set, spare, _ := placedSet(t, r)
	in := set[2]
	fromIn, err := EncodeBoardQuery(r.asksBy(spare, in, 1))
	must(t, err)
	fromLost, err := EncodeBoardQuery(r.asksFor(3, 1))
	must(t, err)
	if _, err := ParseBoardQuery(fromIn, r.pol, set, 1); err != nil {
		t.Fatalf("the question of the machine in place 3, by the set in force: %v", err)
	}
	for name, tc := range map[string]struct {
		raw []byte
		set []Custodian
	}{
		"the machine in place 3, by the policy's own set": {fromIn, r.pol.Custody.Custodians},
		"custodian 3, by the set in force":                {fromLost, set},
	} {
		if _, err := ParseBoardQuery(tc.raw, r.pol, tc.set, 1); err == nil || !strings.Contains(err.Error(), "is no custodian of the set in force") {
			t.Errorf("a question of %s: %v", name, err)
		}
	}
	q := r.asksFor(1, 3)
	if _, err := ParseBoard(r.boardBy(spare, in, q), r.pol, set, 3, q); err != nil {
		t.Fatalf("the board of the machine in place 3, by the set in force: %v", err)
	}
	for name, tc := range map[string]struct {
		raw []byte
		set []Custodian
	}{
		"the machine in place 3, by the policy's own set": {r.boardBy(spare, in, q), r.pol.Custody.Custodians},
		"custodian 3, by the set in force":                {r.boardOf(3, q), set},
	} {
		if _, err := ParseBoard(tc.raw, r.pol, tc.set, 3, q); err == nil || !strings.Contains(err.Error(), "the board is custodian 3's") {
			t.Errorf("the board of %s: %v", name, err)
		}
	}
}

// askedOf records whom a board's carrier was asked to reach, by signing
// key.
type askedOf struct {
	BoardCarrier
	mu sync.Mutex
	to []string
}

func (a *askedOf) Board(ctx context.Context, to Custodian, query []byte) ([]byte, error) {
	a.mu.Lock()
	a.to = append(a.to, to.SigningKeyID)
	a.mu.Unlock()
	return a.BoardCarrier.Board(ctx, to, query)
}

// A board taken from the machine in a place counts no more once another
// machine holds the place in the set the board reads: custodian 1's order
// counts the boards of custodians 2 and 3 and, with another machine in
// place 3, that of custodian 2 alone, and says why; its next questions go
// to the machine that holds place 3 now. A board whose own place another
// machine holds gives no board.
func TestBoard_ABoardOfAMachineThatLeftItsPlaceCountsNoMore(t *testing.T) {
	r, _, bs := threeBoards(t)
	one := bs[1]
	for _, i := range []uint32{2, 3} {
		if err := one.AskBoard(context.Background(), i); err != nil {
			t.Fatalf("custodian 1 asks custodian %d for its board: %v", i, err)
		}
	}
	o, err := one.Order()
	if err != nil || !slices.Equal(boardsCounted(o), []uint32{2, 3}) {
		t.Fatalf("custodian 1's order: %v, the boards counted %v", err, boardsCounted(o))
	}
	set := slices.Clone(one.p.Custody.Custodians)
	set[2].SigningKeyID = "reserve-1"
	verifiers, err := one.p.CustodianVerifiers(one.cfg.Ask.Anchors)
	must(t, err)
	one.cfg.Ask.Set = func() ([]Custodian, CustodianVerifiers) { return set, verifiers }
	o, err = one.Order()
	if err != nil || !slices.Equal(boardsCounted(o), []uint32{2}) || len(o.Others) != 2 || !strings.Contains(o.Others[1].Why, "which holds place 3 no more") {
		t.Fatalf("custodian 1's order, another machine in place 3: %v, the boards counted %v, %+v", err, boardsCounted(o), o.Others)
	}
	asked := &askedOf{BoardCarrier: one.cfg.Boards}
	one.cfg.Boards = asked
	r.pass(one.every)
	one.Tend(context.Background())
	one.Wait()
	asked.mu.Lock()
	to := slices.Clone(asked.to)
	asked.mu.Unlock()
	if !slices.Contains(to, "reserve-1") || slices.Contains(to, one.p.Custody.Custodians[2].SigningKeyID) {
		t.Fatalf("custodian 1's board asked %v; the machine in place 3 is reserve-1", to)
	}
	mine := slices.Clone(one.p.Custody.Custodians)
	mine[0].SigningKeyID = "reserve-2"
	one.cfg.Ask.Set = func() ([]Custodian, CustodianVerifiers) { return mine, verifiers }
	query, err := EncodeBoardQuery(r.asksFor(2, 1))
	must(t, err)
	if _, err := one.Give(query); err == nil || !strings.Contains(err.Error(), "holds no place in the set in force") {
		t.Fatalf("a board whose place another machine holds gave: %v", err)
	}
}
