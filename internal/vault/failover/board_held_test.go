// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// held is what the fleet holds whole by the rig's custodian: from the
// statements given, by the server, and what it knows by itself.
func (r *boardRig) held(statements map[uint32]*AskedStatement, edit ...func(*BoardOwn)) FleetHeld {
	r.t.Helper()
	own := r.own()
	for _, e := range edit {
		e(&own)
	}
	held, err := r.pol.HeldWholeBy(statements, own)
	must(r.t, err)
	return held
}

// withServer is the rig under a policy with a fifth server, standing in
// place.
func (r *boardRig) withServer(place string) *boardRig {
	r.t.Helper()
	p := r.pol
	fleet := *p.Fleet
	fleet.Servers = append(slices.Clone(fleet.Servers), fleetServer(r.t, 5, "e", place))
	p.Fleet, p.Signature = &fleet, nil
	_, op := operatorKey(r.t)
	signed, err := Sign(p, op)
	must(r.t, err)
	with := *r
	with.pol = signed
	return &with
}

// countedServers are the servers a count holds, by their indices.
func countedServers(h FleetHeld) []uint32 {
	var out []uint32
	for _, s := range h.Holders {
		out = append(out, s.Server)
	}
	return out
}

// notHeld is why a count does not hold a server: the filter, and why.
func notHeld(h FleetHeld, server uint32) (string, string) {
	for _, n := range h.Not {
		if n.Server == server {
			return n.Filter, n.Why
		}
	}
	return "", ""
}

// What the fleet holds whole is the newest generation that servers in two
// places or more hold whole — each place that one or a newer, by the
// newest its servers hold —, counted from the statements the custodian
// verified itself (ADR 0044, decision 8). The primary of the turn is not
// counted; a server where the primary stands is, as one place.
func TestHeldWholeBy_TheNewestGenerationTwoPlacesHold(t *testing.T) {
	r := newBoardRig(t, nil)
	beside := r.withServer("cloud-2") // a fifth server where the second stands
	for name, tc := range map[string]struct {
		rig     *boardRig
		says    map[uint32]uint64 // the newest generation each server holds whole
		whole   int               // the generation two places hold; -1 for none
		holders []uint32
	}{
		"two places, each its newest":                  {r, map[uint32]uint64{2: 5, 3: 3}, 3, []uint32{2, 3}},
		"two places that hold the same":                {r, map[uint32]uint64{2: 4, 3: 4}, 4, []uint32{2, 3}},
		"three places: the second from the top":        {r, map[uint32]uint64{2: 5, 3: 2, 4: 4}, 4, []uint32{2, 3, 4}},
		"a server where the primary stands is a place": {r, map[uint32]uint64{4: 5, 2: 4}, 4, []uint32{2, 4}},
		"one place":                                     {r, map[uint32]uint64{2: 5}, -1, []uint32{2}},
		"the primary is not counted":                    {r, map[uint32]uint64{1: 5, 2: 5}, -1, []uint32{2}},
		"two servers of one place are one place":        {beside, map[uint32]uint64{2: 5, 5: 4}, -1, []uint32{2, 5}},
		"a place counts by the newest its servers hold": {beside, map[uint32]uint64{2: 3, 5: 5, 3: 4}, 4, []uint32{2, 3, 5}},
	} {
		statements := map[uint32]*AskedStatement{}
		for server, g := range tc.says {
			statements[server] = tc.rig.says(server, g)
		}
		got := tc.rig.held(statements)
		switch w := got.Whole; {
		case tc.whole < 0 && w != nil:
			t.Errorf("%s: generation %d held whole; want none", name, w.Generation)
		case tc.whole >= 0 && w == nil:
			t.Errorf("%s: none held whole; want generation %d", name, tc.whole)
		case tc.whole >= 0:
			if want := tc.rig.chain[tc.whole]; w.Generation != want.Generation || w.KeyID != want.KeyID || w.BundleSHA256 != want.BundleSHA256 || !w.SealedAt.Equal(want.SealedAt) {
				t.Errorf("%s: %+v; want the custodian's record of generation %d, %+v", name, *w, tc.whole, want)
			}
		}
		if !slices.Equal(countedServers(got), tc.holders) || got.Primary != 1 || !got.At.Equal(tc.rig.now) || len(got.Holders)+len(got.Not) != len(tc.rig.pol.Fleet.Servers) {
			t.Errorf("%s: holders %v, primary %d, at %s, %d not counted; want %v, 1, %s, every other server", name, countedServers(got), got.Primary, got.At, len(got.Not), tc.holders, tc.rig.now)
		}
	}
	// A holder says what it stood on: where the server stands, the newest
	// generation it holds whole by the custodian's own record, and the
	// statement as the custodian verified it.
	asked := r.says(2, 5)
	got := r.held(map[uint32]*AskedStatement{2: asked, 3: r.says(3, 4)})
	want := FleetHolder{Server: 2, Place: "cloud-2", Generation: 5, KeyID: r.chain[5].KeyID, BundleSHA256: r.chain[5].BundleSHA256,
		AskedAt: asked.AskedAt, MeasurementHex: hex.EncodeToString(asked.Measurement), EvidenceSHA256: asked.Statement.EvidenceSHA256()}
	if got.Holders[0] != want {
		t.Errorf("the holder in cloud-2: %+v; want %+v", got.Holders[0], want)
	}
}

// A server counts as a line of the custodian's board holds its statement,
// and is named with the same words where it does not: who it is, its
// statement, its copy by the custodian's own record, the operator's stop
// list. How far behind its copy is and what its machine has are the
// choice's, and count for nothing here.
func TestHeldWholeBy_WhatIsNotCounted(t *testing.T) {
	r := newBoardRig(t, nil)
	third := hex.EncodeToString([]byte("the third server's measurement"))
	for name, tc := range map[string]struct {
		asked  func(*boardRig) *AskedStatement // the third server's statement
		own    func(*BoardOwn)
		filter string
		why    string
	}{
		"no statement":          {func(*boardRig) *AskedStatement { return nil }, nil, FilterStatement, "no statement of it was verified"},
		"its sentinel reported": {func(r *boardRig) *AskedStatement { return r.says(3, 4) }, func(o *BoardOwn) { o.Compromised = func(s uint32) bool { return s == 3 } }, FilterCompromised, "reported a compromise under this policy"},
		"a statement a second too old": {func(r *boardRig) *AskedStatement {
			a := r.says(3, 4)
			a.AskedAt = r.now.Add(-61 * time.Second)
			return a
		}, nil, FilterStatement, "was asked for 1m1s ago; at most 1m0s"},
		"a statement asked for after now": {func(r *boardRig) *AskedStatement { a := r.says(3, 4); a.AskedAt = r.now.Add(time.Second); return a }, nil, FilterStatement, "1s after this custodian's clock"},
		"no generation held whole":        {func(r *boardRig) *AskedStatement { a := r.says(3, 4); a.Statement.Whole = nil; return a }, nil, FilterCopy, "it holds no generation whole"},
		"a custodian with no record":      {func(r *boardRig) *AskedStatement { return r.says(3, 4) }, func(o *BoardOwn) { o.Newest = nil }, FilterCopy, "this custodian holds no record of a generation"},
		"a generation it has no record of": {func(r *boardRig) *AskedStatement { a := r.says(3, 4); a.Statement.Whole.Generation = 9; return a }, nil, FilterCopy,
			"names generation 9 whole, of which this custodian holds no record"},
		"another key of the generation": {func(r *boardRig) *AskedStatement { a := r.says(3, 4); a.Statement.Whole.KeyID = genomeKey(3); return a }, nil, FilterCopy,
			"by a key or a bundle this custodian's record of that generation does not name"},
		"another bundle of the generation": {func(r *boardRig) *AskedStatement {
			a := r.says(3, 4)
			a.Statement.Whole.BundleSHA256 = strings.Repeat("0", 64)
			return a
		}, nil, FilterCopy,
			"by a key or a bundle this custodian's record of that generation does not name"},
		"revoked by the stop list": {func(r *boardRig) *AskedStatement {
			a := r.says(3, 4)
			a.Measurement = tee.Measurement("the third server's measurement")
			return a
		},
			func(o *BoardOwn) { o.Stop = revoking(string(tee.ProviderSimulated), third) }, FilterStop,
			"the operator's stop list: destination measurement revoked by the operator (revocation serial 9): the image was rebuilt"},
		"a stop list that could not be read": {func(r *boardRig) *AskedStatement { return r.says(3, 4) }, func(o *BoardOwn) {
			o.Stop = func() (revocation.List, error) {
				return revocation.List{}, errors.New("the list's signature does not verify")
			}
		}, FilterStop, "this custodian could not read the operator's stop list: the list's signature does not verify"},
		"stopped by the stop list": {func(r *boardRig) *AskedStatement { return r.says(3, 4) }, func(o *BoardOwn) {
			o.Stop = func() (revocation.List, error) { return revocation.List{Serial: 9, StopAll: true}, nil }
		}, FilterStop, "the operator's stop list: operator stop in force (revocation serial 9): no reason given"},
	} {
		var edit []func(*BoardOwn)
		if tc.own != nil {
			edit = append(edit, tc.own)
		}
		got := r.held(map[uint32]*AskedStatement{2: r.says(2, 5), 3: tc.asked(r)}, edit...)
		filter, why := notHeld(got, 3)
		if got.Whole != nil || filter != tc.filter || !strings.Contains(why, tc.why) || slices.Contains(countedServers(got), 3) {
			t.Errorf("%s: whole %+v, holders %v, the third not counted by %q: %q; want the filter %q and %q", name, got.Whole, countedServers(got), filter, why, tc.filter, tc.why)
		}
	}
	// What only the choice asks counts for nothing: a copy far behind the
	// custodian's newest, a machine short of what the rule asks.
	if got := r.held(map[uint32]*AskedStatement{2: r.says(2, 5), 3: r.says(3, 1)}); got.Whole == nil || got.Whole.Generation != 1 {
		t.Errorf("a copy 190s behind, under a lag of 2m: %+v", got.Whole)
	}
	least := Resources{MinProcessors: 4}
	asking := newBoardRig(t, func(rule *Rule) { rule.Resources = &least })
	short := asking.says(3, 4)
	short.Statement.Machine.Processors = 1
	if got := asking.held(map[uint32]*AskedStatement{2: asking.says(2, 5), 3: short}); got.Whole == nil || got.Whole.Generation != 4 {
		t.Errorf("a machine with one processor, under a rule that asks four: %+v", got.Whole)
	}
	// A statement just as old as the rule lets is fresh.
	edge := r.says(3, 4)
	edge.AskedAt = r.now.Add(-60 * time.Second)
	if got := r.held(map[uint32]*AskedStatement{2: r.says(2, 5), 3: edge}); got.Whole == nil || got.Whole.Generation != 4 {
		t.Errorf("a statement asked for a minute ago, under a rule of a minute: %+v", got.Whole)
	}
}

// What is no count of what the fleet holds whole: a policy with no fleet,
// a primary the fleet has not, a custodian that brings nothing of its own
// to count by, and a statement given for a server the fleet has not, of
// another server, or under another policy.
func TestHeldWholeBy_Refusals(t *testing.T) {
	r := newBoardRig(t, nil)
	q := newQuorum(t)
	other := newBoardRig(t, func(rule *Rule) { rule.FreshSeconds = 61 })
	for name, tc := range map[string]struct {
		pol        Policy
		statements map[uint32]*AskedStatement
		own        func(*BoardOwn)
		want       string
	}{
		"a policy that names no fleet":     {q.pol, nil, nil, "names no fleet: there is nothing a fleet holds whole to count"},
		"a primary the fleet has not":      {r.pol, nil, func(o *BoardOwn) { o.Primary = 9 }, "names no fleet server of index 9: it is the primary of no turn"},
		"no clock":                         {r.pol, nil, func(o *BoardOwn) { o.Now = time.Time{} }, "counted by the custodian's clock"},
		"no records":                       {r.pol, nil, func(o *BoardOwn) { o.Record = nil }, "counted by the custodian's clock"},
		"no stop list":                     {r.pol, nil, func(o *BoardOwn) { o.Stop = nil }, "counted by the custodian's clock"},
		"no log":                           {r.pol, nil, func(o *BoardOwn) { o.Compromised = nil }, "counted by the custodian's clock"},
		"a server the fleet has not":       {r.pol, map[uint32]*AskedStatement{9: nil}, nil, "a statement is given for fleet server 9, which policy serial"},
		"a statement of another server":    {r.pol, map[uint32]*AskedStatement{2: r.says(3, 5)}, nil, "the statement given for fleet server 2 under policy serial"},
		"a statement under another policy": {r.pol, map[uint32]*AskedStatement{2: other.says(2, 5)}, nil, "the statement given for fleet server 2 under policy serial"},
		"a statement under another serial": {r.pol, map[uint32]*AskedStatement{2: func() *AskedStatement { a := r.says(2, 5); a.Statement.PolicySerial++; return a }()}, nil, "is of server 2 under serial"},
	} {
		own := r.own()
		if tc.own != nil {
			tc.own(&own)
		}
		if _, err := tc.pol.HeldWholeBy(tc.statements, own); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

// A custodian's board counts what the fleet holds whole by what it holds
// itself, as it counts its lines: from the statements it verified, the
// turn and its primary by its own log, and the generations in its own copy
// of the primary's outbox. A server that holds the newest generation whole
// in each of two places has it held; a statement older than the rule lets
// leaves it held by one place, and by none.
func TestBoard_CountsWhatTheFleetHoldsWhole(t *testing.T) {
	r := newRing(t)
	ks, _, _, gen0 := r.atWork()
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	b := r.board(1, nil)
	held, err := b.HeldWhole()
	must(t, err)
	if held.Turn != 0 || held.Primary != 1 || held.Whole != nil || len(held.Holders) != 0 || len(held.Not) != 3 {
		t.Fatalf("before anyone is asked: %+v", held)
	}
	b.Tend(t.Context())
	b.Wait()
	held, err = b.HeldWhole()
	must(t, err)
	if held.Turn != 0 || held.Primary != 1 || held.Whole == nil || held.Whole.Generation != gen0.Generation || held.Whole.BundleSHA256 != gen0.BundleSHA256 ||
		!slices.Equal(countedServers(held), []uint32{2, 3}) {
		t.Fatalf("the servers of two places hold generation %d whole: %+v", gen0.Generation, held)
	}
	if filter, _ := notHeld(held, 1); filter != FilterPrimary {
		t.Errorf("the primary of the turn is not counted by %q", filter)
	}

	// The primary seals generation 1; the servers hold it whole once their
	// copies take it, and the board asks again.
	r.wordsTaken(1, 0, ks)
	writeModel(t, r.state, "weights v2", 1.5, -2)
	gen1 := r.sealed(1, 0, 1)
	r.until("the servers of two places to hold generation 1 whole", func() bool {
		r.pass(b.every)
		b.Tend(t.Context())
		b.Wait()
		held, err = b.HeldWhole()
		must(t, err)
		return held.Whole != nil && held.Whole.Generation == gen1.Generation
	})

	// Nobody asks any more: the statements grow old, and no place holds
	// anything whole by them.
	r.pass(r.pol.Fleet.Rule.Fresh() + time.Second)
	held, err = b.HeldWhole()
	must(t, err)
	if held.Whole != nil || len(held.Holders) != 0 {
		t.Errorf("statements older than the rule lets: %+v", held)
	}
}
