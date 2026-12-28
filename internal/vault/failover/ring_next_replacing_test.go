// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// signsNextFor is signsNext for a ring that replaces its custodians: the next
// policy's are the set given, and its reserve is what is left of the reserve.
func (rr *ringReplacing) signsNextFor(turn uint64, server uint32, set []statement.Seat) {
	rr.t.Helper()
	custody := custodyLeft(rr.t, rr.pol, set)
	rr.signsNext(turn, server, func(p *Policy) { p.Custody = custody })
	rr.x.machines = rr.machineVerifiers()
}

// withCopies is machineOf a machine that keeps copies of its own of the chains
// it tends.
func (rr *ringReplacing) withCopies(c *custodian) *replacer {
	rr.t.Helper()
	m := rr.machineOf(c)
	var err error
	m.copies, err = OpenChainCopy(filepath.Join(rr.t.TempDir(), "chains"))
	must(rr.t, err)
	return m
}

// chainsBefore gives machine m what its host makes of its copies of the chains
// closed before the policy in force: the records of each of them; and, of each
// under whose policy the machine is one of the custodians, a keeper of it,
// closed, where the machine holds something of it still.
func (rr *ringReplacing) chainsBefore(m *replacer) {
	t := rr.t
	t.Helper()
	chains, err := m.copies.ChainsBefore(rr.pol, rr.operator.Public(), "operator-1")
	must(t, err)
	m.beside, m.records = nil, map[string]*ChainRecords{}
	for _, b := range chains {
		dir, err := m.copies.Outbox(b.Name)
		must(t, err)
		m.records[b.Chain()], err = NewTurnRecords(dir, b.Policy, *b.Turn, b.Server, simulatedAnchor)
		must(t, err)
		if named, ok := b.Policy.machine(string(m.c.kid)); !ok || named.Index == 0 {
			continue
		}
		cfg := rr.turnKeeperConfigFor(m, *b.Turn, b.Server, true, 0)
		cfg.Policy, cfg.Under, cfg.Outbox, cfg.CopyTo, cfg.Inherits = b.Policy, rr.pol.Serial, dir, nil, nil
		cfg.Verifiers, err = b.Policy.CustodianVerifiers(simulatedAnchor)
		must(t, err)
		cfg.Machines, err = b.Policy.MachineVerifiers(simulatedAnchor)
		must(t, err)
		cfg.Inherited, err = InheritedRedealings(b.Policy, cfg.Machines, m.store, string(m.c.kid), nil)
		must(t, err)
		k, err := NewKeeper(cfg)
		must(t, err)
		if k.HoldsOfItsChain() {
			m.beside = append(m.beside, k)
		}
	}
}

// waitsFor says whether a machine's round left the dealing of a generation for
// later because the machine has no record of the sentinel's of it.
func waitsFor(turned replace.Turned, rec sentinel.SealRecord) bool {
	return slices.ContainsFunc(turned.Later, func(err error) bool {
		return errors.Is(err, replace.ErrNotYet) && strings.HasSuffix(err.Error(), replace.ErrNotYet.Error()+": "+rec.KeyID)
	})
}

// A ring whose custodians are replaced goes on under the next policy, and the
// one after it (ADR 0044, decisions 2, 8 and 9; ADR 0042, decisions 4 and 8).
//
// Custodian three is lost in turn 0, and the first machine of the reserve
// takes its place by a re-dealing. Before the sentinel has sealed anything for
// that set, the operator signs the next policy, whose custodians are the set
// the replacement left; and the primary is lost before its daemon was ever
// started under it. What the re-dealing made is inherited: the two that release
// — the machine that came in among them, which holds nothing else — give fleet
// server 2 their shares of it, and the ring goes on in turn 1.
//
// The operator signs the policy after, while the ring is in turn 1. Custodian
// two is lost, and the machine of that policy's reserve takes its place. The
// dealers still hold the generations of turn 0, which was over before the
// policy: the machine that comes in never tended that chain, and what it is
// dealt of it waits until it has the sentinel's records of it from the dealers.
// Then the re-dealing stands with every generation of both turns.
//
// Last, two places hold the generations of turn 1 whole. The count goes over
// the chains before the policy too, at every machine of the set: also at the
// one that came in, which has no keeper of turn 0's chain, and holds of it only
// what it was dealt. Without that it would hold its shares of generations that
// the others have destroyed theirs of for good.
func TestRing_TheNextPolicyAfterAReplacement(t *testing.T) {
	rr := newRingReplacing(t, 2, 4)
	r := rr.ring
	ctx := context.Background()
	set := []*replacer{rr.withCopies(r.custodians[0]), rr.withCopies(r.custodians[1]), rr.withCopies(r.custodians[2])}
	tendSet := func() {
		t.Helper()
		for _, m := range set {
			tendMachine(t, m.machine())
		}
	}
	// again starts every machine of the set again under the policy in force,
	// with its keeper of the turn the ring is in.
	again := func(turn uint64, server uint32) {
		t.Helper()
		for n, m := range set {
			set[n] = rr.machineOf(m.c, m)
			set[n].keeper = rr.turnKeeperOf(set[n], turn, server, false, 0)
			rr.chainsBefore(set[n])
		}
		tendSet()
	}
	holdsAll := func(when string, gens ...sentinel.SealRecord) {
		t.Helper()
		for _, m := range set {
			held, err := m.machine().Held()
			must(t, err)
			for _, g := range gens {
				if !slices.Contains(held, g.KeyID) {
					t.Fatalf("%s: %s holds %v, and not generation %d", when, m.c.kid, held, g.Generation)
				}
			}
		}
	}

	// Turn 0 on fleet server 1. Its sentinel is shown no set but the policy's:
	// it seals nothing for the one the replacement leaves.
	r.lineages = nil
	words0, ks0 := &keeperWords{keepers: map[string]*Keeper{}}, map[int]*Keeper{}
	for n, m := range set {
		m.keeper = rr.turnKeeperOf(m, 0, 1, false, 0)
		ks0[n+1] = m.keeper
		words0.answer(m.named.Endpoint, m.keeper)
	}
	tendSet()
	canary, results := r.primary(1, 0, r.state, "", words0)
	r.heard(1, 0, ks0)
	gen0 := r.sealed(1, 0, 0)
	tendSet()
	r.wordsTaken(1, 0, ks0)
	writeModel(t, r.state, "weights v2", 1.5, -2)
	gen1 := r.sealed(1, 0, 1)
	tendSet()

	// Custodian three is lost, and the first machine of the reserve comes in.
	delete(rr.x.carrier, set[2].named.Endpoint)
	words0.answer(set[2].named.Endpoint, nil)
	r1, err := r.pol.Replacement(r.pol.Set(), 3, 1)
	must(t, err)
	in1 := rr.withCopies(r.reserve[0])
	for _, m := range set[:2] {
		rr.x.round(m, r1)
	}
	in1.keeper = rr.turnKeeperOf(in1, 0, 1, false, 3)
	set[2] = in1
	rr.x.replaced(r1, set, gen0.KeyID, gen1.KeyID)
	of, err := in1.store.Of(r1)
	must(t, err)
	_, made, err := of.Share(gen1.KeyID)
	must(t, err)

	// The next policy, at once. Each machine holds by it what the replacement
	// made, and its word names the policy's own set; given nothing it inherits
	// the machine that came in holds nothing.
	rr.signsNextFor(0, 1, r1.To)
	again(0, 1)
	holdsAll("under the next policy", gen0, gen1)
	for _, m := range set {
		w := wordOf(t, m.keeper.Word())
		if w.InForce != "" || w.PolicySerial != r.pol.Serial || !slices.ContainsFunc(w.Held, func(h sentinel.HeldShare) bool {
			return h.Generation == gen1.Generation && h.Sharing == made.ID()
		}) {
			t.Fatalf("%s's word under the next policy: %+v; the replacement made generation 1 the sharing %s", m.c.kid, w, made.ID())
		}
	}
	bare := rr.turnKeeperConfigFor(set[2], 0, 1, false, 0)
	bare.Inherits, bare.CopyTo = nil, nil
	k, err := NewKeeper(bare)
	must(t, err)
	if held, err := k.Held(); err != nil || len(held) != 0 {
		t.Fatalf("given nothing the policy inherits, the machine that came in holds %v (%v)", held, err)
	}

	// The primary is lost, its sentinel still under the policy before. Custodian
	// one and the machine that came in release what the replacement made to
	// fleet server 2.
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of turn 0 ended %+v", res)
	}
	restores := r.receives(2, 0, 1)
	r.goes.Store(2)
	type ran struct {
		n   int
		ex  *Executor
		rep Report
		err error
	}
	done, runs := make(chan ran, 2), map[int]ran{}
	for _, n := range []int{0, 2} {
		ex := rr.executorOf(set[n], 0)
		go func() {
			rep, err := ex.Run(ctx)
			done <- ran{n, ex, rep, err}
		}()
	}
	want := []string{"1:" + string(set[0].c.kid), "3:" + string(set[2].c.kid)}
	for range 2 {
		var d ran
		select {
		case d = <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("the set in force did not restore on fleet server 2")
		}
		c := d.rep.Custody
		if d.err != nil || d.rep.Status != StatusRestored || d.rep.PolicySerial != r.pol.Serial || d.rep.Genome == nil || d.rep.Genome.KeyID != gen1.KeyID || c == nil {
			t.Fatalf("%s's move under the next policy: %+v, genome %+v (%v)", set[d.n].c.kid, d.rep, d.rep.Genome, d.err)
		}
		var by []string
		for _, rel := range c.Releases {
			by = append(by, fmt.Sprintf("%d:%s", rel.Index, rel.Custodian))
		}
		if used := c.ShareUsed != nil && *c.ShareUsed; !used || c.Sharing != made.ID() || !slices.Equal(by, want) {
			t.Fatalf("%s's receipt: its share used %v, the sharing %.12s, the releases %v; want the sharing the replacement made, %.12s, and the releases %v", set[d.n].c.kid, used, c.Sharing, by, made.ID(), want)
		}
		runs[d.n] = d
	}

	// Turn 1 on fleet server 2, dealt to the policy's own set: generations 2
	// and 3.
	state := filepath.Join(restores, gen1.KeyID)
	words1, ks1 := &keeperWords{keepers: map[string]*Keeper{}}, map[int]*Keeper{}
	for n := range runs {
		ks1[n+1] = rr.turnKeeperOf(set[n], 1, 2, false, 0)
		tend(t, ks1[n+1])
		words1.answer(set[n].named.Endpoint, ks1[n+1])
	}
	r.primary(2, 1, state, filepath.Join(r.outboxOf(1, 0), gen1.Bundle), words1)
	r.heard(2, 1, ks1)
	gen2 := r.sealed(2, 1, 2)
	if c := gen2.Custody; c == nil || c.InForce != "" || c.PolicySerial != r.pol.Serial || c.Turn == nil || *c.Turn != 1 || gen2.ParentBundleSHA256 != gen1.BundleSHA256 {
		t.Fatalf("the first generation of turn 1: %+v, custody %+v", gen2, gen2.Custody)
	}
	for _, d := range runs {
		released, err := ReleasedBy(d.rep)
		must(t, err)
		if cr, err := d.ex.Continue(ctx, released); err != nil || cr.Generation != gen2.Generation || cr.ParentGeneration != gen1.Generation {
			t.Fatalf("%s recorded the move as %+v (%v)", set[d.n].c.kid, cr, err)
		}
	}
	if rep, ok, err := rr.executorOf(set[1], 0).FollowIfCarriedOut(); err != nil || !ok || rep.Status != StatusFollowed {
		t.Fatalf("custodian two follows the move of turn 0: %+v, %v, %v", rep, ok, err)
	}
	for n, m := range set {
		if ks1[n+1] == nil {
			ks1[n+1] = rr.turnKeeperOf(m, 1, 2, false, 0)
			words1.answer(m.named.Endpoint, ks1[n+1])
		}
		m.keeper, m.beside = ks1[n+1], []*Keeper{rr.turnKeeperOf(m, 0, 1, true, 0)}
		m.machine().Changed()
	}
	tendSet()
	r.wordsTaken(2, 1, ks1)
	writeModel(t, state, "weights v4, trained on server 2", 1.5, -2)
	gen3 := r.sealed(2, 1, 3)
	tendSet()

	// The policy after, in the middle of turn 1. Each machine tends the chain
	// of turn 0 from its own copy, closed, and holds what it held; and fleet
	// server 2's sentinel goes on in its outbox, by the words of their keepers.
	rr.signsNextFor(1, 2, r.pol.Set())
	again(1, 2)
	holdsAll("under the policy after", gen0, gen1, gen2, gen3)
	for _, m := range set {
		if len(m.beside) != 1 || len(m.records) != 1 || m.beside[0].chain != chainName(r.servers[0].id(), new(uint64)) {
			t.Fatalf("%s tends %d chains before the policy, and has the records of %d", m.c.kid, len(m.beside), len(m.records))
		}
	}
	r.sentinelEnds(2, 1)
	r.lineages = lineagesAt(rr.x.carrier)
	words2, ks2 := &keeperWords{keepers: map[string]*Keeper{}}, map[int]*Keeper{}
	for n, m := range set {
		ks2[n+1] = m.keeper
		words2.answer(m.named.Endpoint, m.keeper)
	}
	r.primary(2, 1, state, "", words2)
	r.wordsTaken(2, 1, ks2)

	// Custodian two is lost, and the machine of the reserve comes into its
	// place. Of turn 0 it has no record: what it is dealt of it waits.
	delete(rr.x.carrier, set[1].named.Endpoint)
	words2.answer(set[1].named.Endpoint, nil)
	r2, err := r.pol.Replacement(r.pol.Set(), 2, 1)
	must(t, err)
	in2 := rr.withCopies(r.reserve[1])
	stay := []*replacer{set[0], set[2]}
	for _, m := range stay {
		rr.x.round(m, r2)
	}
	in2.keeper = rr.turnKeeperOf(in2, 1, 2, false, 2)
	rounds := func(n int) (last replace.Turned) {
		t.Helper()
		for range n {
			for _, m := range stay {
				rr.x.round(m, r2)
			}
			last = rr.x.round(in2, r2)
		}
		return last
	}
	if turned := rounds(5); !waitsFor(turned, gen0) && !waitsFor(turned, gen1) || waitsFor(turned, gen2) || waitsFor(turned, gen3) || rr.x.stands(in2, r2, gen0.KeyID) || rr.x.stands(in2, r2, gen1.KeyID) {
		t.Fatalf("the machine that comes in, with no record of turn 0, after five rounds: %v", turned.Later)
	}
	// It takes the records from the dealers' copies.
	var from []Custodian
	for _, m := range stay {
		var dealer askedFor
		from = append(from, Custodian{SigningKeyID: string(m.c.kid), Endpoint: dealer.serve(t, m.copies).URL})
	}
	took, later, err := in2.copies.TakeFrom(ctx, HTTPCarrier{}, from, ChainsTake{Policy: r.pol, Operator: r.operator.Public(), OperatorKID: "operator-1", Wait: 10 * time.Second,
		Say: func(_, what, why string) { t.Errorf("%s: %s", what, why) }})
	must(t, errors.Join(append(later, err)...))
	rr.chainsBefore(in2)
	if !took || len(in2.beside) != 0 || len(in2.records) != 1 {
		t.Fatalf("the machine that comes in took %v: it tends %d chains before the policy, and has the records of %d", took, len(in2.beside), len(in2.records))
	}
	set[1] = in2
	keyIDs := []string{gen0.KeyID, gen1.KeyID, gen2.KeyID, gen3.KeyID}
	rr.x.replaced(r2, set, keyIDs...)
	for _, m := range set {
		if !rr.x.holds(m, r2, keyIDs...) {
			t.Fatalf("%s does not hold a share of each generation in the sharing the second replacement made", m.c.kid)
		}
	}

	// The sentinel learns the set in force from their words, and seals the
	// state anew for it: generation 4.
	words2.answer(in2.named.Endpoint, in2.keeper)
	gen4 := rr.sealedAnew(2, 1, r2)
	if c := gen4.Custody; gen4.Generation != 4 || c.PolicySerial != r.pol.Serial || c.Turn == nil || *c.Turn != 1 {
		t.Fatalf("the generation sealed anew for the second replacement: %+v, custody %+v", gen4, gen4.Custody)
	}
	rr.x.dealtTo(gen4, set)

	// Fleet servers 3 and 4 hold the chain of turn 1 whole, up to generation 4:
	// what the policy keeps is generations 3 and 4. Each machine of the set
	// counts, and the shares of the generations before go at all three. Server 1
	// is not counted under this policy either: its sentinel reported a
	// compromise in turn 0.
	r.receives(3, 1, 2)
	r.receives(4, 1, 2)
	r.startedAgain(2)
	boards := map[int]*Board{}
	for n, m := range set {
		place := uint32(0)
		if m == in2 {
			place = 2
		}
		boards[n+1] = rr.machineBoard(m, place)
		m.keeper = rr.countingTurnKeeperOf(m, 1, 2, place, boards[n+1])
		m.machine().Changed()
	}
	r.asksAll(boards)
	tendSet()
	for _, m := range set {
		for _, re := range []statement.Redealing{r1, r2} {
			if m == in2 && re.ID() == r1.ID() {
				continue // it is no member of the first
			}
			for _, g := range []sentinel.SealRecord{gen0, gen1} {
				if rr.x.holds(m, re, g.KeyID) {
					t.Errorf("%s holds its share of generation %d that the re-dealing %.12s made, and two places hold generation 4 whole", m.c.kid, g.Generation, re.ID())
				}
			}
		}
		if rr.x.holds(m, r2, gen2.KeyID) || !rr.x.holds(m, r2, gen3.KeyID) {
			t.Errorf("%s: of what the second re-dealing made it holds generation 2's %v and generation 3's %v; the policy keeps generations 3 and 4", m.c.kid, rr.x.holds(m, r2, gen2.KeyID), rr.x.holds(m, r2, gen3.KeyID))
		}
		held, err := m.machine().Held()
		must(t, err)
		if !slices.Equal(held, []string{gen3.KeyID, gen4.KeyID}) {
			t.Errorf("%s holds %v after the count, want generations 3 and 4 alone", m.c.kid, held)
		}
	}
}
