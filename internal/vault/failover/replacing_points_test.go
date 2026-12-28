// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// machinesOf are the machines of the n-th replacement of a set of three, in
// the order of their rounds.
var machinesOf = [][]string{
	1: {"custodian one", "custodian two", "the machine that comes in"},
	2: {"custodian two", "the machine that came in by the first", "the machine that comes in"},
}

// point is a point of failure of a machine in a replacement: the n-th
// replacement of a set of three, the machine that fails, the single rounds
// of the replacement taken before it fails, and how it fails — it is
// started again from what it keeps, or it is cut off, reaching nobody and
// reached by nobody, for two rounds of each of the others, and comes back.
type point struct {
	n       int
	victim  int
	after   int
	restart bool
}

func (p point) String() string {
	how := "is cut off for two rounds of the others"
	if p.restart {
		how = "is started again"
	}
	return fmt.Sprintf("replacement %d: %s %s after %d rounds", p.n, machinesOf[p.n][p.victim], how, p.after)
}

// pointed is the n-th replacement of a set of three, in a rig of its own:
// its machines, in the order of machinesOf, and the places they take. Of
// generation 0 it keeps the key, the sharing the replacement deals anew,
// and the share of the machine lost.
type pointed struct {
	x      *replacingRig
	n      int
	r      statement.Redealing
	ms     []*replacer
	places []uint32
	gen0   sentinel.SealRecord
	key    []byte
	before keyshare.Commitments
	lost   keyshare.Share
}

// newPointed is the n-th replacement of a set of three, about to begin. The
// first is of custodian three, lost, by the first machine of the reserve,
// from the policy's own set. The second, once the first is done, is of
// custodian one, lost, by the second machine of the reserve, from the set
// the first left: a set the machine that comes in is not shown by the
// policy, and asks how it came to be (Replacements.Learn).
//
// The sentinel goes on all along, as a primary's does, and says its word
// every 100 ms: each heartbeat is written and synced, and at the 20 ms of
// the other tests its heartbeats were most of what a rig of the sweep
// waited on the disk for. How often it says its word is no rule of a
// replacement; what of it a replacement waits for, the sweep waits for
// (run).
func newPointed(t *testing.T, n int) *pointed {
	t.Helper()
	x := newReplacingRig(t, 2)
	x.beat = 100 * time.Millisecond
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	p := &pointed{x: x, n: 1, gen0: gen0, ms: []*replacer{one, two, three}}
	p.hold(t, 2)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	p.r, p.ms, p.places = r, []*replacer{one, two, x.wire(x.reserve[0], 3, nil)}, []uint32{0, 0, 3}
	if n == 1 {
		return p
	}
	x.replaced(r, p.ms, gen0.KeyID)
	p.hold(t, 0)
	delete(x.carrier, one.named.Endpoint)
	r2, err := x.pol.Replacement(r.To, 1, 2)
	must(t, err)
	p.n, p.r, p.ms, p.places = 2, r2, []*replacer{two, p.ms[2], x.wire(x.reserve[1], 1, nil)}, []uint32{0, 3, 1}
	return p
}

// wordsHeard waits for a heartbeat of the sentinel's that names, of each
// keeper's custodian, the word it gives now or a later one.
func (x *replacingRig) wordsHeard(ks ...*Keeper) {
	x.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		h, _, err := sentinel.ReadHeartbeat(x.outbox, x.sentinelKey.Public())
		if err != nil || h.Custody == nil {
			continue
		}
		named := 0
		for _, k := range ks {
			w := wordOf(x.t, k.Word())
			if slices.ContainsFunc(h.Custody.Holders, func(holder sentinel.Holder) bool {
				return holder.Index == k.Index() && holder.Custodian == string(k.me.SigningKeyID) && holder.Word >= w.Seq
			}) {
				named++
			}
		}
		if named == len(ks) {
			return
		}
	}
	x.t.Fatal("no heartbeat of the sentinel's names the words the custodians give")
}

// hold keeps, of generation 0 as the machines of the set in force hold it,
// the sharing, the key the shares of all but the machine about to be lost
// give — the key the set before gave, when there was one —, and the share
// of that machine.
func (p *pointed) hold(t *testing.T, lost int) {
	t.Helper()
	var others []keyshare.Share
	for i, m := range p.ms {
		s, cm, err := m.keeper.Share(p.gen0.KeyID)
		must(t, err)
		if p.before = cm; i == lost {
			p.lost = s
		} else {
			others = append(others, s)
		}
	}
	key, err := keyshare.Combine(others, p.before)
	must(t, err)
	if p.key != nil && !bytes.Equal(key, p.key) {
		t.Fatal("the shares of the set the first replacement left give another key than the policy's custodians gave")
	}
	p.key = key
}

// done says whether the replacement stands for all three, with generation
// 0 in force.
func (p *pointed) done() bool {
	for _, m := range p.ms {
		if !p.x.stands(m, p.r, p.gen0.KeyID) {
			return false
		}
	}
	return true
}

// run takes the rounds of the replacement one machine at a time, in the
// order of machinesOf, and the machine of the point, when there is one,
// fails after the rounds it names. It goes on until the replacement stands
// for all three with generation 0 in force and the failure is over, and
// then two rounds of each more, so that every record of it has reached
// every member. Of the first replacement, the custodians that stay then
// destroy the key of the envelope of the share the sentinel dealt them
// once the sentinel's heartbeat names the word each gives now — a custodian
// started again gives a word of its own — (Keeper.replaced): run waits for
// that heartbeat, and has each keeper take it in. It returns the single
// rounds it took.
func (p *pointed) run(t *testing.T, at *point) int {
	t.Helper()
	rounds := p.rounds(t, at)
	if p.n == 1 {
		stay := []*Keeper{p.ms[0].keeper, p.ms[1].keeper}
		p.x.wordsHeard(stay...)
		tend(t, stay...)
	}
	return rounds
}

// rounds are the rounds of run.
func (p *pointed) rounds(t *testing.T, at *point) int {
	t.Helper()
	over := at == nil // the failure is over, or none is to come
	cut := 0          // the rounds of the others still to come while the machine of the point is cut off
	tail := -1        // the rounds still to come once it stands and the failure is over
	for step := 0; ; step++ {
		if step == 300 {
			t.Fatalf("the replacement did not come to stand in %d single rounds", step)
		}
		if at != nil && step == at.after {
			victim := p.ms[at.victim]
			if at.restart {
				p.ms[at.victim] = p.x.wire(victim.c, p.places[at.victim], victim)
				over = true
			} else {
				delete(p.x.carrier, victim.named.Endpoint)
				victim.out = hands{}
				cut = 2 * (len(p.ms) - 1)
			}
		}
		if tail < 0 && over && p.done() {
			tail = 2 * len(p.ms)
		}
		if tail == 0 {
			return step
		}
		i := step % len(p.ms)
		p.x.round(p.ms[i], p.r)
		if tail > 0 {
			tail--
		}
		if cut > 0 && i != at.victim {
			if cut--; cut == 0 {
				victim := p.ms[at.victim]
				victim.out = nil
				p.x.carrier[victim.named.Endpoint] = victim.rs
				over = true
			}
		}
	}
}

// check holds what the replacement came to. Each of the three holds
// generation 0 in one new sharing, says its word of its place, and has
// recorded no fault; any two of the new shares give the key, and the share
// of the machine lost goes with none. Each keeps the share of this
// re-dealing and of no other; and, of the first replacement, the
// custodians that stay have destroyed the key of the envelope of the share
// the sentinel dealt them, on a record that names it. The lineage each
// gives holds to the policy and ends in the new set, on the records of all
// three that it stands; it shows the new sharing by the certificate each
// gives; and each keeper has read the new set, by this re-dealing, as the
// last of its lineage. The machine that came in takes the place it was to
// take, and knows of this re-dealing alone.
func (p *pointed) check(t *testing.T) {
	t.Helper()
	x, r, gen0 := p.x, p.r, p.gen0
	sharing := ""
	shares := make([]keyshare.Share, len(p.ms))
	var cm keyshare.Commitments
	for i, m := range p.ms {
		w := wordOf(t, m.keeper.Word())
		if !equalGenerations(heldGenerations(w), 0) || len(w.Faults) != 0 || w.Index != m.keeper.Index() || kindsOf(m.c)[audit_event.KindCustodyFault] != 0 {
			t.Fatalf("%s holds %v, its word names the faults %+v and the place %d, its log records %d", m.c.kid, heldGenerations(w), w.Faults, w.Index, kindsOf(m.c)[audit_event.KindCustodyFault])
		}
		if s := w.Held[0].Sharing; s == p.before.ID() || s == gen0.Custody.Commitments.ID() || (sharing != "" && s != sharing) {
			t.Fatalf("%s names the sharing %.12s of generation 0; the one replaced is %.12s, the sentinel's %.12s, the member's before it %.12s", m.c.kid, s, p.before.ID(), gen0.Custody.Commitments.ID(), sharing)
		}
		sharing = w.Held[0].Sharing
		var err error
		shares[i], cm, err = m.keeper.Share(gen0.KeyID)
		must(t, err)
		if cm.ID() != sharing {
			t.Fatalf("%s gives a share of the sharing %.12s", m.c.kid, cm.ID())
		}
		kept, err := KeptShares(m.store).Kept()
		must(t, err)
		if len(kept) != 1 || kept[0].Redealing != r.ID() {
			t.Fatalf("%s keeps the shares of re-dealings %+v", m.c.kid, kept)
		}
	}
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		key, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, cm)
		must(t, err)
		if !bytes.Equal(key, p.key) {
			t.Fatalf("the new shares of %s and %s give another key than the set before gave", p.ms[pair[0]].c.kid, p.ms[pair[1]].c.kid)
		}
	}
	if _, err := keyshare.Combine([]keyshare.Share{shares[0], p.lost}, cm); err == nil {
		t.Fatal("the share of the machine lost goes with a new one")
	}
	if p.n == 1 {
		for i, m := range p.ms[:2] {
			d := destructions(t, m.c)
			tag := gen0.Custody.Custodians[i].EscrowKey
			if key, ok := x.store(m.c).Lookup(tag); !ok || key.Held() || len(d) == 0 || len(d[len(d)-1].Replaced) == 0 || d[len(d)-1].Replaced[0].Redealing != r.ID() {
				t.Fatalf("%s: the key of the envelope of the share the sentinel dealt it is held still, or was destroyed on another ground: %+v", m.c.kid, d)
			}
		}
	}
	named := x.pol.Named(x.machines)
	for _, m := range p.ms {
		l, set := x.lineage(m)
		if len(l.Steps) != p.n || !slices.Equal(set, r.To) || len(l.Steps[p.n-1].Stands) != 3 {
			t.Fatalf("the lineage %s gives: %d re-dealings, the last on %d records that it stands, the set %+v", m.c.kid, len(l.Steps), len(l.Steps[len(l.Steps)-1].Stands), set)
		}
		// Its keeper has read the set the replacement left, by the
		// replacement, as the last of its lineage.
		sets, by := m.keeper.Lineage()
		if len(by) == 0 || by[len(by)-1] != r.ID() || !slices.Equal(sets[len(sets)-1], r.To) {
			t.Fatalf("%s's keeper reads the sets %+v, by the re-dealings %v", m.c.kid, sets, by)
		}
		member, err := m.rs.c.member(r, nil)
		must(t, err)
		certificate, err := member.Certificate(gen0.KeyID)
		must(t, err)
		given, err := named.Sharing(l, p.n, certificate, gen0.KeyID, p.before)
		must(t, err)
		if given.ID() != sharing {
			t.Fatalf("the certificate %s gives is of the sharing %.12s", m.c.kid, given.ID())
		}
	}
	in := p.ms[2]
	if in.keeper.Index() != p.places[2] {
		t.Fatalf("the machine that came in takes the place %d", in.keeper.Index())
	}
	if known := in.rs.Known(); len(known) != 1 || known[0].ID() != r.ID() {
		t.Fatalf("the re-dealings the machine that came in knows of: %+v", known)
	}
}

// Every point of failure of a machine of three, in a replacement (the
// plan's step 11): the first of a set of three, from the policy's own set,
// and the second, from the set the first left, whose machine that comes in
// asks how that set came to be. The machines carry it out each by its own
// rounds, taken one machine at a time. At every point of it — before the
// first round, and after each until the last as it goes with no failure —
// one of the three fails: it is started again from what it keeps (its
// store of re-dealings, its audit log, its keys), or it is cut off for two
// rounds of each of the others and comes back. Whatever the replacement,
// the machine, the point and the failure, the replacement comes to stand
// for all three as it does with no failure (check).
func TestReplacing_EveryPointOfFailureOfAMachineOfThree(t *testing.T) {
	for n := 1; n <= 2; n++ {
		p := newPointed(t, n)
		rounds := p.run(t, nil)
		p.check(t)
		for victim := range machinesOf[n] {
			for after := range rounds {
				// Under the race detector, which finds in the goroutines of a
				// round what any one point shows, the point halfway, for each
				// machine and each failure.
				if raceDetector && after != rounds/2 {
					continue
				}
				for _, restart := range []bool{true, false} {
					at := point{n: n, victim: victim, after: after, restart: restart}
					t.Run(at.String(), func(t *testing.T) {
						t.Parallel()
						p := newPointed(t, at.n)
						p.run(t, &at)
						p.check(t)
					})
				}
			}
		}
	}
}
