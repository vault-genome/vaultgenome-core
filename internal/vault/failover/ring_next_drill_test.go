// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// signsNext has the operator sign the next policy of the ring, which takes it
// up in turn on fleet server server; edit, when given, changes it before it is
// signed. A machine of the drill is under it from its next start: a custodian
// from the next keeper and executor made for it (keepersOf, watching), a fleet
// server from startedUnder.
func (r *ring) signsNext(turn uint64, server uint32, edit func(*Policy)) {
	r.t.Helper()
	next := goingOn(r.pol, turn, server)
	r.resign(func(p *Policy) {
		*p = next
		if edit != nil {
			edit(p)
		}
	})
	var err error
	r.verifiers, err = r.pol.CustodianVerifiers(simulatedAnchor)
	must(r.t, err)
	r.carriers = nil
}

// startedUnder starts fleet server server's daemon again under the policy in
// force, shown the turn the ring is in; one that was lost is there again.
func (r *ring) startedUnder(server uint32, turn uint64, primary uint32) {
	r.t.Helper()
	r.cuts(server)
	r.sites[server-1].view.Store(&shownTurn{turn: turn, primary: primary})
	r.startedAgain(server)
}

// goesOver starts the daemon of the ring's primary again under the policy in
// force, and waits until its hand runs the turn's sentinel under the words of
// the keepers given and the model, started again, has its new weights sealed:
// the last generation of the turn, which it returns.
func (r *ring) goesOver(server uint32, turn uint64, ks map[int]*Keeper) sentinel.SealRecord {
	r.t.Helper()
	trained, gone := r.marks(server, "trained"), r.handRun(server, turn, nil)
	r.startedUnder(server, turn, server)
	r.handRun(server, turn, gone)
	r.beatsAt(server, turn, r.clock.Now())
	r.keepsUp(server, turn, ks)
	r.marked(server, "trained", trained+1)
	return r.settled(server, turn)
}

// keepersOf are the keepers of the custodians given of the chain of a turn on
// a fleet server, made under the policy in force, each tended on what its copy
// holds; the sentinel of that turn is given their words.
func (r *ring) keepersOf(turn uint64, server uint32, custodians ...int) map[int]*Keeper {
	r.t.Helper()
	r.carry()
	words, ks := &keeperWords{keepers: map[string]*Keeper{}}, map[int]*Keeper{}
	for _, i := range custodians {
		ks[i] = r.turnKeeper(i, turn, server)
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, ks[i])
		tend(r.t, ks[i])
	}
	r.givesWords(turn, words)
	return ks
}

// The ring goes round under policy after policy (ADR 0044, decision 2): the
// operator signs the next one while it runs, before each move, and the ring
// goes on under it in the turn it is in. Nothing the primary sealed is dealt or
// copied anew for that. So a primary lost as the policy changes loses nothing:
// what its sentinel sealed under the policy before is what the custodians,
// started under the next one, release and the fleet goes on from — also when
// that server's own daemon was never started under it. A primary that goes over
// seals on in its chain, and that is moved. A custodian that was away for a
// whole policy, and the move under it, comes back under the next one, takes its
// shares of the turn it finds the ring in, and moves it with the others. And a
// server the ring left, started again, is one it comes back to: its sentinel's
// key again, in a turn of a number no policy used before.
func TestRingDrill_TheRingGoesRoundUnderPolicyAfterPolicy(t *testing.T) {
	r, _ := handsAtWork(t)
	timeout := time.Duration(r.pol.Triggers.HeartbeatTimeoutSeconds) * time.Second
	chain := r.chainOf(1, 0)
	on, turn, last := uint32(1), uint64(0), chain[len(chain)-1]
	first := r.pol
	for _, step := range []struct {
		to       uint32
		goesOver bool  // the primary goes over to the next policy, and seals under it, before it is lost
		here     []int // the custodians started under the policy
		move     []int // those of them that make the move; the others follow
	}{
		{to: 2, here: []int{1, 3}, move: []int{1, 3}},
		{to: 3, goesOver: true, here: []int{1, 2, 3}, move: []int{2, 3}},
		{to: 1, here: []int{1, 2, 3}, move: []int{1, 2, 3}},
	} {
		before := r.pol
		r.signsNext(turn, on, nil)
		if r.pol.Serial != before.Serial+1 || r.pol.RingFrom() != turn || r.pol.RingBegan() != first.RingBegan() {
			t.Fatalf("policy serial %d after %d takes the ring that began under %+v up in turn %d; the ring is in turn %d", r.pol.Serial, before.Serial, r.pol.RingBegan(), r.pol.RingFrom(), turn)
		}
		for s := uint32(1); s <= 3; s++ {
			if s != on {
				r.startedUnder(s, turn, on)
			}
		}
		took := map[int]int{}
		for _, i := range step.here {
			took[i] = kindsOf(r.custodians[i-1])[audit_event.KindKeyShareHeld]
		}
		ks := r.keepersOf(turn, on, step.here...)
		for _, i := range step.here {
			held := heldOn(t, r.custodians[i-1])
			h := held[len(held)-1]
			if h.Generation != last.Generation || h.Sentinel != last.Sentinel || h.Turn == nil || *h.Turn != turn {
				t.Fatalf("policy serial %d, turn %d: custodian %d holds %+v; the last generation sealed is %d", r.pol.Serial, turn, i, h, last.Generation)
			}
			// What it held under the policy before it holds under this one: it
			// takes nothing again. One that was away takes what it lacks.
			if h.PolicySerial == before.Serial && len(held) != took[i] {
				t.Fatalf("policy serial %d, turn %d: custodian %d took %d shares it held", r.pol.Serial, turn, i, len(held)-took[i])
			}
		}
		if step.goesOver {
			sealed := len(r.chainOf(on, turn))
			last = r.goesOver(on, turn, ks)
			chain := r.chainOf(on, turn)
			if len(chain) <= sealed || last.Generation != uint64(chain[sealed].Generation)+uint64(len(chain)-sealed)-1 || chain[sealed].ParentBundleSHA256 != chain[sealed-1].BundleSHA256 {
				t.Fatalf("policy serial %d, turn %d: the primary went over, and its chain of %d is one of %d", r.pol.Serial, turn, sealed, len(chain))
			}
			if last.Custody.PolicySerial != r.pol.Serial {
				t.Fatalf("policy serial %d, turn %d: the last generation is sealed under serial %d", r.pol.Serial, turn, last.Custody.PolicySerial)
			}
			r.tendAll(ks)
		} else if last.Custody.PolicySerial != before.Serial {
			t.Fatalf("policy serial %d, turn %d: the last generation is sealed under serial %d", r.pol.Serial, turn, last.Custody.PolicySerial)
		}

		r.lost(on)
		done := make(chan executorRun, len(step.move))
		for _, i := range step.move {
			r.watching(i, "state=watching", done)
		}
		r.goes.Store(step.to)
		r.receives(step.to, turn, on)
		r.pass(timeout)
		runs := r.restoredBy(done, len(step.move), last)
		began, next := r.goesOn(step.to, turn, step.move...)
		r.moveDone(runs, last, began)

		for _, i := range step.here {
			c := r.custodians[i-1]
			if slices.Contains(step.move, i) {
				released, err := kms.AuthorizedReleases(c.audit.Events())
				must(t, err)
				if at := released[0].Ring; at == nil || at.PolicySerial != r.pol.Serial || hex.EncodeToString(at.PolicySHA256) != hex.EncodeToString(r.pol.Digest()) || at.Turn != turn {
					t.Fatalf("policy serial %d, turn %d: custodian %d's record of its release names %+v", r.pol.Serial, turn, i, at)
				}
			} else {
				ex, err := New(r.executorConfig(i))
				must(t, err)
				if rep, ok, err := ex.FollowIfCarriedOut(); err != nil || !ok || rep.Status != StatusFollowed {
					t.Fatalf("policy serial %d, turn %d: custodian %d does not follow the move: %+v, %v, %v", r.pol.Serial, turn, i, rep, ok, err)
				}
				next[i] = r.turnKeeper(i, turn+1, step.to)
			}
			pr, err := ReadProgress(r.pol, c.audit.Events())
			must(t, err)
			if at := pr.Ring; at.Turn != turn+1 || at.Since != turn || at.Primary != step.to || len(at.Moves) != 1 || at.Moves[0].Turn != turn || at.Moves[0].From != on || pr.Open != nil || pr.Bound != nil {
				t.Fatalf("policy serial %d, turn %d: custodian %d's log after the move: %+v, open %+v, bound %+v", r.pol.Serial, turn, i, at, pr.Open, pr.Bound)
			}
			next[i].Changed()
			tend(t, next[i])
		}
		on, turn = step.to, turn+1
		last = r.settled(on, turn)
		r.carry()
		for _, k := range next {
			k.Changed()
			tend(t, k)
		}
	}
	if on != 1 || turn != 3 || last.Sentinel != r.servers[0].id() {
		t.Fatalf("the ring ended in turn %d on fleet server %d, its last generation sealed by %s", turn, on, last.Sentinel)
	}
}

// The operator takes the time it takes: the machines go over to the next
// policy one after another, and the primary's server stands under the policy
// before for longer than its sentinel may be silent. Those that went over keep
// it in sight all the while (ADR 0044, decision 2). A custodian takes every
// heartbeat its sentinel says, and raises no alarm; a server that stands by
// takes whole what it seals. They ask the primary's server itself: every other
// machine that holds a copy is under the policy before.
func TestRingDrill_APrimaryUnderThePolicyBeforeIsHeard(t *testing.T) {
	r, ks := handsAtWork(t)
	timeout := time.Duration(r.pol.Triggers.HeartbeatTimeoutSeconds) * time.Second
	r.carry()
	carriers := r.carriers
	r.signsNext(0, 1, nil)
	r.startedUnder(2, 0, 1)
	// Custodian 1 and fleet server 2 went over; the rest carry on under the
	// policy before, and custodians 2 and 3 keep the primary at work.
	delete(carriers, "custodian-1")
	delete(carriers, "server-2")
	r.carriers = carriers
	atWork := keptSentinel{1, 0, map[int]*Keeper{2: ks[2], 3: ks[3]}}
	done := make(chan executorRun, 1)
	r.watching(1, "state=watching", done)
	r.passKept(timeout+timeout/2, atWork)
	writeModel(t, r.modelOf(1), "weights trained while the policy changes", 1.5, -2)
	last := r.settled(1, 0)
	r.passKept(timeout+timeout/2, atWork)

	outbox := r.outboxOf(1, 0)
	if h, _, err := sentinel.ReadHeartbeat(outbox, r.servers[0].key.Public()); err != nil || h.Halt != nil || h.Custody.PolicySerial == r.pol.Serial {
		t.Fatalf("the primary's sentinel, under the policy before serial %d: %+v, %v", r.pol.Serial, h, err)
	}
	for _, holder := range []string{"custodian-1", "server-2"} {
		h, _, err := sentinel.ReadHeartbeat(r.copyOf(holder, 1, 0), r.servers[0].key.Public())
		if err != nil || r.clock.Now().Sub(h.At) > timeout/2 || h.Last == nil || h.Last.Generation != last.Generation {
			t.Fatalf("%s, under policy serial %d, holds the primary's heartbeat %+v, %v; it is %s, and the last generation sealed is %d", holder, r.pol.Serial, h, err, r.clock.Now(), last.Generation)
		}
	}
	sameFiles(t, r.copyOf("custodian-1", 1, 0), outbox, sentinel.RecordName(last.Generation), sentinel.SharesName(last.Generation))
	sameFiles(t, r.copyOf("server-2", 1, 0), outbox, sentinel.RecordName(last.Generation), sentinel.SharesName(last.Generation), last.Bundle)
	select {
	case d := <-done:
		t.Fatalf("custodian 1's watch of a primary at work ended: %+v, %v", d.rep, d.err)
	default:
	}
	if n := kindsOf(r.custodians[0])[audit_event.KindFailoverDecided]; n != 0 || strings.Contains(r.custodians[0].log.String(), "failover triggered") {
		t.Fatalf("custodian 1 raised an alarm over a primary at work under the policy before: %d decisions; its log:\n%s", n, r.custodians[0].log.String())
	}
}
