// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The ring's drills (ADR 0045) on the rig with the hands: every fleet
// server runs as acp-bootstrap runs it. The operator stops the ring, lifts
// the stop, and loses the primary under it; a primary is cut off from its
// custodians; and one custodian is the attacker's. What the rig does for
// them is in ring_hands_test.go.

// handsAtWork has the ring at work by the servers' hands in turn 0, on the
// product's copies: fleet server 1's hand runs the model as provisioned
// under the custodians' words of turn 0, and its sentinel has sealed what
// training wrote. It returns the custodians' keepers of turn 0.
func handsAtWork(t *testing.T) (*ring, map[int]*Keeper) {
	r := newRing(t)
	r.ownCopies, r.hands = true, true
	r.provisions(1)
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := map[int]*Keeper{}
	for i := 1; i <= 3; i++ {
		ks[i] = r.turnKeeper(i, 0, 1)
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, ks[i])
	}
	r.tendAll(ks)
	r.givesWords(0, words)
	r.handRun(1, 0, nil)
	r.heard(1, 0, ks)
	r.marked(1, "trained", 1)
	r.settled(1, 0)
	r.tendAll(ks)
	r.wordsTaken(1, 0, ks)
	return r, ks
}

// The operator's stop halts the ring on the servers' hands, and its lift
// lets it go on where it stood (ADR 0045, decisions 3 and 4). Under a list
// that stops everything, the primary's sentinel seals the model as it is
// — once — and seals nothing more, whatever is written, says in its
// heartbeats that it is halted under the list's serial, and the hand stops
// the answering; the server says it is halted, and under which stop. No
// custodian decides anything. Under a later list that stops nothing, the
// same sentinel goes on — the same server, the same turn, the same outbox
// —, its next generation after the one sealed at the stop, and the hand
// starts training and answering again.
func TestRingDrill_TheStopHaltsTheRingAndItsLiftGoesOnInTheTurn(t *testing.T) {
	r, ks := handsAtWork(t)
	ctx := context.Background()
	answers, trained := r.marks(1, "answers"), r.marks(1, "trained")
	run := r.handRun(1, 0, nil)

	// The model changes, and the operator stops everything: the sentinel
	// halts, the hand stops the answering, and the state is sealed as it is
	// — once.
	writeModel(t, r.modelOf(1), "weights trained up to the stop", 1.5, -2)
	r.stops(ks, revocation.List{Serial: 2, StopAll: true, Reason: "the drill's stop"})
	halt := r.haltedBy(1, 0, sentinel.HaltOperator, 2)
	r.marked(1, "stopped", 1)
	r.haltSealed(1, 0, halt)
	stopped := r.settled(1, 0)
	chain := r.chainOf(1, 0)
	sealed := 0
	for _, g := range chain {
		if g.PayloadSHA256 == stopped.PayloadSHA256 {
			sealed++
		}
	}
	if sealed != 1 {
		t.Fatalf("the state at the stop is sealed %d times: %+v", sealed, stopped)
	}
	// The server says it is halted, under the stop. Whatever is written
	// while the stop stands, the sentinel seals nothing more, and no
	// custodian decides.
	got, err := r.serverAsks(2).Of(ctx, 1)
	must(t, err)
	if got.Statement.Role != sentinel.RoleHalted || got.Statement.StopSerial == nil || *got.Statement.StopSerial != 2 {
		t.Fatalf("fleet server 1 under the stop says %q, under stop %v", got.Statement.Role, got.Statement.StopSerial)
	}
	writeModel(t, r.modelOf(1), "weights written under the stop", 1.5, -2)
	for range 5 {
		time.Sleep(50 * time.Millisecond)
		r.tendAll(ks)
	}
	if now := r.chainOf(1, 0); len(now) != len(chain) {
		t.Fatalf("under the stop the sentinel sealed %d generations more", len(now)-len(chain))
	}
	r.decidedNothing(0, 1)

	// The lift: the same sentinel goes on in the turn, its next generation
	// after the stop's; the hand starts the model again, and what training
	// leaves is sealed.
	r.stops(ks, revocation.List{Serial: 3, Reason: "the drill's lift"})
	after := r.sealed(1, 0, stopped.Generation+1)
	if after.ParentBundleSHA256 != stopped.BundleSHA256 || after.Sentinel != stopped.Sentinel {
		t.Fatalf("after the lift the sentinel sealed %+v; the stop's generation %+v", after, stopped)
	}
	r.marked(1, "answers", answers+1)
	r.marked(1, "trained", trained+1)
	r.settled(1, 0)
	h, _, err := sentinel.ReadHeartbeat(r.outboxOf(1, 0), r.servers[0].key.Public())
	must(t, err)
	if h.Status != sentinel.StatusWatching || h.Halt != nil || h.StopSerial != 3 {
		t.Fatalf("after the lift the sentinel's heartbeat: %+v", h)
	}
	if again := r.handRun(1, 0, nil); again != run {
		t.Fatal("the hand made another sentinel of turn 0 for the lift")
	}
	role, turn, words := r.sites[0].fleet.Role()
	if role != sentinel.RolePrimary || turn != 0 || len(words) < r.pol.Custody.Threshold {
		t.Fatalf("after the lift fleet server 1 says %q of turn %d, with %d words", role, turn, len(words))
	}
	r.decidedNothing(0, 1)
}

// The stop before the alarm (ADR 0045, decisions 3 and 7): under a list
// that stops everything the primary seals and stands, and then its machine
// is lost. Its custodians count the silence of a sentinel halted under the
// stop as they count a working one's: once the policy's timeout has
// passed, each sees the trigger and, under the stop, records it as not
// acted on with the stop's serial — nothing is decided, nothing released.
// After the lift the trigger stands, and is decided anew: the genome the
// sentinel sealed at the stop moves to the server the custodians choose,
// whose hand goes on from it in the turn after.
func TestRingDrill_APrimaryLostUnderTheStopIsMovedAfterTheLift(t *testing.T) {
	r, ks := handsAtWork(t)
	timeout := time.Duration(r.pol.Triggers.HeartbeatTimeoutSeconds) * time.Second
	writeModel(t, r.modelOf(1), "weights trained up to the stop", 1.5, -2)
	r.stops(ks, revocation.List{Serial: 4, StopAll: true, Reason: "the drill's stop before the alarm"})
	r.haltSealed(1, 0, r.haltedBy(1, 0, sentinel.HaltOperator, 4))
	stopped := r.settled(1, 0)
	r.tendAll(ks)

	// The primary's machine is lost under the stop: nothing more its
	// sentinel writes reaches anyone, and its daemon, its hand and its
	// sentinel are gone. Each custodian in turn watches it until the
	// policy's timeout has passed.
	r.lost(1)
	const speaks = "the primary's sentinel is halted under the operator's stop list serial 4: it speaks on, and its silence is counted"
	under := make(chan executorRun, 3)
	for i := 1; i <= 3; i++ {
		r.watching(i, speaks, under)
		r.pass(timeout)
		d := r.ended(under)
		if d.rep.Status != StatusDeclined || d.rep.Decision == nil || !strings.Contains(d.rep.Decision.Reason, "the operator's stop list serial 4 is in force") {
			t.Fatalf("custodian %d's watch of a primary lost under the stop: %+v", i, d.rep.Decision)
		}
		if n := kindsOf(r.custodians[i-1])[audit_event.KindFailoverDecided]; n != 1 {
			t.Fatalf("custodian %d recorded %d triggers", i, n)
		}
	}
	r.decidedNothing(0, 1)

	// The lift: the trigger stands, and the custodians decide it anew. The
	// genome sealed at the stop goes to fleet server 2, which goes on from
	// it in turn 1; and the move is done.
	r.stops(ks, revocation.List{Serial: 5, Reason: "the drill's lift"})
	r.goes.Store(2)
	r.receives(2, 0, 1)
	done := make(chan executorRun, 2)
	for _, i := range []int{1, 3} {
		r.watching(i, speaks, done)
	}
	r.pass(timeout)
	runs := r.restoredBy(done, 2, stopped)
	first, _ := r.goesOn(2, 0, 1, 3)
	r.moveDone(runs, stopped, first)
}

// A primary cut off from its custodians halts before they move (ADR 0045,
// decision 5). Once the lease has passed since the heartbeat its newest
// words answer, it holds no word that counts: its sentinel seals the state,
// says it is stopped because its custodians are not heard, and the hand
// stops the model — while every custodian still waits out the silence the
// policy names. When that has passed, each custodian decides, and the
// genome they hold goes to fleet server 2, which goes on in the turn after.
// Heard again, the server the ring left takes the custodians' words of
// that turn: the ring moved on, and it stands by.
func TestRingDrill_APrimaryCutOffFromItsCustodiansHaltsBeforeTheyMove(t *testing.T) {
	r, ks := handsAtWork(t)
	lease := r.pol.Fleet.Rule.Lease()
	timeout := time.Duration(r.pol.Triggers.HeartbeatTimeoutSeconds) * time.Second
	if lease+time.Second >= timeout {
		t.Fatalf("the drill's policy leaves no room: lease %s, timeout %s", lease, timeout)
	}
	h, _, err := sentinel.ReadHeartbeat(r.outboxOf(1, 0), r.servers[0].key.Public())
	must(t, err)
	held := h.StopSerial
	chain := r.chainOf(1, 0)
	last := chain[len(chain)-1]
	r.tendAll(ks)

	// Every custodian watches the primary, as its host does.
	done := make(chan executorRun, 3)
	for i := 1; i <= 3; i++ {
		r.watching(i, "state=watching", done)
	}

	// The cut: nothing fleet server 1's sentinel writes reaches a custodian,
	// and no custodian's word reaches it.
	r.cuts(1, 1, 2, 3)
	r.givesWords(0, &keeperWords{keepers: map[string]*Keeper{}})
	stopped := r.marks(1, "stopped")

	// The lease passes, by the sentinel's clock and the custodians' alike:
	// the sentinel halts, its custodians not heard, and the model stops. No
	// custodian has acted: its silence is not yet the policy's.
	r.pass(lease + time.Second)
	r.haltedBy(1, 0, sentinel.HaltNotHeard, held)
	r.marked(1, "stopped", stopped+1)
	select {
	case d := <-done:
		t.Fatalf("custodian %d acted before the silence the policy names: %+v (%v)", d.i, d.rep, d.err)
	default:
	}
	r.decidedNothing(0, 1)

	// The silence passes the policy's timeout: every custodian decides, and
	// the genome it holds goes to fleet server 2, which goes on from it in
	// turn 1; and the move is done.
	r.goes.Store(2)
	r.receives(2, 0, 1)
	r.pass(timeout - lease)
	runs := r.restoredBy(done, 3, last)
	first, next := r.goesOn(2, 0, 1, 2, 3)
	r.moveDone(runs, last, first)

	// Heard again, fleet server 1's sentinel takes the custodians' words —
	// of turn 1 now, to fleet server 2: the ring moved on, and the server
	// stands by.
	words := &keeperWords{keepers: map[string]*Keeper{}}
	for i, k := range next {
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, k)
	}
	r.cuts(1)
	r.givesWords(0, words)
	r.standsBy(1)
	h, _, err = sentinel.ReadHeartbeat(r.outboxOf(1, 0), r.servers[0].key.Public())
	must(t, err)
	if h.Halt == nil || h.Halt.Reason != sentinel.HaltTurnMoved || h.Halt.Turn == nil || *h.Halt.Turn != 1 || h.Halt.Server != 2 {
		t.Fatalf("fleet server 1's sentinel, heard again, says %+v", h.Halt)
	}
}

// A primary whose disk hangs halts before the custodians move, as one cut
// off from them does (ADR 0045, decision 5): its sentinel's run waits for
// the disk and writes nothing, and the lease runs out by the clock. The
// server says it is halted, and the hand stops the model, while every
// custodian still waits out the silence the policy names. When the disk
// answers within it, the custodians hear the sentinel again, and the server
// goes on in its turn: nothing moved. When it does not, they move the
// genome to fleet server 2, and no model runs on the server they left.
func TestRingDrill_APrimaryWhoseDiskHangsHaltsBeforeTheyMove(t *testing.T) {
	for name, again := range map[string]bool{"the disk answers again": true, "it does not": false} {
		t.Run(name, func(t *testing.T) {
			r, ks := handsAtWork(t)
			lease := r.pol.Fleet.Rule.Lease()
			timeout := time.Duration(r.pol.Triggers.HeartbeatTimeoutSeconds) * time.Second
			chain := r.chainOf(1, 0)
			last := chain[len(chain)-1]
			done := make(chan executorRun, 3)
			for i := 1; i <= 3; i++ {
				r.watching(i, "state=watching", done)
			}
			stopped, answers := r.marks(1, "stopped"), r.marks(1, "answers")

			diskAnswers := r.hangs(1)
			h, _, err := sentinel.ReadHeartbeat(r.outboxOf(1, 0), r.servers[0].key.Public())
			must(t, err)
			r.pass(lease + time.Second)
			r.marked(1, "stopped", stopped+1)
			if silent := r.clock.Now().Sub(h.At); silent >= timeout {
				t.Fatalf("the model stopped %s after its sentinel's last heartbeat, and the custodians move after %s", silent, timeout)
			}
			if role, _, _ := r.sites[0].fleet.Role(); role != sentinel.RoleHalted {
				t.Fatalf("its lease ran out, and fleet server 1 says %q", role)
			}
			if now, _, err := sentinel.ReadHeartbeat(r.outboxOf(1, 0), r.servers[0].key.Public()); err != nil || now.Seq != h.Seq {
				t.Fatalf("its disk does not hang: heartbeat %d came after %d (%v)", now.Seq, h.Seq, err)
			}
			select {
			case d := <-done:
				t.Fatalf("custodian %d acted before the silence the policy names: %+v (%v)", d.i, d.rep, d.err)
			default:
			}
			r.decidedNothing(0, 1)

			if again {
				diskAnswers()
				r.haltedBy(1, 0, sentinel.HaltNotHeard, h.StopSerial)
				r.keepsUp(1, 0, ks)
				r.marked(1, "answers", answers+1)
				if role, turn, _ := r.sites[0].fleet.Role(); role != sentinel.RolePrimary || turn != 0 {
					t.Fatalf("its disk answers again: fleet server 1 says %q, of turn %d", role, turn)
				}
				r.decidedNothing(0, 1)
				return
			}
			r.goes.Store(2)
			r.receives(2, 0, 1)
			r.pass(timeout - lease)
			runs := r.restoredBy(done, 3, last)
			first, _ := r.goesOn(2, 0, 1, 2, 3)
			r.moveDone(runs, last, first)
			if n := r.marks(1, "answers"); n != answers {
				t.Fatalf("the model on fleet server 1 started again %d times", n-answers)
			}
		})
	}
}

// The bound ADR 0045 states for a ring with one custodian the attacker's
// (decision 6): a primary that one other custodian still hears holds its
// lease after the move, on that custodian's word and the attacker's, until
// the custodian or the server takes the statement of the server the ring
// moved to. Fleet server 1 is cut off from custodians one and two, which
// move the genome to fleet server 2. Custodian three still hears fleet
// server 1, and the attacker — custodian one's key and chip — gives it
// words of turn 0 by custodian one's log as it stood. Two servers are
// primaries, of turns 0 and 1, until custodian three follows the move by
// fleet server 2's statement: then the words fleet server 1 holds of turn
// 0 are the attacker's alone, and its lease ends. Shown fleet server 2's
// statement, fleet server 1 stands by.
func TestRingDrill_TheAttackersWordAndAnUninformedCustodiansKeepAPrimaryOnlyUntilTheStatementComes(t *testing.T) {
	r, ks := handsAtWork(t)
	lease := r.pol.Fleet.Rule.Lease()
	timeout := time.Duration(r.pol.Triggers.HeartbeatTimeoutSeconds) * time.Second
	endpoint := func(i int) string { return r.pol.Custody.Custodians[i-1].Endpoint }
	h, _, err := sentinel.ReadHeartbeat(r.outboxOf(1, 0), r.servers[0].key.Public())
	must(t, err)
	held := h.StopSerial
	chain := r.chainOf(1, 0)
	last := chain[len(chain)-1]
	r.tendAll(ks)

	// The attacker takes custodian one's key, chip and log, and answers
	// fleet server 1 as custodian one; custodian three answers it too.
	attacker := r.attackerOf(1, 0, 1)
	tend(t, attacker)
	hearing := map[int]*Keeper{1: attacker, 3: ks[3]}
	words0 := &keeperWords{keepers: map[string]*Keeper{}}
	words0.answer(endpoint(1), attacker)
	words0.answer(endpoint(3), ks[3])
	r.givesWords(0, words0)
	r.keepsUp(1, 0, hearing)

	// Custodians one and two watch the primary, and fleet server 1 is cut
	// off from them.
	done := make(chan executorRun, 2)
	for _, i := range []int{1, 2} {
		r.watching(i, "state=watching", done)
	}
	r.cuts(1, 1, 2)
	r.goes.Store(2)
	r.receives(2, 0, 1)

	// Their silence passes the timeout in steps the lease outlasts; at each
	// the attacker and custodian three answer fleet server 1's newest
	// heartbeat, and it holds their words. Custodians one and two move the
	// genome to fleet server 2, which goes on from it in turn 1 under their
	// words; and the move is done.
	r.passKept(timeout, keptSentinel{1, 0, hearing})
	runs := r.restoredBy(done, 2, last)
	first, next := r.goesOn(2, 0, 1, 2)
	r.moveDone(runs, last, first)

	// The bound: two primaries, fleet server 1 of turn 0 on the attacker's
	// word and custodian three's, fleet server 2 of turn 1 — through more
	// than a lease.
	r.passKept(lease+5*time.Second, keptSentinel{1, 0, hearing}, keptSentinel{2, 1, next})
	if role, turn, words := r.sites[0].fleet.Role(); role != sentinel.RolePrimary || turn != 0 || len(words) < r.pol.Custody.Threshold {
		t.Fatalf("fleet server 1 on the attacker's word and custodian three's says %q of turn %d, with %d words", role, turn, len(words))
	}
	if role, turn, _ := r.sites[1].fleet.Role(); role != sentinel.RolePrimary || turn != 1 {
		t.Fatalf("fleet server 2 says %q of turn %d", role, turn)
	}

	// Custodian three takes fleet server 2's statement and follows the move:
	// its word is of turn 1 now — to fleet server 2, with the others', and
	// to fleet server 1, which still asks it. The words fleet server 1 holds
	// of turn 0 are the attacker's alone, and one custodian in a later turn
	// does not end it — as many as give a key back do —: the lease ends,
	// and it halts, its custodians not heard.
	r.carry()
	three, err := New(r.executorConfig(3))
	must(t, err)
	rep, ok, err := three.FollowIfCarriedOut()
	must(t, err)
	if !ok || rep.Status != StatusFollowed || rep.Continued == nil || rep.Continued.Generation != first.Generation {
		t.Fatalf("custodian three follows %+v, continued %+v", rep, rep.Continued)
	}
	followed := r.turnKeeper(3, 1, 2)
	tend(t, followed)
	next[3] = followed
	words1 := &keeperWords{keepers: map[string]*Keeper{}}
	for i, k := range next {
		words1.answer(endpoint(i), k)
	}
	r.givesWords(1, words1)
	words0.answer(endpoint(3), followed)
	r.passKept(lease+5*time.Second, keptSentinel{1, 0, map[int]*Keeper{1: attacker}}, keptSentinel{2, 1, next})
	r.haltedBy(1, 0, sentinel.HaltNotHeard, held)
	if role, turn, _ := r.sites[1].fleet.Role(); role != sentinel.RolePrimary || turn != 1 {
		t.Fatalf("fleet server 2 says %q of turn %d", role, turn)
	}

	// Shown fleet server 2's statement — turn 1, under the words of as many
	// custodians as give a key back —, fleet server 1 stands by.
	r.receives(1, 1, 2)
	r.standsBy(1)
}
