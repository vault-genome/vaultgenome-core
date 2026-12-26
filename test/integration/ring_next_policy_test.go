//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

// The operator's next policy of a ring that goes round (ADR 0044, decision
// 2), on the built programs. A policy is read at a machine's start, so the
// machines go over to the next one after another, each started again; and the
// ring goes on under it from the turn it is in.

// again starts custodian i again, on what it keeps, under the policy that
// stands where it reads it.
func (r *ringRig) again(t *testing.T, i int) {
	t.Helper()
	if took, killed := r.running[i].stop(); killed {
		t.Fatalf("custodian %d did not end in %s of being asked\n%s", i, took, r.running[i].log.String())
	}
	r.startCustodian(t, i)
}

// serverAgain starts fleet server s again, as again does a custodian.
func (r *ringRig) serverAgain(t *testing.T, s uint32) {
	t.Helper()
	sv := r.server(s)
	if took, killed := sv.p.stop(); killed {
		t.Fatalf("fleet server %d did not end in %s of being asked\n%s", s, took, sv.p.log.String())
	}
	sv.start(t)
}

// anotherMachine provisions a machine of its own to stand in the place of
// fleet server i: the policies the operator signs from now on name it there.
// It is not started yet.
func (r *ringRig) anotherMachine(t *testing.T, i uint32) {
	t.Helper()
	was, s := r.server(i).entry(), r.newServer(t, i, "")
	s.listed = s.endpoint
	for n, arg := range r.issue {
		if arg == was {
			r.issue[n] = s.entry()
		}
	}
	r.servers[i-1] = s
}

// takenOut has fleet server i named no more, and a machine of its own named
// after all the others: the policies the operator signs from now on give the
// servers after i another number, and each of these machines is told its own.
// It returns the number of the machine that came in, which is not started
// yet; the others go by their numbers of before until they are started again.
func (r *ringRig) takenOut(t *testing.T, i uint32) uint32 {
	t.Helper()
	last := r.newServer(t, uint32(len(r.servers)+1), "")
	last.listed = last.endpoint
	r.servers = append(slices.Delete(r.servers, int(i-1), int(i)), last)
	for n, s := range r.servers {
		s.index = uint32(n + 1)
		s.cfg = r.reconfigured(t, s, fmt.Sprintf("fleet-%d-as-%d", s.made, s.index), func(cfg map[string]any) {
			cfg["genome"].(map[string]any)["ring"].(map[string]any)["server"] = s.index
		})
	}
	named := 0
	for n, arg := range r.issue {
		if arg == "--fleet-server" {
			r.issue[n+1] = r.servers[named].entry()
			named++
		}
	}
	return last.index
}

// tended is what a custodian's log says it did with its shares of the
// generations sealed in a turn, by their keys: under the policy of which
// serial it took each, and under that of which it destroyed what opens it.
func tended(t *testing.T, c *custodianHost, turn uint64) (took, spent map[string]uint64) {
	t.Helper()
	took, spent = map[string]uint64{}, map[string]uint64{}
	for _, e := range c.auditEvents(t) {
		var p struct {
			PolicySerial uint64   `json:"policy_serial"`
			Turn         *uint64  `json:"turn"`
			KeyID        string   `json:"key_id"`
			KeyIDs       []string `json:"key_ids"`
		}
		if e.Kind != "KEY_SHARE_HELD" && e.Kind != "KEY_SHARE_DESTROYED" {
			continue
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("%s: %s: %v\n%s", c.kid, e.Kind, err, e.Payload)
		}
		switch {
		case e.Kind == "KEY_SHARE_DESTROYED":
			for _, id := range p.KeyIDs {
				spent[id] = p.PolicySerial
			}
		case p.Turn != nil && *p.Turn == turn:
			took[p.KeyID] = p.PolicySerial
		}
	}
	return took, spent
}

// goesOnUnderTheNextPolicy is a fleet changed by a signature. The ring has
// lost its first server and is in turn 1, and every machine is started again
// under the next policy. While the ring runs, that policy names another
// machine in the lost one's place; under the operator's stop, the lost one is
// named no more, the machine that comes in is named last, and the servers that
// stay have other numbers, the ring's primary among them. The sentinel of the
// turn seals on in its outbox, in the one line of generations it has. The
// custodians hold what they held, and spend it by the count when newer
// generations are held. No custodian decides a move. Then the two servers that
// were there from the start are lost one after the other, so that the model
// comes to the machine that came in.
func (r *ringRig) goesOnUnderTheNextPolicy(t *testing.T, stopped bool) {
	t.Helper()
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	r.destroyed(t, 1)
	on := r.moved(t, 0, 1, 3*time.Minute)
	r.waitHeld(t, 1, on)
	r.waitWhole(t, 1, on)
	if stopped {
		r.x.issueStop(t, "2", "-all", "-reason", "the next policy is brought to every machine")
		waitFor(t, 30*time.Second, fmt.Sprintf("fleet server %d's sentinel to halt under the operator's stop", on), func() bool {
			r.alive(t)
			h, ok := ringHeartbeatIn(t, r.outbox(on, 1))
			return ok && h.Halt != nil && h.Halt.Reason == "operator"
		})
	}
	before := r.sealedIn(t, on, 1)

	in := uint32(1)
	if stopped {
		primary := r.server(on)
		in = r.takenOut(t, 1)
		on = primary.index
	} else {
		r.anotherMachine(t, 1)
	}
	r.signsNext(t, 1, on)
	// While the model works: a server that waits, two custodians, at once after
	// them the primary's server, the third custodian, and last the machine that
	// comes in, which nobody under the policy before knows. Under the stop any
	// order does, so there it is the other way round.
	starts := []func(){}
	for _, s := range r.servers {
		if s.index != in && s.index != on {
			starts = append(starts, func() { r.serverAgain(t, s.index) })
		}
	}
	second := len(starts) + 1
	starts = append(starts, func() { r.again(t, 1) }, func() { r.again(t, 2) }, func() { r.serverAgain(t, on) }, func() { r.again(t, 3) }, func() { r.server(in).start(t) })
	if stopped {
		slices.Reverse(starts)
	}
	began := time.Now()
	for n, start := range starts {
		start()
		if stopped || n == second {
			continue // the primary's server follows the second custodian at once
		}
		// After any other machine the operator may leave the change as it is, for
		// longer than an alarm takes: the model goes on.
		works := func() bool {
			h, ok := ringHeartbeatIn(t, r.outbox(on, 1))
			return ok && h.Halt == nil
		}
		waitFor(t, 20*time.Second, fmt.Sprintf("fleet server %d's sentinel to go on", on), works)
		r.standsFor(t, 1, 12*time.Second, func() {
			if !works() {
				t.Fatalf("fleet server %d's sentinel halted with the next policy on %d of %d machines", on, n+1, len(starts))
			}
		})
	}
	t.Logf("every machine had the next policy %s after the first was started", time.Since(began).Round(time.Millisecond))
	if stopped {
		r.standsFor(t, 1, 10*time.Second)
		r.x.issueStop(t, "3", "-reason", "every machine has the next policy")
	}
	r.waitHeld(t, 1, on)
	r.waitWhole(t, 1, on)

	// What a custodian took of the turn under the policy before, it destroys
	// under this one.
	for i, c := range r.custodians {
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to destroy by the count what it took of turn 1 under the policy before", i+1), func() bool {
			r.alive(t)
			took, spent := tended(t, c, 1)
			under := 0
			for id, serial := range took {
				if serial != 1 {
					continue
				}
				if spent[id] == 0 {
					return false
				}
				if spent[id] == 2 {
					under++
				}
			}
			return under > 0
		})
	}
	chain := r.sealedIn(t, on, 1)
	for g := range chain {
		if g < len(before) && chain[g].BundleSHA256 != before[g].BundleSHA256 {
			t.Fatalf("generation %d of turn 1 is another than before the next policy", chain[g].Generation)
		}
		if g > 0 && (chain[g].Generation != chain[g-1].Generation+1 || chain[g].ParentBundleSHA256 != chain[g-1].BundleSHA256) {
			t.Fatalf("generation %d of turn 1 does not follow generation %d", chain[g].Generation, chain[g-1].Generation)
		}
	}
	if last := chain[len(chain)-1].Turn(); len(chain) <= len(before) || last == nil || last.PolicySerial != 2 {
		t.Fatalf("fleet server %d sealed %d generations of turn 1 before the next policy, and has %d now; the last under %+v", on, len(before), len(chain), last)
	}
	for i := range r.custodians {
		if r.said(i+1, "failover decided") {
			t.Fatalf("custodian %d decided a move under the next policy, and no server was lost", i+1)
		}
	}

	round := []uint32{on}
	for turn := uint64(1); turn < 3; turn++ {
		r.waitWhole(t, turn, on)
		r.destroyed(t, on)
		lost := time.Now()
		on = r.moved(t, turn, on, 3*time.Minute)
		t.Logf("the move of turn %d was on every custodian's log %s after the model ended with its server", turn, time.Since(lost).Round(time.Millisecond))
		r.waitHeld(t, turn+1, on)
		round = append(round, on)
	}
	if round[1] != in && round[2] != in {
		t.Fatalf("the ring went round %v, and not to the machine that came in as fleet server %d", round, in)
	}
	t.Logf("under the next policy the ring went on from turn 1 on fleet server %d to %v", round[0], round[1:])
}

func TestLiveRing_GoesOnUnderTheNextPolicy(t *testing.T) {
	newRingRig(t, ringOptions{servers: 3}).goesOnUnderTheNextPolicy(t, false)
}

func TestLiveRing_GoesOnUnderTheNextPolicyBroughtUnderTheStop(t *testing.T) {
	newRingRig(t, ringOptions{servers: 3}).goesOnUnderTheNextPolicy(t, true)
}

// movedBy waits until the custodians given say that the move of a turn is
// done, each under the policy it is under, with nobody's help.
func (r *ringRig) movedBy(t *testing.T, turn uint64, custodians ...int) {
	t.Helper()
	waitFor(t, 90*time.Second, fmt.Sprintf("custodians %v to move the ring out of turn %d", custodians, turn), func() bool {
		r.alive(t)
		return !slices.ContainsFunc(custodians, func(i int) bool {
			return !r.said(i, "the move of the turn is done: the server went on, and the ring is in the turn after", field("turn", turn))
		})
	})
}

// The primary is lost in the middle of the change, and the operator does
// nothing more until the ring has moved: a server that stood by and two
// custodians have the next policy, the lost server, another that stood by and
// the third custodian had not. The move is made under the next policy, on what
// was sealed under the one before. The machines that are left go over after it,
// and the third custodian, which had raised the alarm by itself under the
// policy before, follows.
func TestLiveRing_ThePrimaryLostWhileTheNextPolicyIsBrought(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 3})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	r.signsNext(t, 0, 1)
	r.serverAgain(t, 2)
	r.again(t, 1)
	r.again(t, 2)
	r.destroyed(t, 1)
	r.movedBy(t, 0, 1, 2)
	r.again(t, 3)
	r.serverAgain(t, 3)
	if on := r.moved(t, 0, 1, 90*time.Second); on != 2 {
		t.Fatalf("the ring moved to fleet server %d; the one that had the next policy is 2", on)
	}
	r.waitHeld(t, 1, 2)
	r.waitWhole(t, 1, 2)
}

// The primary is lost as the change begins: one server that stood by and one
// custodian have the next policy, and the rest has the policy before. They
// make the move under that one, with nobody's help. The policy that was being
// brought names a turn the ring has left, so the operator signs another after
// it, for the turn the ring is in, and brings that one while the model works.
func TestLiveRing_ThePrimaryLostAsTheChangeBegins(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 3})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	r.signsNext(t, 0, 1)
	r.serverAgain(t, 2)
	r.again(t, 1)
	r.destroyed(t, 1)
	r.movedBy(t, 0, 2, 3)

	r.signsNext(t, 1, 3)
	r.serverAgain(t, 2)
	r.again(t, 1)
	r.again(t, 2)
	r.serverAgain(t, 3)
	r.again(t, 3)
	r.waitHeld(t, 1, 3)
	r.waitWhole(t, 1, 3)
	r.standsFor(t, 1, 12*time.Second)
	chain := r.sealedIn(t, 3, 1)
	if last := chain[len(chain)-1].Turn(); last == nil || last.PolicySerial != 3 {
		t.Fatalf("the last generation of turn 1 is sealed under %+v", last)
	}
	r.destroyed(t, 3)
	r.movedBy(t, 1, 1, 2, 3)
	r.waitHeld(t, 2, 2)
}
