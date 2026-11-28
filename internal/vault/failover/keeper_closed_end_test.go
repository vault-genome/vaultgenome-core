// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// The chain this policy's failover closed ends at the generation the
// standby went on from, which the custodian's own record of the
// continuation names (ADR 0042, decision 11). Up to it the chain is the one
// the standby continues: a custodian may have released its share of the
// newest generation from a record that reached it by the standby, without
// its keeper ever having taken it — the primary sealed it and was lost.

// closing is a rig of one custodian with a copy of the outbox of its own:
// its keeper took its shares of generations 0 and 1; the primary sealed
// generation 2 — dealt to the key generation 1 went to, the custodian
// having said no word between the two — and was lost before the record and
// the shares of generation 2 reached this custodian's copy. The last
// heartbeat its copy holds names generation 2, or — older — is the one
// that named generation 1. The standby does not answer.
type closing struct {
	*quorum
	clock shared_time.Clock
	c     *custodian
	k     *Keeper
	gens  []sentinel.SealRecord
	// tag is the key generations 1 and 2 were dealt to.
	tag string
}

func newClosing(t *testing.T, older bool) *closing {
	t.Helper()
	x := &closing{quorum: newQuorum(t), clock: shared_time.NewSystemClock()}
	x.c = x.custodians[0]
	x.c.outbox = t.TempDir()
	x.k = x.keepers(x.clock)[0]
	only := []*Keeper{x.k, nil, nil}
	x.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	x.sentinel(context.Background())
	x.gens = append(x.gens, x.next(only, 1, "weights v1"))
	copyOutbox(t, x.outbox, x.c.outbox)
	tend(t, x.k)
	x.gens = append(x.gens, x.next(only, 2, "weights v2"))
	named1, err := os.ReadFile(filepath.Join(x.outbox, sentinel.HeartbeatFile))
	must(t, err)
	x.gens = append(x.gens, x.next(only, 3, "weights v3"))
	copyOutbox(t, x.outbox, x.c.outbox)
	x.without(x.gens[2])
	if older {
		must(t, os.WriteFile(filepath.Join(x.c.outbox, sentinel.HeartbeatFile), named1, 0o644))
		if h, _, err := sentinel.ReadHeartbeat(x.c.outbox, x.sentinelKey.Public()); err != nil || h.Last == nil || h.Last.Generation != 1 {
			t.Fatalf("the heartbeat of the copy: %+v, %v; the rig wants the one that named generation 1", h.Last, err)
		}
	}
	tend(t, x.k)
	x.tag = x.gens[1].Custody.Custodians[0].EscrowKey
	if x.gens[2].Custody.Custodians[0].EscrowKey != x.tag || x.gens[0].Custody.Custodians[0].EscrowKey == x.tag {
		t.Fatalf("generations 0, 1 and 2 were dealt to the keys %s, %s and %s; the rig wants 1 and 2 at one key, and 0 at another",
			x.gens[0].Custody.Custodians[0].EscrowKey, x.tag, x.gens[2].Custody.Custodians[0].EscrowKey)
	}
	if held := heldOn(t, x.c); len(held) != 2 || held[0].Generation != 0 || held[1].Generation != 1 {
		t.Fatalf("before the failover the custodian's log has it take %+v, want its shares of generations 0 and 1", held)
	}
	return x
}

// without takes a generation's record and shares out of the custodian's
// copy: they have not reached it.
func (x *closing) without(rec sentinel.SealRecord) {
	x.t.Helper()
	for _, name := range []string{sentinel.RecordName(rec.Generation), rec.Custody.Shares} {
		if err := os.Remove(filepath.Join(x.c.outbox, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			x.t.Fatal(err)
		}
	}
}

// reaches brings a generation's record and shares into the custodian's
// copy, and nothing else: as a failover takes them from the standby (catchUp),
// which takes no heartbeat with them.
func (x *closing) reaches(rec sentinel.SealRecord) {
	x.t.Helper()
	for _, name := range []string{sentinel.RecordName(rec.Generation), rec.Custody.Shares} {
		raw, err := os.ReadFile(filepath.Join(x.outbox, name))
		must(x.t, err)
		must(x.t, os.WriteFile(filepath.Join(x.c.outbox, name), raw, 0o644))
	}
}

// heldOn are the shares a custodian's log has it take, in the order of the
// log.
func heldOn(t *testing.T, c *custodian) []shareHeldPayload {
	t.Helper()
	var out []shareHeldPayload
	for _, e := range c.audit.Events() {
		if e.Kind != audit_event.KindKeyShareHeld {
			continue
		}
		var p shareHeldPayload
		must(t, json.Unmarshal(e.Payload, &p))
		out = append(out, p)
	}
	return out
}

// A share of the closed chain that reaches the custodian late is taken, up
// to the generation the standby went on from, and nothing after it. Without
// the custodian's record of the continuation nothing is; nor when its copy
// holds as that generation another bundle than the one restored.
func TestKeeper_OfAClosedChainALateShareIsTakenUpToTheGenerationRestored(t *testing.T) {
	for name, older := range map[string]bool{"the copy's heartbeat names the generation restored": false, "the copy's heartbeat is older than the generation restored": true} {
		t.Run("the record reached the copy by the standby, at the failover; "+name, func(t *testing.T) { lateAtTheFailover(t, older) })
		t.Run("the record reaches the copy after the chain is closed; "+name, func(t *testing.T) { lateAfterTheClosing(t, older) })
		t.Run("the copy holds another bundle as the generation restored; "+name, func(t *testing.T) { anotherBundleRestored(t, older) })
	}

	t.Run("no record of the continuation on the custodian's log", func(t *testing.T) {
		x := newClosing(t, true)
		x.reaches(x.gens[2])
		kept := redealt{}
		cfg := x.keeperConfig(1, x.clock)
		cfg.Redealt, cfg.Closed = kept, true
		closed, err := NewKeeper(cfg)
		must(t, err)
		// A key that would go as replaced waits too: the chain this policy's
		// failover closed has its end on the log once the continuation is
		// recorded, and until then nothing says the copy shows all that was
		// dealt to the key.
		x.inForce(x.c, 1, aRedealing, 1, x.gens[1].KeyID, x.gens[1].Custody.Commitments.ID(), kept)
		x.inForce(x.c, 1, aRedealing, 2, x.gens[2].KeyID, x.gens[2].Custody.Commitments.ID(), kept)
		closed.Changed()
		pass(t, closed)
		pass(t, closed)
		if n := len(heldOn(t, x.c)); n != 2 {
			t.Fatalf("a keeper that does not know where its chain ends took %d shares more", n-2)
		}
		if gone := destroyedSince(t, x.c, 0); len(gone) != 0 {
			t.Fatalf("a keeper that does not know where its chain ends destroyed %v", gone)
		}
		// With the continuation on its log, the key goes: both generations it
		// opens are in force by the re-dealing.
		x.continuedFrom(x.c, x.gens[2])
		closed.Changed()
		pass(t, closed)
		if d, went := destroyedSince(t, x.c, 0)[x.tag]; !went || !equalGenerations(d.Generations, 1, 2) {
			t.Fatalf("with the continuation on its log: the key went %v, its record %+v", went, d)
		}
	})

	t.Run("a late share that does not open is no fault of a closed chain", func(t *testing.T) {
		// As the sentinel dealt it: its record names the file with the
		// envelope that does not open. On an open chain that is a fault
		// (TestKeeper_AFaultIsSaidAndAnswered).
		x := newClosing(t, true)
		x.reaches(x.gens[2])
		dealtSpoiled(t, x.sentinelKey, nil, x.c.outbox, x.gens[2], 1)
		closed := x.closedOf(1, x.clock, redealt{})
		pass(t, closed)
		pass(t, closed)
		if n, faults := len(heldOn(t, x.c)), kindsOf(x.c)[audit_event.KindCustodyFault]; n != 2 || faults != 0 {
			t.Fatalf("of a share that does not open the custodian's log has %d shares more taken and %d faults: the sentinel of a closed chain is given no word, and a fault is one", n-2, faults)
		}
	})

	t.Run("a late shares file that is another than the record names is taken once the one it names comes", func(t *testing.T) {
		x := newClosing(t, true)
		x.reaches(x.gens[2])
		spoilShare(t, filepath.Join(x.c.outbox, x.gens[2].Custody.Shares), 1)
		closed := x.closedOf(1, x.clock, redealt{})
		pass(t, closed)
		pass(t, closed)
		if n, faults := len(heldOn(t, x.c)), kindsOf(x.c)[audit_event.KindCustodyFault]; n != 2 || faults != 0 {
			t.Fatalf("of a shares file its record does not name the custodian's log has %d shares more taken and %d faults", n-2, faults)
		}
		// The share as the sentinel dealt it reaches the copy: it is taken.
		x.reaches(x.gens[2])
		pass(t, closed)
		if n := len(heldOn(t, x.c)); n != 3 {
			t.Fatalf("with the share as it was dealt in its copy, the custodian took %d shares more", n-2)
		}
	})

	t.Run("a continuation under another policy, or by this keeper's own sentinel", func(t *testing.T) {
		x := newClosing(t, true)
		x.reaches(x.gens[2])
		_, primary := x.pol.Sentinel()
		for _, p := range []continuedPayload{
			{PolicySerial: x.pol.Serial + 1, Sentinel: standbysChain, Generation: 3, ParentGeneration: 2, ParentBundleSHA256: x.gens[2].BundleSHA256},
			{PolicySerial: x.pol.Serial, Sentinel: primary, Generation: 3, ParentGeneration: 2, ParentBundleSHA256: x.gens[2].BundleSHA256},
		} {
			raw, err := json.Marshal(p)
			must(t, err)
			_, err = x.c.audit.Emit(audit_event.KindChainContinued, raw, "", "", "")
			must(t, err)
		}
		// closedOf puts no continuation of its own on a log that has one.
		closed := x.closedOf(1, x.clock, redealt{})
		pass(t, closed)
		if n := len(heldOn(t, x.c)); n != 2 || closed.ended != nil {
			t.Fatalf("on a continuation that is not of this policy's failover from this chain, the keeper took %d shares more; its chain ends at %+v", n-2, closed.ended)
		}
	})
}

// lateAtTheFailover: the record and the shares of generation 2 came from
// the standby at the failover, as a failover takes them, with no heartbeat;
// the custodian released its share and saw the restore.
func lateAtTheFailover(t *testing.T, older bool) {
	x := newClosing(t, older)
	x.reaches(x.gens[2])
	closed := x.closedOf(1, x.clock, redealt{})
	pass(t, closed)
	held := heldOn(t, x.c)
	_, primary := x.pol.Sentinel()
	if len(held) != 3 || held[2].Generation != 2 || string(held[2].KeyID) != x.gens[2].KeyID || held[2].Sentinel != primary || held[2].EscrowKey != x.tag {
		t.Fatalf("with the record of the generation restored in its copy, the custodian's log has it take %+v", held)
	}
	if got, err := closed.Held(); err != nil || len(got) != 3 || got[2] != x.gens[2].KeyID {
		t.Fatalf("the keeper of the closed chain holds %v (%v), want the three generations", got, err)
	}
	// Taken once: a pass more, and a keeper started again, take nothing.
	pass(t, closed)
	pass(t, x.closedOf(1, x.clock, redealt{}))
	if n := len(heldOn(t, x.c)); n != 3 {
		t.Fatalf("the share of generation 2 was taken %d times", n-2)
	}
	if faults := kindsOf(x.c)[audit_event.KindCustodyFault]; faults != 0 {
		t.Fatalf("%d faults on the log of a closed chain", faults)
	}
}

// lateAfterTheClosing: the record of generation 2 reaches the copy after
// the chain is closed, and is taken then; what the primary's sentinel signs
// after the failover reaches it too, and is not.
func lateAfterTheClosing(t *testing.T, older bool) {
	x := newClosing(t, older)
	x.continuedFrom(x.c, x.gens[2])
	closed := x.closedOf(1, x.clock, redealt{})
	pass(t, closed)
	if n := len(heldOn(t, x.c)); n != 2 {
		t.Fatalf("with nothing of generation 2 in its copy the custodian took %d shares more", n-2)
	}
	x.reaches(x.gens[2])
	pass(t, closed)
	if held := heldOn(t, x.c); len(held) != 3 || held[2].Generation != 2 || held[2].EscrowKey != x.tag {
		t.Fatalf("with the record of generation 2 in its copy, the custodian's log has it take %+v", held)
	}
	// The primary's sentinel signs on: generation 3, and a heartbeat that
	// names it. Both reach the copy.
	gen3 := x.next([]*Keeper{nil, nil, nil}, 4, "weights v4, sealed after the failover")
	copyOutbox(t, x.outbox, x.c.outbox)
	pass(t, closed)
	pass(t, closed)
	if held := heldOn(t, x.c); len(held) != 3 {
		t.Fatalf("with generation %d in its copy, sealed after the one restored, the custodian's log has it take %+v", gen3.Generation, held)
	}
}

// anotherBundleRestored: the copy holds as generation 2 another bundle than
// the one the custodian's record of the continuation names. Nothing of the
// copy is the chain the standby continues, and nothing is taken or destroyed
// by it.
func anotherBundleRestored(t *testing.T, older bool) {
	x := newClosing(t, older)
	x.reaches(x.gens[2])
	other := x.gens[2]
	other.BundleSHA256 = strings.Repeat("ab", 32)
	x.continuedFrom(x.c, other)
	kept := redealt{}
	closed := x.closedOf(1, x.clock, kept)
	x.inForce(x.c, 1, aRedealing, 1, x.gens[1].KeyID, x.gens[1].Custody.Commitments.ID(), kept)
	closed.Changed()
	pass(t, closed)
	pass(t, closed)
	if n := len(heldOn(t, x.c)); n != 2 {
		t.Fatalf("a keeper whose copy holds another bundle as the generation restored took %d shares more", n-2)
	}
	if gone := destroyedSince(t, x.c, 0); len(gone) != 0 {
		t.Fatalf("it destroyed %v", gone)
	}
}

// A key of a chain a failover closed goes as replaced only when the
// custodian's copy reaches the generation the standby went on from. The key
// generation 1 went to was dealt generation 2 as well, the generation
// restored, whose record had not reached the copy. A re-dealing put
// generation 1 in force. By a copy that ends at generation 1 the key opens
// generation 1 alone, and what the sentinel of a closed chain dealt is
// over — but the copy does not show all of it: the key stays. With the
// record in the copy the custodian takes its share of generation 2, and the
// key stays until a re-dealing has put that in force too; then it goes, both
// generations named. It is so of the chain this policy's failover closed,
// and of a chain before the policy in force that the failover of its own
// policy closed: the custodian's record of that continuation is on its log
// as the other is. A chain before the policy with no continuation on the
// log was closed by no failover, and its keys go as they went
// (TestKeeper_OfAChainBeforeTheCountIsThePolicyInForcesAndALaterReplacementReplacesItsShares).
func TestKeeper_AKeyOfAClosedChainGoesOnlyWhenTheCopyReachesTheGenerationRestored(t *testing.T) {
	for chain, closed := range map[string]func(x *closing, kept redealt) *Keeper{
		"the chain this policy's failover closed": func(x *closing, kept redealt) *Keeper { return x.closedOf(1, x.clock, kept) },
		"a chain before the policy in force":      func(x *closing, kept redealt) *Keeper { return x.underKeeper(1, x.clock, x.pol.Serial+1, kept) },
	} {
		for name, older := range map[string]bool{"the copy's heartbeat names the generation restored": false, "the copy's heartbeat is older than the generation restored": true} {
			t.Run(chain+"; "+name, func(t *testing.T) { goesWhenTheCopyReaches(t, older, closed) })
		}
	}
}

func goesWhenTheCopyReaches(t *testing.T, older bool, closedOf func(x *closing, kept redealt) *Keeper) {
	x := newClosing(t, older)
	kept := redealt{}
	x.continuedFrom(x.c, x.gens[2])
	closed := closedOf(x, kept)
	x.inForce(x.c, 1, aRedealing, 1, x.gens[1].KeyID, x.gens[1].Custody.Commitments.ID(), kept)
	closed.Changed()
	pass(t, closed)
	pass(t, closed)
	if gone := destroyedSince(t, x.c, 0); len(gone) != 0 {
		t.Fatalf("by a copy that ends before the generation restored, destroyed: %v", gone)
	}

	x.reaches(x.gens[2])
	pass(t, closed)
	pass(t, closed)
	if held := heldOn(t, x.c); len(held) != 3 || held[2].Generation != 2 || held[2].EscrowKey != x.tag {
		t.Fatalf("with the record in its copy, the custodian's log has it take %+v", held)
	}
	if gone := destroyedSince(t, x.c, 0); len(gone) != 0 {
		t.Fatalf("with the share of the generation restored held by its sentinel's sharing still, destroyed: %v", gone)
	}

	x.inForce(x.c, 1, aRedealing, 2, x.gens[2].KeyID, x.gens[2].Custody.Commitments.ID(), kept)
	closed.Changed()
	pass(t, closed)
	d, went := destroyedSince(t, x.c, 0)[x.tag]
	if !went || !equalGenerations(d.Generations, 1, 2) || len(d.Replaced) != 2 || d.Standby != nil {
		t.Fatalf("with both in force by a re-dealing: the key went %v, its record %+v", went, d)
	}
}

// What the custodian took of the chain after the generation the standby
// went on from it holds still: the standby stepped back from those
// generations, or was behind them. The copy's heartbeat names the newest of
// them, and their records are the sentinel's as they were: the keeper holds
// its shares of them and says what the sentinel's records say of each
// (Sealed), so a replacement deals them anew with the rest (ADR 0042,
// decision 8). Nothing more is taken of them.
func TestKeeper_OfAClosedChainWhatWasTakenAfterTheGenerationRestoredIsHeldStill(t *testing.T) {
	c := newChainCount(t)
	c2 := c.custodians[1]
	c.continuedFrom(c2, c.gens[1])
	closed := c.closedOf(2, c.clock, c.kept)
	pass(t, closed)
	held, err := closed.Held()
	must(t, err)
	if len(held) != 4 || closed.ended == nil || closed.ended.Generation != 1 {
		t.Fatalf("the keeper of a chain that ends at generation 1 (%+v) holds %v, want the four generations the custodian took", closed.ended, held)
	}
	for _, rec := range c.gens {
		if s, ok := closed.Sealed(rec.KeyID); !ok || s.Commitments.ID() != rec.Custody.Commitments.ID() {
			t.Fatalf("what the sentinel's record says of generation %d: %v", rec.Generation, ok)
		}
		if _, _, err := closed.Share(rec.KeyID); err != nil {
			t.Fatalf("its share of generation %d: %v", rec.Generation, err)
		}
	}
	if n := len(heldOn(t, c2)); n != 4 {
		t.Fatalf("the keeper of the closed chain took %d shares more", n-4)
	}
}
