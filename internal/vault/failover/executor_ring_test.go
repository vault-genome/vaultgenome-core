// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// ringMove is one move of the drill's ring: the fleet server it goes to,
// the custodians that release their shares for it, and those that released
// nothing and follow.
type ringMove struct {
	to      uint32
	release []int
	follows []int
	// startedAgain are those of release that had decided when they were
	// stopped: the decision is on their log, and their executor takes it up.
	startedAgain []int
	// again, with the hands, is when the daemon of the fleet server the
	// move goes to is started again in the turn after.
	again serverAgain
}

// serverAgain is when a drill starts a fleet server's daemon again in a
// turn: before its first generation there, or after it; the zero value,
// not at all.
type serverAgain int

const (
	againBeforeItsFirst serverAgain = iota + 1
	againAfterItsFirst
)

// Three turns in a row, with no new signature (ADR 0044, decisions 2 and
// 5): the genome moves from fleet server 1 to 2, from 2 to 3 and from 3
// back to 1, each move on a compromise the primary's sentinel reports. In
// each the custodians that are there decide for themselves, release their
// shares in the turn to the server chosen, and confirm its restore; each
// then gives that server's sentinel its word of the next turn, the
// sentinel seals its first generation under those words, and each records
// the move as done. A custodian that released nothing follows by the words
// of the others, and one that was stopped after it decided takes its
// decision up from its log. After every move every custodian's log has the ring one
// turn on, on the server the genome went to; the chain of the turn before
// is closed for its keepers; and the shares of the new turn are dealt to
// the keys of the words of that turn. Turn 3 is on server 1 again: one
// sentinel key, another chain.
func TestRing_ThreeTurnsInARow(t *testing.T) { threeTurns(t, false, false) }

// The same three turns with every outbox carried by the product (ADR 0044,
// decision 7): every fleet server and every custodian reads its own copy
// of each chain, and takes what it lacks of it from the fleet's servers —
// a server restores the genome from its copy, and the next turn's sentinel
// goes on from the bundle there.
func TestRing_ThreeTurnsInARowOnTheProductsCopies(t *testing.T) { threeTurns(t, true, false) }

// The same three turns on the product's copies, each made by the hand of
// the server the ring moves to (ADR 0045, decision 1): every fleet server
// runs as acp-bootstrap runs it, its restores gated. Fleet server 1's hand
// runs turn 0 over the model as provisioned. In each move the hand of the
// server chosen puts the genome restored in its model's place — the tree
// restored kept —, runs the sentinel of the turn after from the bundle in
// its own copy of the chain, under the custodians' words of that turn,
// and once the sentinel holds them its training goes on, and the sentinel
// seals the turn's first generation — what was restored, or what training
// wrote over it before the seal — and what the training wrote; the
// custodians record the move as done by their logs. The
// server the ring left says it is halted, its answering stopped with its
// sentinel. Started again in a turn, a server goes on with that turn:
// after its first generation, in the chain it sealed, training once more;
// before it, in the same outbox from the same parent, the genome not put
// in the model's place again.
func TestRing_ThreeTurnsInARowByTheServersHands(t *testing.T) { threeTurns(t, true, true) }

func threeTurns(t *testing.T, own, hands bool) {
	r := newRing(t)
	r.ownCopies, r.hands = own, hands
	kept := r.keepsACopy(1)
	ctx := context.Background()
	endpoint := func(i int) string { return r.pol.Custody.Custodians[i-1].Endpoint }
	tendAll := func(ks map[int]*Keeper) {
		t.Helper()
		r.carry()
		for i := 1; i <= 3; i++ {
			tend(t, ks[i])
		}
	}
	if hands {
		// Fleet server 1's machine holds the model as provisioned: the state
		// the ring starts on.
		r.provisions(1)
	}
	if own {
		// Every server of the fleet gives the chains it holds from the first.
		for s := uint32(1); s <= 3; s++ {
			r.receives(s, 0, 1)
		}
	}

	// Each server of the fleet views the ring as it is shown to it: by the
	// policy at first, then by the primary's statement and its own
	// sentinel (RingView).
	views := map[uint32]*RingView{}
	for s := uint32(1); s <= 3; s++ {
		v, err := NewRingView(RingViewConfig{Policy: r.pol, Server: s, Ask: r.serverAsks(s), Every: time.Second, Clock: r.clock,
			Log: slog.New(slog.DiscardHandler), Own: func() (uint64, bool) {
				if hands {
					// As acp-bootstrap wires it: by the server's hand.
					return r.sites[s-1].fleet.Own()
				}
				role, turn, _ := r.role(s)
				return turn, role == sentinel.RolePrimary
			}})
		must(t, err)
		if at := v.Primary(); at.Turn != 0 || at.Primary != 1 || at.By != "the policy" {
			t.Fatalf("fleet server %d's view before anything is shown: %+v", s, at)
		}
		views[s] = v
	}
	// look has every server look once, a second after the last, and holds
	// each to the turn and the primary shown — and, with the hands, to what
	// the server the ring left says of itself: halted.
	look := func(turn uint64, primary, left uint32) {
		t.Helper()
		r.pass(time.Second)
		for s, v := range views {
			rep := v.Pass(ctx)
			if at := v.Primary(); at.Turn != turn || at.Primary != primary {
				t.Fatalf("turn %d: fleet server %d sees turn %d on fleet server %d (%s); not taken: %v", turn, s, at.Turn, at.Primary, at.By, rep.Refused)
			}
			// After a move the primary answers at its endpoint, and says so.
			if s != primary && turn > 0 && (rep.Said[primary] != sentinel.RolePrimary || rep.Turns[primary] != turn) {
				t.Fatalf("turn %d: fleet server %d heard fleet server %d say %q of turn %d", turn, s, primary, rep.Said[primary], rep.Turns[primary])
			}
			if hands && left != 0 && s != left && rep.Said[left] != sentinel.RoleHalted {
				t.Fatalf("turn %d: fleet server %d heard fleet server %d, which the ring left, say %q", turn, s, left, rep.Said[left])
			}
		}
	}

	// Turn 0: the three custodians tend the chain of fleet server 1, and
	// hold its generations 0 and 1.
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := map[int]*Keeper{}
	for i := 1; i <= 3; i++ {
		ks[i] = r.turnKeeper(i, 0, 1)
		words.answer(endpoint(i), ks[i])
	}
	tendAll(ks)
	state := r.state
	var canary string
	var results <-chan sentinel.Result
	if hands {
		// Fleet server 1's hand runs turn 0 over the model as provisioned:
		// once its sentinel holds the custodians' words of turn 0 the model
		// starts, training writes the weights, and the sentinel seals that.
		state = r.modelOf(1)
		r.givesWords(0, words)
		run := r.handRun(1, 0, nil)
		canary, results = run.canary, run.results
		r.heard(1, 0, ks)
		r.marked(1, "trained", 1)
		r.settled(1, 0)
	} else {
		canary, results = r.primary(1, 0, state, "", words)
		r.heard(1, 0, ks)
		r.sealed(1, 0, 0)
	}
	tendAll(ks)
	r.wordsTaken(1, 0, ks)
	if !hands {
		r.primaryOf(1, 0)
	}
	look(0, 1, 0)
	writeModel(t, state, "weights v2", 1.5, -2)
	var last sentinel.SealRecord
	if hands {
		last = r.settled(1, 0)
	} else {
		last = r.sealed(1, 0, 1)
	}
	tendAll(ks)

	primary, turn := uint32(1), uint64(0)
	for _, move := range []ringMove{
		{to: 2, release: []int{1, 3}, follows: []int{2}, again: againAfterItsFirst},
		{to: 3, release: []int{1, 2, 3}, startedAgain: []int{2}, again: againBeforeItsFirst},
		{to: 1, release: []int{2, 3}, follows: []int{1}},
	} {
		// An intruder reads the canary: the sentinel of the turn reports the
		// compromise, in its turn, and stops. What it sealed last before that
		// is what the custodians release.
		answering := 0
		if hands {
			answering = r.marks(primary, "stopped")
		}
		must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
		if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
			t.Fatalf("turn %d: the sentinel of fleet server %d ended %+v", turn, primary, res)
		}
		if hands {
			// The hand stops the model with its sentinel: answering ends.
			r.marked(primary, "stopped", answering+1)
		}
		r.carry() // the report, and the bundle the move restores
		restores := r.receives(move.to, turn, primary)
		r.goes.Store(move.to)
		for _, i := range move.startedAgain {
			r.decided(r.custodians[i-1], fmt.Sprintf("decided-before-it-was-stopped-%d", turn), turn, move.to)
		}

		// Each custodian that is there decides for itself, releases its share
		// in this turn to the server chosen, and confirms the restore.
		type ran struct {
			i   int
			rep Report
			err error
		}
		exs, done := map[int]*Executor{}, make(chan ran, len(move.release))
		for _, i := range move.release {
			ex, err := New(r.executorConfig(i))
			must(t, err)
			exs[i] = ex
			go func(i int) {
				rep, err := ex.Run(ctx)
				done <- ran{i, rep, err}
			}(i)
		}
		released := map[int]Released{}
		var genome *GenomeReport
		for range move.release {
			d := <-done
			must(t, d.err)
			if d.rep.Status != StatusRestored || d.rep.Genome == nil || d.rep.Genome.Generation != last.Generation || d.rep.Genome.BundleSHA256 != last.BundleSHA256 {
				t.Fatalf("turn %d: custodian %d's move %+v, genome %+v; the generation to restore is %d", turn, d.i, d.rep, d.rep.Genome, last.Generation)
			}
			rel, err := ReleasedBy(d.rep)
			must(t, err)
			released[d.i], genome = rel, d.rep.Genome
			if took := slices.Contains(move.startedAgain, d.i); d.rep.Custody.TakenUp != took || (took && !strings.HasPrefix(string(rel.DecisionID), "decided-before-it-was-stopped")) {
				t.Fatalf("turn %d: custodian %d's move under decision %s, taken up: %v", turn, d.i, rel.DecisionID, d.rep.Custody.TakenUp)
			}
		}
		for _, i := range move.release {
			c := r.custodians[i-1]
			// The decision names the turn and the server; the release was
			// made in the turn.
			pr, err := ReadProgress(r.pol, c.audit.Events())
			must(t, err)
			if pr.Ring.Turn != turn || pr.Open == nil || pr.Open.Server != move.to || pr.Released == nil || pr.Released.Generation != last.Generation {
				t.Fatalf("turn %d: custodian %d's log after the restore: ring %+v, open %+v, released %+v", turn, i, pr.Ring, pr.Open, pr.Released)
			}
			all, err := kms.AuthorizedReleases(c.audit.Events())
			must(t, err)
			newest := all[0]
			if newest.DecisionID != pr.Open.DecisionID || newest.Ring == nil || newest.Ring.Turn != turn || newest.Ring.PolicySerial != r.pol.Serial {
				t.Fatalf("turn %d: custodian %d's record of its release: %+v, ring %+v", turn, i, newest, newest.Ring)
			}
		}

		if hands && move.again == againBeforeItsFirst {
			// The server the ring moves to is started again once its hand made
			// the sentinel of the turn after, before any custodian gave it a
			// word there: its hand goes on in the same outbox from the same
			// parent, and does not put the genome in the model's place again.
			gone := r.handRun(move.to, turn+1, nil)
			r.startedAgain(move.to)
			r.handRun(move.to, turn+1, gone)
			if n := strings.Count(r.sites[move.to-1].log.String(), fmt.Sprintf("msg=\"the genome restored is the model\" turn=%d ", turn)); n != 1 {
				t.Fatalf("turn %d: fleet server %d, started again before its first generation, put the genome restored in the model's place %d times", turn, move.to, n)
			}
		}

		// Each gives the server its word of the next turn — a keeper of the
		// turn after the one the ring is in, by its open decision and the
		// restore it confirmed —, and the server's sentinel goes on from the
		// generation restored, under those words.
		next := map[int]*Keeper{}
		words = &keeperWords{keepers: map[string]*Keeper{}}
		for _, i := range move.release {
			next[i] = r.turnKeeper(i, turn+1, move.to)
			tend(t, next[i])
			words.answer(endpoint(i), next[i])
		}
		// Beside the generation restored the word names the alarm the move
		// was made on — the compromise the sentinel of this turn reported —,
		// as the custodian's own decision has it; a decision that names no
		// alarm (the drill's own, of a custodian stopped before it began)
		// has its word name none.
		alarm := func(w sentinel.Word) bool {
			return w.Cause != nil && TriggerKind(w.Cause.Trigger) == TriggerCompromise && w.Cause.Sentinel == r.servers[primary-1].id() && len(w.Cause.EvidenceSHA256) == 64
		}
		for _, i := range move.release {
			var w sentinel.Word
			must(t, json.Unmarshal(next[i].Word(), &w))
			if again := slices.Contains(move.startedAgain, i); w.Restored == nil || again != (w.Cause == nil) || (!again && !alarm(w)) {
				t.Fatalf("turn %d: custodian %d's word of the turn after names the generation restored as %+v and the alarm of the move as %+v", turn, i, w.Restored, w.Cause)
			}
		}
		restored := filepath.Join(restores, genome.KeyID)
		parent := filepath.Join(r.outboxOf(primary, turn), genome.Bundle)
		if own {
			parent = filepath.Join(r.copyOf(fmt.Sprintf("server-%d", move.to), primary, turn), genome.Bundle) // the server's own copy
		}
		if hands {
			// The server's hand went on from the restore: its sentinel takes the
			// words of the turn after and seals the turn's first generation, and
			// its training goes on — the tree restored stays the genome released.
			trained := r.marks(move.to, "trained")
			r.givesWords(turn+1, words)
			run := r.handRun(move.to, turn+1, nil)
			canary, results = run.canary, run.results
			r.heard(move.to, turn+1, next)
			r.wordsTaken(move.to, turn+1, next)
			r.marked(move.to, "trained", trained+1)
			if got := r.payloadOf(restored); got != last.PayloadSHA256 {
				t.Fatalf("turn %d: the tree restored on fleet server %d is %s; the genome released %s", turn, move.to, got, last.PayloadSHA256)
			}
		} else {
			// What was restored is the turn's first generation, as it is.
			canary, results = r.primary(move.to, turn+1, restored, parent, words)
			r.heard(move.to, turn+1, next)
			r.wordsTaken(move.to, turn+1, next)
		}
		first := r.sealed(move.to, turn+1, last.Generation+1)
		r.carry() // the first generation of the turn after, to every holder
		if first.Custody == nil || first.Custody.Turn == nil || *first.Custody.Turn != turn+1 || first.ParentBundleSHA256 != last.BundleSHA256 || first.Sentinel != r.servers[move.to-1].id() {
			t.Fatalf("turn %d: the first generation of the turn after: %+v, custody %+v", turn, first, first.Custody)
		}

		// The move is done: each custodian that released records it, and one
		// that released nothing follows by the words of the others. The last
		// of them was stopped after the restore: started again, it goes on
		// with the turn from its log.
		for n, i := range move.release {
			if n == len(move.release)-1 {
				on, pr, err := Resume(r.executorConfig(i))
				must(t, err)
				if pr.Released == nil || pr.Released.DecisionID != released[i].DecisionID || pr.Released.Generation != released[i].Generation ||
					pr.Released.BundleSHA256 != released[i].BundleSHA256 || on.to.Server != move.to {
					t.Fatalf("turn %d: custodian %d, started again, goes on from %+v to %+v; it released %+v", turn, i, pr.Released, on.to, released[i])
				}
				exs[i] = on
			}
			cr, err := exs[i].Continue(ctx, released[i])
			must(t, err)
			if cr.Generation != first.Generation || cr.BundleSHA256 != first.BundleSHA256 || cr.ParentGeneration != last.Generation || cr.Sentinel != first.Sentinel || len(cr.FollowedBy) != 0 {
				t.Fatalf("turn %d: custodian %d recorded the move as %+v", turn, i, cr)
			}
			// Its executor is of the turn that is over: it decides nothing more.
			if _, err := exs[i].Failover(ctx, Trigger{Kind: TriggerCompromise}); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("this executor is of turn %d: its move is done", turn)) {
				t.Fatalf("turn %d: custodian %d's executor after its move was done: %v", turn, i, err)
			}
		}
		for _, i := range move.follows {
			ex, err := New(r.executorConfig(i))
			must(t, err)
			rep, ok, err := ex.FollowIfCarriedOut()
			must(t, err)
			if !ok || rep.Status != StatusFollowed || rep.Continued == nil || rep.Continued.Generation != first.Generation || len(rep.Continued.FollowedBy) < r.pol.Custody.Threshold {
				t.Fatalf("turn %d: custodian %d follows %+v, continued %+v", turn, i, rep, rep.Continued)
			}
			events := r.custodians[i-1].audit.Events()
			var followed continuedPayload
			must(t, json.Unmarshal(events[len(events)-1].Payload, &followed))
			if followed.StandbyKind != tee.ProviderSimulated || followed.Server != move.to || followed.Turn == nil || *followed.Turn != turn {
				t.Fatalf("turn %d: custodian %d's record of the move it followed: %+v", turn, i, followed)
			}
			// The words it followed name the alarm the move was made on, and
			// its record keeps that with each: it decided on no alarm itself.
			for _, by := range followed.FollowedBy {
				if c := by.Cause; c == nil || TriggerKind(c.Trigger) != TriggerCompromise || c.Sentinel != r.servers[primary-1].id() || len(c.EvidenceSHA256) != 64 {
					t.Fatalf("turn %d: custodian %d followed the word of custodian %d, and its record has the alarm of the move as %+v", turn, i, by.Index, c)
				}
			}
			for _, e := range events {
				if e.Kind == audit_event.KindFailoverDecided {
					var d decidedPayload
					must(t, json.Unmarshal(e.Payload, &d))
					if d.Turn != nil && *d.Turn == turn {
						t.Fatalf("turn %d: custodian %d, which followed, has a decision of its own in the turn: %+v", turn, i, d)
					}
				}
			}
		}
		for i := 1; i <= 3; i++ {
			pr, err := ReadProgress(r.pol, r.custodians[i-1].audit.Events())
			must(t, err)
			ring := pr.Ring
			if ring.Turn != turn+1 || ring.Primary != move.to || uint64(len(ring.Moves)) != turn+1 || pr.Open != nil {
				t.Fatalf("turn %d: custodian %d's log after the move: ring %+v, open %+v", turn, i, ring, pr.Open)
			}
			if m := ring.Moves[turn]; m.Turn != turn || m.From != primary || m.To != move.to || m.Continued.Generation != first.Generation {
				t.Fatalf("turn %d: custodian %d's log has the move as %+v", turn, i, m)
			}
			// And the alarm it was made on: by the custodian's own decision,
			// or by the words it followed.
			if c := ring.Moves[turn].Cause; slices.Contains(move.startedAgain, i) {
				if c == nil || c.Check() == nil {
					t.Fatalf("turn %d: custodian %d's decision names no alarm, and its log has the alarm of the move as %+v", turn, i, c)
				}
			} else if c == nil || c.Check() != nil || TriggerKind(c.Trigger) != TriggerCompromise || c.Sentinel != r.servers[primary-1].id() {
				t.Fatalf("turn %d: custodian %d's log has the alarm of the move as %+v", turn, i, c)
			}
		}

		// The keepers go to the next turn: the one of the turn before is over,
		// and its chain is tended closed; every custodian tends the chain of
		// the new turn, the one that followed with a first word of its own.
		r.carry()
		for i := 1; i <= 3; i++ {
			ks[i].Changed()
			if err := ks[i].Tend(ctx); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the chain of turn %d is tended closed", turn)) {
				t.Fatalf("turn %d: custodian %d's keeper of the turn, its move done: %v", turn, i, err)
			}
			closed := r.turnKeeperConfig(i, turn, primary)
			closed.Closed = true
			kc, err := NewKeeper(closed)
			must(t, err)
			tend(t, kc)
			if next[i] == nil {
				next[i] = r.turnKeeper(i, turn+1, move.to)
				words.answer(endpoint(i), next[i])
			} else {
				next[i].Changed()
			}
			tend(t, next[i])
		}
		ks = next
		// Every custodian's word of the new turn names the alarm the move
		// was made on, by its own log: the one that followed, by the words
		// it followed.
		for i := 1; i <= 3; i++ {
			var w sentinel.Word
			must(t, json.Unmarshal(ks[i].Word(), &w))
			if again := slices.Contains(move.startedAgain, i); w.Restored == nil || again != (w.Cause == nil) || (!again && !alarm(w)) {
				t.Fatalf("turn %d: custodian %d's word in the turn after names the generation restored as %+v and the alarm of the move as %+v", turn, i, w.Restored, w.Cause)
			}
		}
		// The new turn's sentinel deals on, to the keys of the words of that
		// turn, and every custodian takes its share.
		r.wordsTaken(move.to, turn+1, ks)
		switch {
		case hands && move.again == againAfterItsFirst:
			// The server is started again in the turn, after its first
			// generation: its hand goes on with the chain it sealed there, and
			// training once more seals the next.
			trained := r.marks(move.to, "trained")
			gone := r.handRun(move.to, turn+1, nil)
			r.startedAgain(move.to)
			run := r.handRun(move.to, turn+1, gone)
			canary, results = run.canary, run.results
			r.heard(move.to, turn+1, ks)
			r.marked(move.to, "trained", trained+1)
		case hands:
			writeModel(t, r.modelOf(move.to), fmt.Sprintf("more weights trained on fleet server %d in turn %d", move.to, turn+1), 1.5, -2)
		default:
			writeModel(t, restored, fmt.Sprintf("weights trained on fleet server %d in turn %d", move.to, turn+1), 1.5, -2)
		}
		if hands {
			// Whether the training wrote before the turn's first seal or after
			// it, the model as it is now is the last generation.
			last = r.settled(move.to, turn+1)
		} else {
			last = r.sealed(move.to, turn+1, first.Generation+1)
		}
		for i, m := range last.Custody.Custodians {
			if m.EscrowKey == r.pol.Custody.Custodians[i].escrowTag() {
				t.Fatalf("turn %d: generation %d deals custodian %d's share to its escrow key of the policy, and not to the key of its word", turn+1, last.Generation, i+1)
			}
		}
		tendAll(ks)
		for i := 1; i <= 3; i++ {
			held := heldOn(t, r.custodians[i-1])
			if h := held[len(held)-1]; h.Generation != last.Generation || h.Turn == nil || *h.Turn != turn+1 || h.Sentinel != last.Sentinel {
				t.Fatalf("turn %d: the share custodian %d took last: %+v", turn+1, i, h)
			}
		}
		// Every custodian's board (ADR 0044, decision 4) is of the turn
		// after, on the server the genome went to, and is counted by the
		// chain that server's sentinel seals in it: the newest generation
		// it holds is the one sealed last. A custodian that decided the
		// move on the sentinel's report names the server the genome left
		// by that report; and so does one that followed, by the words it
		// followed.
		for i := 1; i <= 3; i++ {
			v, err := r.board(i, nil).View()
			must(t, err)
			if v.Turn != turn+1 || v.Primary != move.to || v.Lines[move.to-1].Failed != FilterPrimary ||
				v.Newest == nil || v.Newest.Generation != last.Generation || v.Newest.BundleSHA256 != last.BundleSHA256 {
				t.Fatalf("turn %d: custodian %d's board after the move: %+v, the newest it holds %+v", turn, i, v, v.Newest)
			}
			// Every custodian's board names it so: also one whose decision on
			// its log names no alarm (the drill's own, of a custodian stopped
			// before it began) — its copy of the turn's chain holds the report.
			if v.Lines[primary-1].Failed != FilterCompromised {
				t.Fatalf("turn %d: the sentinel of fleet server %d reported a compromise; custodian %d's board has that server as %+v", turn, primary, i, v.Lines[primary-1])
			}
		}
		// The server the ring moved to says it is the primary of the turn
		// after, and shows its words; the one it left is halted. Every
		// server sees the turn after on it.
		if !hands {
			r.primaryOf(move.to, turn+1)
			r.halted(primary)
		}
		look(turn+1, move.to, primary)
		primary, turn = move.to, turn+1
	}

	// On the product's copies, every custodian's copy of every chain is the
	// sentinel's chain as its outbox holds it, and holds no bundle; every
	// fleet server's copy of a chain it took a move from holds the bundle it
	// restored.
	if own {
		r.carry()
		for turn, server := range []uint32{1, 2, 3, 1} {
			outbox, key := r.outboxOf(server, uint64(turn)), r.servers[server-1].key.Public()
			want, _, err := sentinel.ReadChain(outbox, key)
			must(t, err)
			for i := 1; i <= 3; i++ {
				copy := r.copyPath(fmt.Sprintf("custodian-%d", i), server, uint64(turn))
				got, rejected, err := sentinel.ReadChain(copy, key)
				must(t, err)
				if len(got) == 0 || len(got) != len(want) || len(rejected) != 0 || got[len(got)-1].BundleSHA256 != want[len(want)-1].BundleSHA256 {
					t.Fatalf("custodian %d's copy of turn %d's chain: %d records, rejected %v; the outbox holds %d", i, turn, len(got), rejected, len(want))
				}
				if bundles, _ := filepath.Glob(filepath.Join(copy, "*.genome")); len(bundles) != 0 {
					t.Fatalf("custodian %d's copy of turn %d's chain holds bundles: %v", i, turn, bundles)
				}
			}
			if turn < 3 {
				to := []uint32{1, 2, 3, 1}[turn+1]
				if bundles, _ := filepath.Glob(filepath.Join(r.copyPath(fmt.Sprintf("server-%d", to), server, uint64(turn)), "*.genome")); len(bundles) == 0 {
					t.Fatalf("fleet server %d, which the move of turn %d went to, holds no bundle of that turn's chain", to, turn)
				}
			}
		}
	}

	// The ring is back on fleet server 1, in turn 3: the sentinel key of turn
	// 0, and another chain on every custodian's log.
	if primary != 1 || turn != 3 || last.Sentinel != r.servers[0].id() {
		t.Fatalf("the ring ended in turn %d on fleet server %d, its last generation sealed by %s", turn, primary, last.Sentinel)
	}
	for i := 1; i <= 3; i++ {
		chains := map[string]bool{}
		for _, h := range heldOn(t, r.custodians[i-1]) {
			if h.Sentinel == r.servers[0].id() {
				chains[fmt.Sprintf("turn %d", *h.Turn)] = true
			}
		}
		if len(chains) != 2 || !chains["turn 0"] || !chains["turn 3"] {
			t.Fatalf("custodian %d holds shares of fleet server 1's sentinel in %v, want turn 0 and turn 3", i, chains)
		}
	}

	// Custodian one's own copy keeps the chain of each turn in a place of
	// its own — the two that fleet server 1's sentinel sealed among them,
	// each with the generations of its turn. Under the operator's next
	// policy the custodian tends each on from that copy, closed: the policy
	// kept with a chain is the one whose ring its turn is of, and the keeper
	// of turn 0 holds from the copy what the custodian held of that turn.
	s1, c1 := r.servers[0].id(), r.custodians[0]
	names := []string{s1 + "-p7-t0", r.servers[1].id() + "-p7-t1", r.servers[2].id() + "-p7-t2", s1 + "-p7-t3"}
	chains, err := kept.Chains()
	must(t, err)
	if !slices.Equal(chains, slices.Sorted(slices.Values(names))) {
		t.Fatalf("custodian one's copy holds the chains %v, want %v", chains, names)
	}
	records := map[string][]string{}
	for _, name := range names {
		dir, err := kept.Outbox(name)
		must(t, err)
		if records[name] = recordsIn(t, dir); len(records[name]) < 2 {
			t.Fatalf("the copy of the chain %s holds the records %v", name, records[name])
		}
		before, ok, err := kept.Before(name, r.pol.Serial+1, r.operator.Public(), "operator-1")
		must(t, err)
		if !ok || !bytes.Equal(before.Digest(), r.pol.Digest()) {
			t.Fatalf("the policy kept with the chain %s: %v, serial %d", name, ok, before.Serial)
		}
		if _, ok, err := kept.Before(name, r.pol.Serial, r.operator.Public(), "operator-1"); err != nil || ok {
			t.Fatalf("a policy before serial %d kept with the chain %s: %v, %v", r.pol.Serial, name, ok, err)
		}
	}
	if slices.ContainsFunc(records[names[0]], func(rec string) bool { return slices.Contains(records[names[3]], rec) }) {
		t.Fatalf("the chains of turn 0 and of turn 3 hold a generation in common: %v and %v", records[names[0]], records[names[3]])
	}
	if _, ok, err := kept.Before(s1, r.pol.Serial+1, r.operator.Public(), "operator-1"); err != nil || ok {
		t.Fatalf("a policy kept with the chain of fleet server 1's sentinel in no turn: %v, %v", ok, err)
	}
	dir, err := kept.Outbox(names[0])
	must(t, err)
	under := r.turnKeeperConfig(1, 0, 1)
	under.Closed, under.Under, under.Outbox, under.CopyTo = true, r.pol.Serial+1, dir, nil
	k, err := NewKeeper(under)
	must(t, err)
	tend(t, k)
	held, err := k.Held()
	must(t, err)
	var of0 []string
	for _, h := range heldOn(t, c1) {
		if h.Sentinel == s1 && *h.Turn == 0 {
			of0 = append(of0, string(h.KeyID))
		}
	}
	if len(of0) < 2 || !slices.Equal(held, of0) {
		t.Fatalf("under the next policy the keeper of turn 0 holds %v from the copy; custodian one's log has it hold %v of that turn", held, of0)
	}
}

// A chain has a name in a custodian's copy: its sentinel's ID, and under a
// policy that names a fleet the serial of the policy and the turn with it.
// A chain is kept with the policy that seals it, and with no other.
func TestChainCopy_NamesTheChainOfATurn(t *testing.T) {
	r := newRing(t)
	q := newQuorum(t)
	s1 := r.servers[0].id()
	_, primary := q.pol.Sentinel()
	if of := r.pol.RingChain(3); copyName(s1, &of) != s1+"-p7-t3" {
		t.Fatalf("the chain of turn 3 is named %q", copyName(s1, &of))
	}
	if got := copyName(primary, nil); got != primary {
		t.Fatalf("the chain of a sentinel under one standby is named %q", got)
	}
	type turnChain struct {
		sentinel     string
		serial, turn uint64
	}
	for name, want := range map[string]*turnChain{
		s1 + "-p7-t3":                    {s1, 7, 3},
		s1 + "-p12-t0":                   {s1, 12, 0},
		s1:                               nil,
		s1 + "-p7":                       nil,
		s1 + "-t3":                       nil,
		s1 + "-p7-t3-x":                  nil,
		"-p7-t3":                         nil,
		s1 + "-p99999999999999999999-t3": nil,
		s1 + "-p7-t99999999999999999999": nil,
	} {
		sid, serial, turn, ok := ringChain(name)
		if want == nil {
			if ok {
				t.Errorf("%q read as the chain of turn %d of policy serial %d", name, turn, serial)
			}
			continue
		}
		if !ok || sid != want.sentinel || serial != want.serial || turn != want.turn {
			t.Errorf("%q read as %q, serial %d, turn %d, %v", name, sid, serial, turn, ok)
		}
	}
	_, noKey := r.pol.Sentinel()                // the ID of the sentinel key a fleet's policy does not name
	for name, want := range map[string][2]bool{ // sealed by the fleet's policy, by the policy of one standby
		noKey:                             {false, false},
		s1 + "-p7-t3":                     {true, false},
		s1 + "-p8-t0":                     {false, false},
		"sentinel-0000000000000000-p7-t0": {false, false},
		s1:                                {false, false},
		primary:                           {false, true},
		primary + "-p7-t0":                {false, false},
	} {
		if got := [2]bool{r.pol.sealsChain(name), q.pol.sealsChain(name)}; got != want {
			t.Errorf("the chain %q is sealed by the fleet's policy, by the policy of one standby: %v, want %v", name, got, want)
		}
	}
	c, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	must(t, c.KeepPolicy(s1+"-p7-t3", r.pol))
	must(t, c.KeepPolicy(primary, q.pol))
	for name, p := range map[string]Policy{s1: r.pol, s1 + "-p8-t0": r.pol, "sentinel-0000000000000000-p7-t0": r.pol, primary + "-p7-t0": q.pol} {
		if err := c.KeepPolicy(name, p); err == nil || !strings.Contains(err.Error(), "is not one policy serial 7 seals") {
			t.Errorf("a policy kept with the chain %q, which it does not seal: %v", name, err)
		}
	}
	chains, err := c.Chains()
	must(t, err)
	if !slices.Equal(chains, slices.Sorted(slices.Values([]string{s1 + "-p7-t3", primary}))) {
		t.Fatalf("the copy holds the chains %v", chains)
	}
	// A policy put beside a chain it does not seal — by whoever can write
	// in the copy — is not the policy that chain was dealt under.
	kept, err := c.Outbox(s1 + "-p7-t3")
	must(t, err)
	raw, err := os.ReadFile(filepath.Join(kept, "policy-7.json"))
	must(t, err)
	other, err := c.Outbox(s1 + "-p9-t0")
	must(t, err)
	must(t, os.WriteFile(filepath.Join(other, "policy-7.json"), raw, 0o600))
	if _, ok, err := c.Before(s1+"-p9-t0", 10, r.operator.Public(), "operator-1"); err != nil || ok {
		t.Fatalf("the policy of serial 7 taken as the one the chain of turn 0 of serial 9 was dealt under: %v, %v", ok, err)
	}
	if p, ok, err := c.Before(s1+"-p7-t3", 10, r.operator.Public(), "operator-1"); err != nil || !ok || p.Serial != 7 {
		t.Fatalf("the policy the chain of turn 3 of serial 7 was dealt under: %v, %v", ok, err)
	}
}

// An executor under a policy that names a fleet is of one turn of the ring:
// the turn its custodian's own log has, on that turn's primary, with what
// the custodian holds of each fleet server given by Fleet and the server a
// move goes to chosen at the trigger. A decision that is open on the log
// has its move go to the server it names. A turn whose restore is
// confirmed is gone on with, not decided on again; and once the move is
// done the executor is over, and the next is of the next turn.
func TestRingExecutor_IsOfTheTurnOnItsCustodiansLog(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	ctx := context.Background()
	with := func(edit func(*Config)) Config {
		cfg := r.executorConfig(1)
		if edit != nil {
			edit(&cfg)
		}
		return cfg
	}
	refused := func(what string, cfg Config, want string) {
		t.Helper()
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	made := func(what string) *Executor {
		t.Helper()
		ex, err := New(with(nil))
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return ex
	}

	// The two ends of a move are fleet servers, and come by Fleet.
	const byFleet = "Outbox, Primary, StandbyOutbox and StandbySentinel are not given"
	refused("an outbox", with(func(cfg *Config) { cfg.Outbox = t.TempDir() }), byFleet)
	refused("a verifier for the primary", with(func(cfg *Config) { cfg.Primary = r.servers[0].verifier() }), byFleet)
	refused("a standby's outbox", with(func(cfg *Config) { cfg.StandbyOutbox = t.TempDir() }), byFleet)
	refused("a verifier for a standby", with(func(cfg *Config) { cfg.StandbySentinel = r.servers[1].verifier() }), byFleet)
	const needed = "(Fleet), what it verifies a server's report with (Anchors), what chooses the server a move goes to (Chooser) and what reads the operator's stop list (Stop) are required"
	refused("nothing of the fleet's servers", with(func(cfg *Config) { cfg.Fleet = nil }), needed)
	refused("nothing to verify a server's report with", with(func(cfg *Config) { cfg.Anchors = nil }), needed)
	refused("nothing to choose by", with(func(cfg *Config) { cfg.Chooser = nil }), needed)
	refused("nothing to read the operator's stop list by", with(func(cfg *Config) { cfg.Stop = nil }), needed)
	refused("no copy of the primary's outbox", with(func(cfg *Config) {
		cfg.Fleet = func(uint32, uint64) string { return "" }
	}), "was given no copy of the outbox fleet server 1 has in turn 0")
	refused("no copy of the outbox of a server a move may go to", with(func(cfg *Config) {
		inner := cfg.Fleet
		cfg.Fleet = func(server uint32, turn uint64) string {
			if server == 3 {
				return ""
			}
			return inner(server, turn)
		}
	}), "was given no copy of the outbox fleet server 3 has in turn 1")
	refused("no anchors for the fleet's kind of chip", with(func(cfg *Config) {
		cfg.Anchors = func(tee.Provider) *tee.VerifierSpec { return nil }
	}), "the policy pins a simulated fleet server 1, and nothing was given to verify a simulated report with")
	q := newQuorum(t)
	for what, edit := range map[string]func(*Config){
		"what it holds of fleet servers": func(cfg *Config) { cfg.Fleet = r.executorConfig(1).Fleet },
		"anchors for fleet servers":      func(cfg *Config) { cfg.Anchors = simulatedAnchor },
		"a chooser":                      func(cfg *Config) { cfg.Chooser = r.executorConfig(1).Chooser },
		"a reader of the stop list":      func(cfg *Config) { cfg.Stop = r.executorConfig(1).Stop },
	} {
		if _, err := New(q.config(1, edit)); err == nil || !strings.Contains(err.Error(), "names no fleet: its move goes to the standby it names, and neither Fleet, Anchors, Chooser nor Stop is given") {
			t.Errorf("an executor under one standby given %s: %v", what, err)
		}
	}

	// On a log that holds no move the executor is of turn 0, on the fleet's
	// primary, and its move goes nowhere yet.
	ex := made("turn 0")
	if ex.ring == nil || ex.ring.Turn != 0 || ex.ring.Primary != 1 || ex.from.ID != r.servers[0].id() || !ex.from.Pinned || ex.cfg.Outbox != r.outboxOf(1, 0) || ex.to.Server != 0 || ex.to.Sentinel != nil {
		t.Fatalf("the executor of turn 0: ring %+v, from %+v, outbox %s, to %+v", ex.ring, ex.from, ex.cfg.Outbox, ex.to)
	}
	if _, _, err := Resume(with(nil)); err == nil || !strings.Contains(err.Error(), "turn 0 of policy serial 7 has no decision open: there is nothing to go on with") {
		t.Fatalf("an executor that goes on with a turn nothing is decided in: %v", err)
	}
	if _, err := ex.DeclineStandbyTrigger(Trigger{Kind: TriggerCompromise}); err == nil || !strings.Contains(err.Error(), "a trigger on the primary of a turn is decided on") {
		t.Fatalf("a trigger declined for being after a move, under a fleet: %v", err)
	}

	// A trigger with no server for the move to go to is declined, on the
	// record, and the turn is still to be moved.
	trigger := Trigger{Kind: TriggerCompromise, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's report")}
	for to, why := range map[uint32]string{
		0: "no server of the fleet for the move of turn 0 to go to: the drill names no server",
		1: "the move of turn 0 goes to fleet server 1, the primary of that turn",
		9: "names no fleet server of index 9",
	} {
		r.goes.Store(to)
		rep, err := made("turn 0").Failover(ctx, trigger)
		must(t, err)
		if rep.Status != StatusDeclined || rep.Decision == nil || !strings.Contains(rep.Decision.Reason, why) {
			t.Fatalf("a move to fleet server %d: %+v, decision %+v", to, rep, rep.Decision)
		}
	}
	pr, err := ReadProgress(r.pol, c.audit.Events())
	must(t, err)
	if pr.Open != nil || pr.Ring.Turn != 0 || kindsOf(c)[audit_event.KindFailoverDecided] != 3 {
		t.Fatalf("after three declined triggers: open %+v, ring %+v, log %v", pr.Open, pr.Ring, kindsOf(c))
	}

	// A decision open on the log: its move goes to the server it names.
	gen := sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}
	r.decided(c, "d-1", 0, 3)
	ex = made("turn 0, a decision open")
	if ex.to.Server != 3 || ex.to.Sentinel == nil || ex.to.Sentinel.ID != r.servers[2].id() || ex.cfg.StandbyOutbox != r.outboxOf(3, 1) || ex.cfg.StandbySentinel == nil {
		t.Fatalf("the executor of turn 0 with a decision open: to %+v, the outbox of the turn after %s", ex.to, ex.cfg.StandbyOutbox)
	}
	if _, _, err := Resume(with(nil)); err == nil || !strings.Contains(err.Error(), "has not carried out a failover: there is nothing to go on with") {
		t.Fatalf("an executor that goes on with a turn whose restore is not confirmed: %v", err)
	}

	// Its restore confirmed: the turn is gone on with, and nothing is
	// decided beside it.
	const spent = "turn 0 of policy serial 7 already carried out its move (decision d-1): its restore is confirmed, and what is left of the turn is the chain fleet server 3 goes on with"
	r.restoredThere(c, "d-1", gen)
	refused("turn 0, its restore confirmed", with(nil), spent)
	on, pr, err := Resume(with(nil))
	must(t, err)
	if pr.Released == nil || pr.Released.Generation != 4 || on.to.Server != 3 || on.ring.Turn != 0 {
		t.Fatalf("the executor that goes on with turn 0: released %+v, to %+v, ring %+v", pr.Released, on.to, on.ring)
	}
	if _, err := on.Failover(ctx, trigger); err == nil || !strings.Contains(err.Error(), spent) {
		t.Fatalf("a trigger decided on beside a restore confirmed: %v", err)
	}
	if _, open, err := on.TakeUp(ctx, func() *Trigger { return &trigger }); !open || err == nil || !strings.Contains(err.Error(), spent) {
		t.Fatalf("a decision taken up whose restore is confirmed: open %v, %v", open, err)
	}

	// The move done: the executor of turn 0 is over, and the next is of
	// turn 1, on the server the genome went to.
	first := sentinel.SealRecord{Generation: 5, BundleSHA256: strings.Repeat("5", 64), KeyID: "gk-5", SealedAt: r.clock.Now().UTC()}
	r.continued(c, "d-1", 0, 3, gen, first)
	for what, do := range map[string]func() error{
		"decides": func() error { _, err := on.Failover(ctx, trigger); return err },
		"takes a decision up": func() error {
			_, _, err := on.TakeUp(ctx, func() *Trigger { return &trigger })
			return err
		},
	} {
		if err := do(); err == nil || !strings.Contains(err.Error(), "has the ring in turn 1 of policy serial 7, and this executor is of turn 0: its move is done") {
			t.Fatalf("the executor of turn 0 %s after its move: %v", what, err)
		}
	}
	ex = made("turn 1")
	if ex.ring.Turn != 1 || ex.ring.Primary != 3 || ex.from.ID != r.servers[2].id() || ex.cfg.Outbox != r.outboxOf(3, 1) || ex.to.Server != 0 {
		t.Fatalf("the executor of turn 1: ring %+v, from %+v, outbox %s, to %+v", ex.ring, ex.from, ex.cfg.Outbox, ex.to)
	}
}

// Under a policy that names a fleet a custodian releases a share only in
// the move of the turn its ring is in (ADR 0044, decision 2): under the
// decision that is open on its log, to the fleet server that decision
// names. Not to another server of the fleet, not under another decision or
// one that was closed, and not once the move of the turn is done: one turn
// performs at most one move.
func TestRingGate_ReleasesOnlyInTheMoveOfTheTurn(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	var all [][]byte
	for _, s := range r.servers {
		m := s.chip.Measurement()
		all = append(all, m[:])
	}
	allow, err := kms.NewAllowListPolicy("allow-v1", map[tee.Provider][][]byte{tee.ProviderSimulated: all})
	must(t, err)
	gate, err := NewRingGate(allow, r.pol, c.audit.read)
	must(t, err)
	released := func(what string, server uint32, decision string) {
		t.Helper()
		v, err := gate.AuthorizeKeyRelease(tee.ProviderSimulated, all[server-1], ids.DecisionID(decision), []ids.KeyID{"gk-1"})
		if err != nil || !v.Authorized {
			t.Fatalf("%s: a release to fleet server %d under %s: %+v, %v", what, server, decision, v, err)
		}
	}
	refused := func(what string, server uint32, decision, want string) {
		t.Helper()
		v, err := gate.AuthorizeKeyRelease(tee.ProviderSimulated, all[server-1], ids.DecisionID(decision), []ids.KeyID{"gk-1"})
		if err != nil || v.Authorized || !strings.Contains(v.Reason, want) {
			t.Fatalf("%s: a release to fleet server %d under %s: %+v, %v", what, server, decision, v, err)
		}
	}
	if got := gate.PolicyVersion(); got != "allow-v1;failover=7" {
		t.Fatalf("the gate's policy version %q", got)
	}

	refused("nothing decided", 2, "d-1", "no decision is open in turn 0")
	r.decided(c, "d-1", 0, 2)
	released("the decision's server", 2, "d-1")
	refused("another server of the fleet", 3, "d-1", "decision d-1 moves to fleet server 2")
	refused("the primary of the turn", 1, "d-1", "decision d-1 moves to fleet server 2")
	refused("another decision", 2, "d-0", "the decision open in turn 0 is d-1, not d-0")
	r.cameToNothing(c, "d-1", 0)
	refused("a decision closed", 2, "d-1", "no decision is open in turn 0")

	gen := sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}
	r.decided(c, "d-2", 0, 3)
	r.restoredThere(c, "d-2", gen)
	released("the decision's server, its restore confirmed", 3, "d-2")
	refused("the server of the decision before", 2, "d-2", "decision d-2 moves to fleet server 3")
	r.continued(c, "d-2", 0, 3, gen, sentinel.SealRecord{Generation: 5, BundleSHA256: strings.Repeat("5", 64), KeyID: "gk-5", SealedAt: r.clock.Now().UTC()})
	refused("the move of the turn done", 3, "d-2", "no decision is open in turn 1")
	refused("the move of the turn done, to another server", 1, "d-2", "no decision is open in turn 1")

	// The gate of one standby is of a policy that names one, and that of the
	// ring of a policy that names a fleet.
	q := newQuorum(t)
	if _, err := NewRingGate(allow, q.pol, c.audit.read); err == nil || !strings.Contains(err.Error(), "names no fleet: its release is narrowed to its standby by NewGate") {
		t.Errorf("a ring gate under one standby: %v", err)
	}
	if _, err := NewRingGate(allow, r.pol, nil); err == nil || !strings.Contains(err.Error(), "this custodian's audit log are required") {
		t.Errorf("a ring gate with no log: %v", err)
	}
	if _, err := NewRingGate(nil, r.pol, c.audit.read); err == nil || !strings.Contains(err.Error(), "a release policy and this custodian's audit log are required") {
		t.Errorf("a ring gate with no release policy: %v", err)
	}
	for server := uint32(1); server <= 3; server++ {
		if v, err := NewGate(allow, r.pol).AuthorizeKeyRelease(tee.ProviderSimulated, all[server-1], "d-2", []ids.KeyID{"gk-1"}); err != nil || v.Authorized {
			t.Errorf("the gate of one standby under a fleet released to fleet server %d: %+v, %v", server, v, err)
		}
	}
}

// moved has the custodians named decide on what they see of the primary of
// the turn the ring is in, release their shares to the server the drill
// chose, and confirm its restore: each one's executor, what it released,
// and the generation restored.
func (r *ring) moved(ctx context.Context, which ...int) (map[int]*Executor, map[int]Released, *GenomeReport) {
	r.t.Helper()
	type ran struct {
		i   int
		rep Report
		err error
	}
	exs, done := map[int]*Executor{}, make(chan ran, len(which))
	for _, i := range which {
		ex, err := New(r.executorConfig(i))
		must(r.t, err)
		exs[i] = ex
		go func(i int) {
			rep, err := ex.Run(ctx)
			done <- ran{i, rep, err}
		}(i)
	}
	released := map[int]Released{}
	var genome *GenomeReport
	for range which {
		d := <-done
		must(r.t, d.err)
		if d.rep.Status != StatusRestored || d.rep.Genome == nil {
			r.t.Fatalf("custodian %d's move %+v", d.i, d.rep)
		}
		rel, err := ReleasedBy(d.rep)
		must(r.t, err)
		released[d.i], genome = rel, d.rep.Genome
	}
	return exs, released, genome
}

// The move of a turn is done when the server it went to goes on: its
// sentinel seals, in the turn after, under the words of as many custodians
// as give a key back (ADR 0044, decision 2). A restore confirmed is not
// that. What the server's key seals in another turn, in no turn, or under
// the word of one custodian is no move: nobody records it, and nobody
// follows it. When the decision's life runs out the custodian closes it —
// the server restored and did not go on —, gives that server no word more,
// and the turn is still to be moved: on the alarm that stands the
// custodians decide again, the genome goes to another server, which goes
// on under their words, and a custodian that released nothing follows it
// there, past what the first server sealed.
func TestRing_AServerThatDoesNotGoOnLeavesTheTurnToBeMoved(t *testing.T) {
	r := newRing(t)
	// These custodians' registries verify no kind of chip: a fleet server is
	// verified by what its entry in the policy builds, at the release and at
	// the receipt, and by nothing a custodian holds beside it.
	r.registry = tee.NewRegistryOf(map[tee.Provider]tee.Verifier{})
	ctx := context.Background()
	endpoint := func(i int) string { return r.pol.Custody.Custodians[i-1].Endpoint }

	// Turn 0 on fleet server 1: two generations, and a compromise.
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := map[int]*Keeper{}
	for i := 1; i <= 3; i++ {
		ks[i] = r.turnKeeper(i, 0, 1)
		words.answer(endpoint(i), ks[i])
	}
	tend(t, ks[1], ks[2], ks[3])
	canary, results := r.primary(1, 0, r.state, "", words)
	r.heard(1, 0, ks)
	r.sealed(1, 0, 0)
	tend(t, ks[1], ks[2], ks[3])
	r.wordsTaken(1, 0, ks)
	writeModel(t, r.state, "weights v2", 1.5, -2)
	last := r.sealed(1, 0, 1)
	tend(t, ks[1], ks[2], ks[3])
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of turn 0 ended %+v", res)
	}

	// The move goes to fleet server 2: custodians one and three release, and
	// the server restores.
	restores := r.receives(2, 0, 1)
	r.goes.Store(2)
	exs, released, genome := r.moved(ctx, 1, 3)
	restored, parent := filepath.Join(restores, genome.KeyID), filepath.Join(r.outboxOf(1, 0), genome.Bundle)
	in := sentinel.RingTurn{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), Turn: 1}
	from, err := r.pol.sentinelOf(1)
	must(t, err)
	own, err := r.pol.sentinelOf(2)
	must(t, err)
	sets := OwnSet(r.pol, r.verifiers)

	// Custodian one gives the server its word of turn 1. Four sentinels
	// under the server's key go on from the restored tree, the drill's,
	// each in an outbox of its own, as the server should not have gone on:
	// one in turn 2, one in no turn, one in turn 1 under another policy of
	// the serial, and one in turn 1 whose generation is dealt as under the
	// word of custodian one alone. The sentinels of a turn go on under the
	// lease (ADR 0045, decision 5): custodian three, made over, gives each
	// of them a word of its turn and policy, and custodian one too, where
	// its keeper gives none.
	next := map[int]*Keeper{1: r.turnKeeper(1, 1, 2)}
	tend(t, next[1])
	one := &keeperWords{keepers: map[string]*Keeper{}}
	one.answer(endpoint(1), next[1])
	restoredGen := wordOf(t, next[1].Word()).Restored
	madeOver := func(p Policy, outbox string, turn uint64, from ...int) *wordsOf {
		w := &wordsOf{p: p, outbox: outbox, sentinel: r.servers[1].key.Public(), keepers: map[string]*Keeper{}, of: map[string]*custodian{}, said: map[string][]byte{},
			edit: func(w *sentinel.Word) {
				w.Turn, w.Primary, w.Sentinel, w.Restored = &turn, 2, r.servers[1].id(), restoredGen
			}}
		for _, i := range from {
			w.keepers[endpoint(i)], w.of[endpoint(i)] = map[int]*Keeper{1: next[1], 3: ks[3]}[i], r.custodians[i-1]
		}
		return w
	}
	ofTurn2, err := r.pol.RingSentinelCustody(r.machineVerifiers(), 2, 2)
	must(t, err)
	ofNoTurn, err := r.pol.sentinelCustody(r.machineVerifiers())
	must(t, err)
	ofNoTurn.Continues = true
	underOneWord, err := r.pol.RingSentinelCustody(r.machineVerifiers(), 1, 2)
	must(t, err)
	underOneWord.WordsBeforeFirstSeal = 1
	another := r.pol
	another.Schema, another.Signature = "", nil
	another.NotAfter = another.NotAfter.Add(time.Hour)
	another, err = Sign(another, r.operator)
	must(t, err)
	ofAnother, err := another.RingSentinelCustody(r.machineVerifiers(), 1, 2)
	must(t, err)
	inTurn2, inNoTurn, underAnother := t.TempDir(), t.TempDir(), t.TempDir()
	asks := map[string]sentinel.WordSource{
		inTurn2:          madeOver(r.pol, inTurn2, 2, 1, 3),
		inNoTurn:         one,
		underAnother:     madeOver(another, underAnother, 1, 1, 3),
		r.outboxOf(2, 1): wordsBy{endpoint(1): one, endpoint(3): madeOver(r.pol, r.outboxOf(2, 1), 1, 3)},
	}
	for outbox, custody := range map[string]*sentinel.CustodyConfig{inTurn2: ofTurn2, inNoTurn: ofNoTurn, underAnother: ofAnother, r.outboxOf(2, 1): underOneWord} {
		custody.Ask, custody.AskEvery, custody.Lineage = asks[outbox], 5*time.Millisecond, r.lineageOf()
		if custody != underOneWord {
			custody.WordsBeforeFirstSeal = 0 // these three take no word of turn 1 under this policy
		}
		r.sentinelOf(2, outbox, restored, parent, custody)
	}
	r.heard(2, 1, next)
	r.wordsTaken(2, 1, next)
	writeModel(t, restored, "weights the server sealed without the custodians", 1.5, -2)
	r.dealtUnderOneWord(2, r.outboxOf(2, 1), r.sealedIn(2, r.outboxOf(2, 1), last.Generation+1), 1, 1, 3)
	for outbox, want := range map[string][2]string{
		inTurn2:  {"is sealed in turn 2 of policy serial 7", "is sealed in turn 2 of policy serial 7"},
		inNoTurn: {"names no turn; it is to be sealed in turn 1 of policy serial 7", "names no turn; it is to be sealed in turn 1 of policy serial 7"},
		underAnother: {"is sealed in turn 1 of policy serial 7 (policy " + hex.EncodeToString(another.Digest())[:12] + "); it is to be sealed in turn 1 of policy serial 7 (policy " + in.PolicySHA256[:12] + ")",
			"is sealed in turn 1 of policy serial 7 (policy " + hex.EncodeToString(another.Digest())[:12] + ")"},
		r.outboxOf(2, 1): {"the words of 1 custodian(s) of turn 1, naming generation 1 as the one restored, stand beside its shares; the move is done under the words of 2",
			"the words of 1 machine(s) of the set it was dealt to"},
	} {
		r.sealedIn(2, outbox, last.Generation+1)
		// No move for a custodian that released: the record is set aside.
		c, rejected, err := findCustodianContinuation(outbox, r.pol, own, &in, released[1], sets, r.servers[1].sentinelVerifier())
		if err != nil || c != nil || rejected == nil || !strings.Contains(rejected.Reason, want[0]) {
			t.Fatalf("what fleet server 2 sealed in %s, for a custodian that released: %+v, set aside %+v, %v", outbox, c, rejected, err)
		}
		// And none for one that would follow.
		f, rejected, err := findFollowing(r.outboxOf(1, 0), outbox, r.pol, from, own, &in, sets, nil, r.servers[0].sentinelVerifier(), r.servers[1].sentinelVerifier())
		if err != nil || f != nil || rejected == nil || !strings.Contains(rejected.Reason, want[1]) {
			t.Fatalf("what fleet server 2 sealed in %s, for a custodian that would follow: %+v, set aside %+v, %v", outbox, f, rejected, err)
		}
	}
	// Recorded as given, a generation of another turn is refused too.
	wrong, _, err := sentinel.ReadRecord(inTurn2, last.Generation+1, r.servers[1].key.Public())
	must(t, err)
	if _, err := exs[1].RecordContinuation(Continuation{Record: wrong}, released[1]); err == nil || !strings.Contains(err.Error(), "is sealed in turn 2 of policy serial 7") {
		t.Fatalf("a generation of turn 2 recorded as the move of turn 0: %v", err)
	}
	follower, err := New(r.executorConfig(2))
	must(t, err)
	if rep, ok, err := follower.FollowIfCarriedOut(); err != nil || ok {
		t.Fatalf("custodian two follows what fleet server 2 sealed under one word: %+v, %v", rep, err)
	}
	// Its host, looking outside its log, finds nothing to follow either, and
	// sets aside what the executor does.
	tookByTwo := func(rec sentinel.SealRecord) bool { return tookByLog(r.custodians[1].audit.Events(), rec) }
	if f, rejected, err := r.pol.FindRingFollowing(Ring{Turn: 0, Primary: 1}, r.executorConfig(2).Fleet, sets, tookByTwo, simulatedAnchor); err != nil || f != nil || rejected == nil || !strings.Contains(rejected.Reason, "the words of 1 machine(s) of the set it was dealt to") {
		t.Fatalf("custodian two's host looks for a move to follow: %+v, set aside %+v, %v", f, rejected, err)
	}

	// The custodians wait for the server as long as their decisions live,
	// and no longer.
	waited := make(chan error, 2)
	for _, i := range []int{1, 3} {
		go func(i int) {
			_, err := exs[i].Continue(ctx, released[i])
			waited <- err
		}(i)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-waited:
		t.Fatalf("a custodian stopped waiting for the server while its decision lives: %v", err)
	default:
	}
	r.pass(r.life() + time.Second)
	for range 2 {
		if err := <-waited; !errors.Is(err, ErrDidNotGoOn) {
			t.Fatalf("a custodian whose decision ran out while the server did not go on: %v", err)
		}
	}
	for _, i := range []int{1, 3} {
		c := r.custodians[i-1]
		pr, err := ReadProgress(r.pol, c.audit.Events())
		must(t, err)
		if pr.Open != nil || pr.Released != nil || pr.Ring.Turn != 0 || pr.Ring.Primary != 1 || len(pr.Ring.Moves) != 0 {
			t.Fatalf("custodian %d's log after the decision ran out: open %+v, released %+v, ring %+v", i, pr.Open, pr.Released, pr.Ring)
		}
		var closed notCompletedPayload
		for _, e := range c.audit.Events() {
			if e.Kind == audit_event.KindFailoverNotCompleted {
				must(t, json.Unmarshal(e.Payload, &closed))
			}
		}
		if closed.Turn == nil || *closed.Turn != 0 || !strings.Contains(closed.Reason, "fleet server 2 restored generation 1 and its sentinel did not go on from it") || !strings.Contains(closed.Reason, "the move of turn 0 is not done") {
			t.Fatalf("custodian %d closed its decision as %+v", i, closed)
		}
		// Waited for again, there is nothing to wait for.
		if _, err := exs[i].Continue(ctx, released[i]); err == nil || !strings.Contains(err.Error(), "holds no open decision") {
			t.Fatalf("custodian %d waits again for the server of a decision closed: %v", i, err)
		}
	}
	// The server is given custodian one's word no more.
	next[1].Changed()
	if err := next[1].Tend(ctx); err == nil || !strings.Contains(err.Error(), "turn 1 has no chain for a custodian to tend") || next[1].Word() != nil {
		t.Fatalf("custodian one's keeper of turn 1 on fleet server 2, its decision closed: %v, word %s", err, next[1].Word())
	}

	// The turn is still to be moved, and the alarm stands: the custodians
	// decide again, and the genome goes to fleet server 3, which goes on
	// under the words of the two.
	restores = r.receives(3, 0, 1)
	r.goes.Store(3)
	exs, released, genome = r.moved(ctx, 1, 3)
	if genome.Generation != last.Generation || genome.BundleSHA256 != last.BundleSHA256 {
		t.Fatalf("the generation moved the second time: %+v", genome)
	}
	restored = filepath.Join(restores, genome.KeyID)
	next = map[int]*Keeper{}
	two := &keeperWords{keepers: map[string]*Keeper{}}
	for _, i := range []int{1, 3} {
		next[i] = r.turnKeeper(i, 1, 3)
		tend(t, next[i])
		two.answer(endpoint(i), next[i])
	}
	// Before fleet server 3 seals, its host finds nothing outside the log,
	// and a look under it records nothing.
	if c, rejected, err := r.pol.FindRingContinuation(r.executorConfig(1).Fleet(3, 1), 0, 3, released[1], sets, r.servers[2].sentinelVerifier()); err != nil || c != nil || rejected != nil {
		t.Fatalf("custodian one's host looks for the move before fleet server 3 sealed: %+v, set aside %+v, %v", c, rejected, err)
	}
	if cr, done, aside, err := exs[1].ContinueOnce(released[1]); err != nil || done || aside != nil || cr.Generation != 0 || kindsOf(r.custodians[0])[audit_event.KindChainContinued] != 0 {
		t.Fatalf("custodian one looks once before fleet server 3 sealed: %+v, done %t, set aside %+v, %v", cr, done, aside, err)
	}
	canary, results = r.primary(3, 1, restored, parent, two)
	r.heard(3, 1, next)
	r.wordsTaken(3, 1, next)
	first := r.sealed(3, 1, last.Generation+1)
	// Its host finds the first record of turn 1 outside the log, as the
	// executor does; and custodian one records it in one look under it.
	for _, i := range []int{1, 3} {
		c, rejected, err := r.pol.FindRingContinuation(r.executorConfig(i).Fleet(3, 1), 0, 3, released[i], sets, r.servers[2].sentinelVerifier())
		if err != nil || c == nil || rejected != nil || c.Record.Generation != first.Generation || c.Record.BundleSHA256 != first.BundleSHA256 {
			t.Fatalf("custodian %d's host looks for the move once fleet server 3 sealed: %+v, set aside %+v, %v", i, c, rejected, err)
		}
	}
	if cr, done, aside, err := exs[1].ContinueOnce(released[1]); err != nil || !done || aside != nil || cr.Generation != first.Generation || kindsOf(r.custodians[0])[audit_event.KindChainContinued] != 1 {
		t.Fatalf("custodian one looks once after fleet server 3 sealed: %+v, done %t, set aside %+v, %v", cr, done, aside, err)
	}
	for _, i := range []int{1, 3} {
		cr, err := exs[i].Continue(ctx, released[i])
		must(t, err)
		if cr.Generation != first.Generation || cr.BundleSHA256 != first.BundleSHA256 || cr.Sentinel != r.servers[2].id() {
			t.Fatalf("custodian %d recorded the move as %+v", i, cr)
		}
		// Asked again, it records nothing twice; and another generation is no
		// second move of the turn.
		again, err := exs[i].Continue(ctx, released[i])
		must(t, err)
		if again.AuditID != cr.AuditID || kindsOf(r.custodians[i-1])[audit_event.KindChainContinued] != 1 {
			t.Fatalf("custodian %d recorded the move twice: %+v, %+v", i, cr, again)
		}
		another := first
		another.BundleSHA256 = strings.Repeat("f", 64)
		if _, err := exs[i].RecordContinuation(Continuation{Record: another}, released[i]); err == nil || !strings.Contains(err.Error(), "already records the move of turn 0 as done with generation 2") {
			t.Fatalf("custodian %d recorded another generation as the move of the turn: %v", i, err)
		}
	}
	// Custodian two's host finds the move to follow outside its log — to
	// fleet server 3, past what server 2 sealed —; and custodian two follows
	// it.
	if f, rejected, err := r.pol.FindRingFollowing(Ring{Turn: 0, Primary: 1}, r.executorConfig(2).Fleet, sets, tookByTwo, simulatedAnchor); err != nil || f == nil || rejected != nil || f.Server != 3 || f.Record.Generation != first.Generation || f.Record.BundleSHA256 != first.BundleSHA256 {
		t.Fatalf("custodian two's host looks for a move to follow once fleet server 3 went on: %+v, set aside %+v, %v", f, rejected, err)
	}
	follower, err = New(r.executorConfig(2))
	must(t, err)
	rep, ok, err := follower.FollowIfCarriedOut()
	must(t, err)
	if !ok || rep.Status != StatusFollowed || rep.Continued == nil || rep.Continued.Sentinel != r.servers[2].id() || rep.Continued.Generation != first.Generation || len(rep.Continued.FollowedBy) != 2 {
		t.Fatalf("custodian two follows %+v, continued %+v", rep, rep.Continued)
	}
	// Asked again by an executor of the turn that is over, the following
	// is the one on record.
	again, ok, err := follower.FollowIfCarriedOut()
	must(t, err)
	if !ok || again.Continued.AuditID != rep.Continued.AuditID || kindsOf(r.custodians[1])[audit_event.KindChainContinued] != 1 {
		t.Fatalf("custodian two follows a second time: %+v, %+v", rep.Continued, again.Continued)
	}
	for i := 1; i <= 3; i++ {
		pr, err := ReadProgress(r.pol, r.custodians[i-1].audit.Events())
		must(t, err)
		if pr.Ring.Turn != 1 || pr.Ring.Primary != 3 || len(pr.Ring.Moves) != 1 || pr.Ring.Moves[0].From != 1 || pr.Ring.Moves[0].To != 3 || pr.Open != nil {
			t.Fatalf("custodian %d's log after the move: ring %+v, open %+v", i, pr.Ring, pr.Open)
		}
	}
	if got := kindsOf(r.custodians[0]); got[audit_event.KindFailoverDecided] != 2 || got[audit_event.KindFailoverNotCompleted] != 1 {
		t.Fatalf("custodian one's log: %v", got)
	}

	// Turn 1 goes on, on fleet server 3. What another key sealed in another
	// turn is no generation for a move of turn 1 to leave from: beside the
	// outbox of server 3, the generation server 2 sealed in turn 2 is the
	// parent of nothing a custodian follows, and is not looked at.
	r.wordsTaken(3, 1, next)
	writeModel(t, restored, "weights trained on fleet server 3", 1.5, -2)
	newest := r.sealed(3, 1, first.Generation+1)
	third, err := r.pol.sentinelOf(3)
	must(t, err)
	if f, rejected, err := findFollowing(inTurn2, r.outboxOf(3, 1), r.pol, own, third, &in, sets, nil, r.servers[1].sentinelVerifier(), r.servers[2].sentinelVerifier()); err != nil || f != nil || rejected != nil {
		t.Fatalf("a move followed from a generation of another turn: %+v, set aside %+v, %v", f, rejected, err)
	}

	// A share that does not open is found in the turn it is of. An intruder
	// trips the sentinel of turn 1; custodian one, which has not taken the
	// newest generation, holds it to its checks for a move, finds that its
	// envelope does not open, and records the fault — in turn 1, where its
	// keeper of that turn reads it as its own chain's and finds it no second
	// time.
	c1 := r.custodians[0]
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of turn 1 ended %+v", res)
	}
	dealtSpoiled(t, r.servers[2].key, r.servers[2].watch, r.outboxOf(3, 1), newest, 1)
	ex, err := New(r.executorConfig(1))
	must(t, err)
	w, err := NewRingWatcher(r.pol, *ex.ring, r.outboxOf(3, 1), r.clock.Now, simulatedAnchor)
	must(t, err)
	trigger := w.Observe()
	if trigger == nil {
		t.Fatal("no trigger on the compromise of turn 1")
	}
	if _, err := ex.vouchKey(ctx, *trigger, ids.KeyID(newest.KeyID)); err == nil || !finding(err) {
		t.Fatalf("a share of turn 1 that does not open: %v", err)
	}
	faults := faultsOn(t, c1)
	if len(faults) != 1 || faults[0].Generation != newest.Generation || faults[0].Turn == nil || *faults[0].Turn != 1 || faults[0].Sentinel != r.servers[2].id() {
		t.Fatalf("the faults on custodian one's log: %+v", faults)
	}
	next[1].Changed()
	tend(t, next[1])
	if got := faultsOn(t, c1); len(got) != 1 {
		t.Fatalf("custodian one's keeper of turn 1 found the fault a second time: %+v", got)
	}
	if w := wordOf(t, next[1].Word()); len(w.Faults) != 1 || w.Faults[0].Generation != newest.Generation {
		t.Fatalf("custodian one's word of turn 1: %+v", w)
	}
}

// One turn performs at most one move, and a custodian's log holds it once
// (ADR 0044, decision 2). A decision whose life ran out is closed at the
// next trigger — with a restore confirmed, as one whose server did not go
// on. A custodian follows nobody to the server of a restore it confirmed
// itself, nor to the primary of the turn, nor by fewer words than give a
// key back; it follows the others to another server, and its own decision
// is closed. Once the move is on the log it is followed again as recorded,
// another is refused, and the custodian's own decision is gone on with no
// more.
func TestRingExecutor_RecordsTheOneMoveOfItsTurn(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	ctx := context.Background()
	gen := sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}
	first := func(server uint32, sum string) sentinel.SealRecord {
		rec := sentinel.SealRecord{Generation: 5, BundleSHA256: strings.Repeat(sum, 64), ParentBundleSHA256: gen.BundleSHA256, KeyID: "gk-5", SealedAt: r.clock.Now().UTC(),
			Custody: &sentinel.Custody{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), Turn: turnOf(1)}}
		if int(server) <= len(r.servers) {
			rec.Sentinel = r.servers[server-1].id()
		}
		return rec
	}
	by := []FollowedWord{{Index: 2, Custodian: "custodian-2", WordSHA256: []byte{2}}, {Index: 3, Custodian: "custodian-3", WordSHA256: []byte{3}}}
	following := func(server uint32, sum string, by []FollowedWord) Following {
		return Following{Continuation: Continuation{Record: first(server, sum)}, Parent: Released{Generation: gen.Generation, BundleSHA256: gen.BundleSHA256}, By: by, Server: server}
	}
	closed := func() []notCompletedPayload {
		t.Helper()
		var out []notCompletedPayload
		for _, e := range c.audit.Events() {
			if e.Kind == audit_event.KindFailoverNotCompleted {
				var p notCompletedPayload
				must(t, json.Unmarshal(e.Payload, &p))
				out = append(out, p)
			}
		}
		return out
	}
	declined := func(ex *Executor) {
		t.Helper()
		rep, err := ex.Failover(ctx, Trigger{Kind: TriggerCompromise, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's report")})
		must(t, err)
		if rep.Status != StatusDeclined {
			t.Fatalf("a trigger with no server to go to: %+v", rep)
		}
	}

	// The primary's sentinel reports a compromise, and the server the move
	// goes to answers nothing: the custodian comes to it for as long as its
	// decision lives, then closes it — no restore there —, and the turn is
	// still to be moved.
	r.servers[0].compromise(t, r.outboxOf(1, 0), r.clock.Now().UTC(), r.under(0))
	r.goes.Store(2)
	cfg := r.executorConfig(1)
	stop, untaken := cfg.Stop, "no share released, and no word on the generation: this custodian comes again"
	var once sync.Once
	cfg.Stop = func() (revocation.List, error) { // with which each of its looks begins
		if strings.Contains(c.log.String(), untaken) {
			once.Do(func() { r.pass(r.life() + time.Second) })
		}
		return stop()
	}
	ex, err := New(cfg)
	must(t, err)
	type ran struct {
		rep Report
		err error
	}
	ended := make(chan ran, 1)
	go func() {
		rep, err := ex.Run(ctx)
		ended <- ran{rep, err}
	}()
	out := <-ended
	must(t, out.err)
	if out.rep.Status != StatusNotCompleted || !strings.Contains(out.rep.Error, "no confirmed restore on fleet server 2 within") || !strings.Contains(out.rep.Error, "the move of turn 0 is not done") {
		t.Fatalf("a move to a server that answers nothing: %+v", out.rep)
	}
	if was := closed(); len(was) != 1 || was[0].Turn == nil || *was[0].Turn != 0 || was[0].DecisionID != out.rep.Decision.DecisionID {
		t.Fatalf("the decision with no restore was closed as %+v", was)
	}
	r.goes.Store(0)

	// A decision nobody carried out, and its life ran out: closed at the
	// next trigger, in its turn. The trigger is declined — the drill names
	// no server —, and its record names none: not the server the decision
	// before moved to.
	r.decided(c, "d-1", 0, 2)
	r.pass(r.life() + time.Second)
	ex, err = New(r.executorConfig(1))
	must(t, err)
	if ex.to.Server != 2 {
		t.Fatalf("the executor of a decision open: to %+v", ex.to)
	}
	declined(ex)
	if was := closed(); len(was) != 2 || was[1].DecisionID != "d-1" || was[1].Turn == nil || *was[1].Turn != 0 || !strings.Contains(was[1].Reason, "its life ran out while this custodian was not carrying it out") {
		t.Fatalf("the decision nobody carried out was closed as %+v", was)
	}
	events := c.audit.Events()
	var last decidedPayload
	must(t, json.Unmarshal(events[len(events)-1].Payload, &last))
	if last.Decision != DecisionDeclined || last.Turn == nil || *last.Turn != 0 || last.Server != 0 || last.StandbyEndpoint != "" || last.StandbyKind != "" {
		t.Fatalf("the record of the trigger declined: %+v", last)
	}
	// One whose restore was confirmed: its server did not go on.
	r.decided(c, "d-2", 0, 2)
	r.restoredThere(c, "d-2", gen)
	r.pass(r.life() + time.Second)
	on, _, err := Resume(r.executorConfig(1))
	must(t, err)
	declined(on)
	if was := closed(); len(was) != 3 || was[2].DecisionID != "d-2" || was[2].Turn == nil || *was[2].Turn != 0 ||
		!strings.Contains(was[2].Reason, "fleet server 2 restored generation 4 and its sentinel did not go on from it") {
		t.Fatalf("the decision whose server did not go on was closed as %+v", was)
	}

	// A restore this custodian confirmed on fleet server 3. The server of a
	// decision that was closed is not waited for beside it.
	r.decided(c, "d-3", 0, 3)
	r.restoredThere(c, "d-3", gen)
	on, _, err = Resume(r.executorConfig(1))
	must(t, err)
	soon, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, err = on.Continue(soon, Released{DecisionID: "d-2", Generation: gen.Generation, BundleSHA256: gen.BundleSHA256})
	cancel()
	if err == nil || !strings.Contains(err.Error(), "holds no open decision d-2 with a confirmed restore") {
		t.Fatalf("the server of a decision closed waited for beside the one open: %v", err)
	}
	for what, c := range map[string]struct {
		f    Following
		want string
	}{
		"to the server of its own restore": {following(3, "a", by), "this custodian confirmed the restore of generation 4 on fleet server 3 itself (decision d-3): it goes on from that"},
		"to the primary of the turn":       {following(1, "a", by), "the move of turn 0 is followed to fleet server 1, the primary of that turn"},
		"to a server the fleet has not":    {following(9, "a", by), "names no fleet server of index 9"},
		"by the word of one custodian":     {following(2, "a", by[:1]), "the words of 1 custodian(s) are fewer than the policy's threshold of 2"},
	} {
		if _, err := on.Follow(c.f); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("followed %s: %v", what, err)
		}
	}
	if got := kindsOf(c)[audit_event.KindChainContinued]; got != 0 {
		t.Fatalf("%d moves on the log, and none was followed", got)
	}

	// The others went on at fleet server 2: this custodian follows them
	// there, and its own decision — which moved to server 3 — is closed.
	cr, err := on.Follow(following(2, "a", by))
	must(t, err)
	if cr.Sentinel != r.servers[1].id() || cr.Generation != 5 || len(cr.FollowedBy) != 2 {
		t.Fatalf("followed to fleet server 2: %+v", cr)
	}
	if was := closed(); len(was) != 4 || was[3].DecisionID != "d-3" || was[3].Turn == nil || *was[3].Turn != 0 ||
		!strings.Contains(was[3].Reason, "fleet server 2 restored generation 4 and goes on in turn 1, and this custodian's decision moved to fleet server 3") {
		t.Fatalf("the decision that moved elsewhere was closed as %+v", was)
	}
	pr, err := ReadProgress(r.pol, c.audit.Events())
	must(t, err)
	if pr.Ring.Turn != 1 || pr.Ring.Primary != 2 || pr.Open != nil || len(pr.Ring.Moves) != 1 || pr.Ring.Moves[0].To != 2 || !pr.Ring.Moves[0].DecisionID.IsZero() {
		t.Fatalf("the log after the following: ring %+v, open %+v", pr.Ring, pr.Open)
	}

	// The move is on the log, once.
	again, err := on.Follow(following(2, "a", by))
	must(t, err)
	if again.AuditID != cr.AuditID || kindsOf(c)[audit_event.KindChainContinued] != 1 {
		t.Fatalf("followed twice: %+v, %+v", cr, again)
	}
	const done = "already records the move of turn 0 as done with generation 5"
	if _, err := on.Follow(following(2, "b", by)); err == nil || !strings.Contains(err.Error(), done) {
		t.Fatalf("another generation followed as the move of the turn: %v", err)
	}
	if _, err := on.Follow(following(3, "a", by)); err == nil || !strings.Contains(err.Error(), done) {
		t.Fatalf("the move of the turn followed to another server: %v", err)
	}
	own := Released{DecisionID: "d-3", Generation: gen.Generation, BundleSHA256: gen.BundleSHA256}
	for what, rec := range map[string]sentinel.SealRecord{"another generation": first(3, "c"), "the generation followed": first(2, "a")} {
		if _, err := on.RecordContinuation(Continuation{Record: rec}, own); err == nil || !strings.Contains(err.Error(), done) {
			t.Fatalf("%s recorded under its own decision beside the move followed: %v", what, err)
		}
	}
	if _, err := on.Continue(ctx, own); err == nil || !strings.Contains(err.Error(), "has the move of turn 0 done on fleet server 2") || !strings.Contains(err.Error(), "and not under decision d-3") {
		t.Fatalf("its own decision gone on with beside the move followed: %v", err)
	}
	if got := kindsOf(c)[audit_event.KindChainContinued]; got != 1 {
		t.Fatalf("%d moves of turn 0 on the log", got)
	}
}

// What a custodian's host looks with outside its log under a fleet is of
// a fleet: under a policy that names one standby its move is looked for
// with FindCustodianContinuation and FindFollowing. And a move goes to a
// server of the fleet, and to no other.
func TestRingFinders_AreOfAPolicyThatNamesAFleet(t *testing.T) {
	q := newQuorum(t)
	released := Released{DecisionID: "d-1", Generation: 1, BundleSHA256: strings.Repeat("a", 64)}
	if _, _, err := q.pol.FindRingContinuation(t.TempDir(), 0, 2, released, OwnSet(q.pol, q.verifiers), nil); err == nil || !strings.Contains(err.Error(), "names no fleet: its move goes to the standby it names") {
		t.Errorf("a move of the ring looked for under a policy that names one standby: %v", err)
	}
	if _, _, err := q.pol.FindRingFollowing(Ring{}, func(uint32, uint64) string { return t.TempDir() }, OwnSet(q.pol, q.verifiers), nil, simulatedAnchor); err == nil || !strings.Contains(err.Error(), "names no fleet: its move goes to the standby it names") {
		t.Errorf("a move of the ring to follow under a policy that names one standby: %v", err)
	}
	r := newRing(t)
	if _, _, err := r.pol.FindRingContinuation(r.outboxOf(2, 1), 0, 9, released, OwnSet(r.pol, r.verifiers), r.servers[1].sentinelVerifier()); err == nil || !strings.Contains(err.Error(), "names no fleet server of index 9") {
		t.Errorf("a move of the ring looked for on a server the fleet does not have: %v", err)
	}
}
