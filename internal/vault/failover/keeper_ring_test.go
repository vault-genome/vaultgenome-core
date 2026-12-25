// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// Under a policy that names a fleet a keeper tends the chain of one turn of
// the ring, and is of that turn by its custodian's own log, not by what it
// is told (ADR 0044, decision 2). It tends the chain of the turn the ring
// is in, on that turn's primary; closed, the chain of a turn whose move is
// done; and the chain of the turn after, on the server its custodian's
// open decision moves to, once the restore there is confirmed — that
// server's sentinel seals under the custodians' words, and is given this
// one's for as long as the decision stands open. A keeper whose turn is
// over says nothing more. Every word names the turn, the first word of a
// turn offers a key no word offered before, and in a turn above 0 the word
// names the generation the chain goes on from, as the log has it.
func TestRingKeeper_IsOfATurnByItsCustodiansLog(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	ctx := context.Background()
	with := func(turn uint64, server uint32, edit func(*KeeperConfig)) KeeperConfig {
		t.Helper()
		cfg := r.turnKeeperConfig(1, turn, server)
		if edit != nil {
			edit(&cfg)
		}
		return cfg
	}
	refused := func(what string, cfg KeeperConfig, want string) {
		t.Helper()
		if _, err := NewKeeper(cfg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	made := func(what string, cfg KeeperConfig) *Keeper {
		t.Helper()
		k, err := NewKeeper(cfg)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return k
	}
	over := func(what string, k *Keeper, want string) {
		t.Helper()
		k.Changed()
		if err := k.Tend(ctx); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: a pass gave %v", what, err)
		}
		if k.Word() != nil {
			t.Fatalf("%s: the keeper still gives a word", what)
		}
	}
	closed := func(cfg *KeeperConfig) { cfg.Closed = true }
	keys := func() int { return len(r.store(c).Keys()) }

	// What a keeper is told under a fleet, and what it is not given.
	refused("no turn", with(0, 1, func(cfg *KeeperConfig) { cfg.Turn = nil }), "was told no turn")
	const byTheLog = "neither Continued nor Restored is given"
	refused("as of a chain a standby continues", with(0, 1, func(cfg *KeeperConfig) { cfg.Continued = true }), byTheLog)
	refused("told what its chain goes on from", with(0, 1, func(cfg *KeeperConfig) {
		cfg.Restored = &sentinel.RestoredGeneration{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}
	}), byTheLog)
	const pinned = "it is given what verifies a report of its kind (Anchors), and no verifier ready made (Primary)"
	refused("a verifier ready made", with(0, 1, func(cfg *KeeperConfig) { cfg.Primary = r.servers[0].verifier() }), pinned)
	refused("nothing to verify the sentinel's reports with", with(0, 1, func(cfg *KeeperConfig) { cfg.Anchors = nil }), pinned)
	refused("no anchors for the server's kind of chip", with(0, 1, func(cfg *KeeperConfig) {
		cfg.Anchors = func(tee.Provider) *tee.VerifierSpec { return nil }
	}), "nothing was given to verify a simulated report with")
	const noStandby = "a keeper is given no standby to ask, and destroys by what the fleet holds whole by its custodian's own count (Held)"
	refused("a standby to ask", with(0, 1, func(cfg *KeeperConfig) { cfg.Standby = r.holder }), noStandby)
	refused("a verifier for a standby", with(0, 1, func(cfg *KeeperConfig) { cfg.StandbyVerifier = r.servers[1].verifier() }), noStandby)
	// The set in force is the ring's (ADR 0044, decision 9): a keeper of a
	// turn is given what a re-dealing of it made — its place, the machines
	// of re-dealings with the set it shows, the lineage it was shown, the
	// shares of re-dealings —, and, under the policy after, which of the
	// re-dealings of the policies before that one inherits.
	made("a place", with(0, 1, func(cfg *KeeperConfig) { cfg.Place = 1 }))
	refused("another place than its own", with(0, 1, func(cfg *KeeperConfig) { cfg.Place = 2 }), "as custodian 1, and it was given the place 2")
	made("the machines of re-dealings and the set it shows", with(0, 1, func(cfg *KeeperConfig) {
		cfg.Machines, cfg.Shows = r.machineVerifiers(), func() string { return "" }
	}))
	refused("the machines of re-dealings and no set to show", with(0, 1, func(cfg *KeeperConfig) { cfg.Machines = r.machineVerifiers() }), "Shows required with Machines")
	made("a lineage shown", with(0, 1, func(cfg *KeeperConfig) { cfg.Shown = func() ([]byte, error) { return nil, nil } }))
	made("shares of re-dealings", with(0, 1, func(cfg *KeeperConfig) { cfg.Redealt = unlisted{} }))
	made("re-dealings inherited", with(0, 1, func(cfg *KeeperConfig) { cfg.Inherited = []string{"r-1"} }))
	made("re-dealings to inherit", with(0, 1, func(cfg *KeeperConfig) { cfg.Inherits = func() ([]string, error) { return nil, nil } }))
	refused("a server the fleet does not name", with(0, 9, nil), "names no fleet server of index 9")

	// A log that holds no move: the ring is in turn 0, on the fleet's primary.
	refused("turn 0 on another server", with(0, 2, nil), "the primary of turn 0 of policy serial 7 is fleet server 1; the keeper of that turn's chain was told server 2")
	refused("the turn after, nothing decided", with(1, 2, nil), "turn 1 has no chain for a custodian to tend")
	refused("turn 0 closed", with(0, 1, closed), "no move closed that turn's chain")
	made("turn 0 closed under the policy after", with(0, 1, func(cfg *KeeperConfig) { cfg.Closed, cfg.Under = true, r.pol.Serial+1 }))
	k0 := made("turn 0", with(0, 1, nil))
	had := keys()
	tend(t, k0)
	if w := wordOf(t, k0.Word()); w.Turn == nil || *w.Turn != 0 || w.Primary != 1 || w.Restored != nil || w.Sentinel != r.servers[0].id() || len(w.Held) != 0 || keys() != had+1 {
		t.Fatalf("the first word of turn 0: %+v; %d keys before it, %d after", w, had, keys())
	}

	// A decision of turn 0 gives the turn after no chain until its restore
	// is confirmed; then it does, on the server the decision moves to.
	gen := sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}
	r.decided(c, "d-1", 0, 2)
	refused("the turn after, its restore not confirmed", with(1, 2, nil), "turn 1 has no chain for a custodian to tend")
	r.restoredThere(c, "d-1", gen)
	refused("the turn after on another server than the decision's", with(1, 3, nil), "the primary of turn 1 of policy serial 7 is fleet server 2; the keeper of that turn's chain was told server 3")
	refused("the turn after, closed", with(1, 2, closed), "turn 1 has no chain for a custodian to tend")
	refused("two turns after", with(2, 2, nil), "turn 2 has no chain for a custodian to tend")
	k1 := made("the turn after, its restore confirmed", with(1, 2, nil))
	had = keys()
	tend(t, k1)
	want := sentinel.RestoredGeneration{Generation: gen.Generation, BundleSHA256: gen.BundleSHA256}
	if w := wordOf(t, k1.Word()); w.Turn == nil || *w.Turn != 1 || w.Primary != 2 || w.Restored == nil || *w.Restored != want || w.Sentinel != r.servers[1].id() || len(w.Held) != 0 || keys() != had+1 {
		t.Fatalf("the first word of turn 1: %+v; %d keys before it, %d after", w, had, keys())
	}
	// Turn 0 is not over by a restore: its keeper goes on, with the word it
	// gave and the key that word offers.
	had, said := keys(), wordOf(t, k0.Word()).Seq
	k0.Changed()
	tend(t, k0)
	if k0.Word() == nil || wordOf(t, k0.Word()).Seq != said || keys() != had {
		t.Fatalf("the keeper of turn 0, the move of its turn not done: word %s; %d keys before the pass, %d after", k0.Word(), had, keys())
	}

	// The decision comes to nothing: the server it moved to is given this
	// custodian's word no more, and the turn is still to be moved.
	r.cameToNothing(c, "d-1", 0)
	over("the turn after, its decision closed", k1, "turn 1 has no chain for a custodian to tend")
	refused("the turn after, its decision closed", with(1, 2, nil), "turn 1 has no chain for a custodian to tend")
	k0.Changed()
	tend(t, k0)

	// The move of turn 0 is done, to server 3: the ring is in turn 1.
	first := sentinel.SealRecord{Generation: 5, BundleSHA256: strings.Repeat("5", 64), KeyID: "gk-5", SealedAt: time.Now().UTC()}
	r.decided(c, "d-2", 0, 3)
	r.restoredThere(c, "d-2", gen)
	r.continued(c, "d-2", 0, 3, gen, first)
	over("turn 0, its move done", k0, "the chain of turn 0 is tended closed")
	refused("turn 0, its move done", with(0, 1, nil), "the move of turn 0 of policy serial 7 is done, and the ring is in turn 1: the chain of turn 0 is tended closed")
	refused("turn 0 closed, on another server", with(0, 3, closed), "the primary of turn 0 of policy serial 7 is fleet server 1")
	kc := made("turn 0 closed", with(0, 1, closed))
	tend(t, kc)
	if kc.Word() != nil {
		t.Fatal("the keeper of a closed chain gives a word")
	}
	refused("turn 1 on the server the move left", with(1, 1, nil), "the primary of turn 1 of policy serial 7 is fleet server 3")
	refused("turn 1 closed", with(1, 3, closed), "no move closed that turn's chain")
	refused("turn 2", with(2, 1, nil), "turn 2 has no chain for a custodian to tend")
	k := made("turn 1", with(1, 3, nil))
	had = keys()
	tend(t, k)
	was := wordOf(t, k.Word())
	if was.Turn == nil || *was.Turn != 1 || was.Restored == nil || *was.Restored != want || was.Sentinel != r.servers[2].id() || keys() != had+1 {
		t.Fatalf("the first word of turn 1 on server 3: %+v; %d keys before it, %d after", was, had, keys())
	}
	// The word offers the key its keeper made. Once the custodian holds that
	// key no more, it is offered to nobody: the next word offers a new one.
	made1 := r.store(c).Keys()
	offered := made1[len(made1)-1]
	if pem, err := escrow.PublicPEM(offered.Public); err != nil || string(pem) != was.NextKeyPEM {
		t.Fatalf("the first word of turn 1 offers another key than the one its keeper made (%v)", err)
	}
	must(t, r.store(c).Destroy(offered.Tag, time.Now().UTC()))
	tend(t, k)
	if w := wordOf(t, k.Word()); w.Seq == was.Seq || w.NextKeyPEM == was.NextKeyPEM || keys() != had+2 {
		t.Fatalf("the word after the key it offered was destroyed: %+v; %d keys before the first word, %d now", w, had, keys())
	}

	// A policy that names one standby has no turns.
	q := newQuorum(t)
	for what, edit := range map[string]func(*KeeperConfig){
		"a turn":   func(cfg *KeeperConfig) { cfg.Turn = turnOf(0) },
		"a server": func(cfg *KeeperConfig) { cfg.Server = 1 },
		"anchors":  func(cfg *KeeperConfig) { cfg.Anchors = simulatedAnchor },
	} {
		cfg := q.keeperConfig(1, shared_time.NewSystemClock())
		edit(&cfg)
		if _, err := NewKeeper(cfg); err == nil || !strings.Contains(err.Error(), "names no fleet: its keeper is of no turn") {
			t.Errorf("a keeper under one standby told %s: %v", what, err)
		}
	}
}

// The chain of a turn is its primary's sentinel's in that turn, and nothing
// that sentinel said or sealed in another turn is part of it (ADR 0044,
// decision 2). The custodians tend the chain of turn 0 on fleet server 1:
// its records name the turn, each share goes to the key its custodian's
// word of that turn offers, and each custodian's record of a share names
// the turn. The ring moves to server 2, whose sentinel goes on from the
// generation restored, under the words of turn 1; a custodian that was
// behind follows, takes late what was dealt up to the generation restored
// and nothing sealed after it, and tends turn 1 with the others. And when
// the ring comes back to server 1 — one sentinel key, a second turn —, the
// keeper of that turn holds nothing by what the custodian holds of turn 0,
// and takes nothing by the records of turn 0 or by a heartbeat of another
// turn.
func TestRingKeeper_TendsTheChainOfItsTurnAndOfNoOther(t *testing.T) {
	r := newRing(t)
	kept := r.keepsACopy(1)
	s1, s2 := r.servers[0], r.servers[1]
	ctx := context.Background()
	endpoint := func(i int) string { return r.pol.Custody.Custodians[i-1].Endpoint }
	events := func(i int) int { return len(r.custodians[i-1].audit.Events()) }
	holds := func(i int, want ...[2]uint64) {
		t.Helper()
		held := heldOn(t, r.custodians[i-1])
		if len(held) != len(want) {
			t.Fatalf("custodian %d's log has it hold %+v, want (generation, turn) %v", i, held, want)
		}
		for n, h := range held {
			if h.Generation != want[n][0] || h.Turn == nil || *h.Turn != want[n][1] || h.PolicySerial != r.pol.Serial {
				t.Fatalf("custodian %d's log has it hold %+v, want (generation, turn) %v", i, held, want)
			}
		}
	}
	says := func(k *Keeper, turn uint64, held ...uint64) sentinel.Word {
		t.Helper()
		w := wordOf(t, k.Word())
		if w.Turn == nil || *w.Turn != turn || !equalGenerations(heldGenerations(w), held...) {
			t.Fatalf("the word %+v, want one of turn %d that holds generations %v", w, turn, held)
		}
		return w
	}

	// Turn 0: the three custodians tend the chain of fleet server 1.
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := map[int]*Keeper{}
	for i := 1; i <= 3; i++ {
		ks[i] = r.turnKeeper(i, 0, 1)
		words.answer(endpoint(i), ks[i])
	}
	tend(t, ks[1], ks[2], ks[3])
	r.primary(1, 0, r.state, "", words)
	r.heard(1, 0, ks)
	gen0 := r.sealed(1, 0, 0)
	tend(t, ks[1], ks[2], ks[3])
	r.wordsTaken(1, 0, ks)
	writeModel(t, r.state, "weights v2", 1.5, -2)
	gen1 := r.sealed(1, 0, 1)
	for _, rec := range []sentinel.SealRecord{gen0, gen1} {
		if rec.Custody == nil || rec.Custody.Turn == nil || *rec.Custody.Turn != 0 || rec.Sentinel != s1.id() || rec.Custody.PolicySerial != r.pol.Serial {
			t.Fatalf("generation %d of turn 0: %+v, custody %+v", rec.Generation, rec, rec.Custody)
		}
	}
	for i, m := range gen1.Custody.Custodians {
		if m.EscrowKey == r.pol.Custody.Custodians[i].escrowTag() {
			t.Fatalf("generation 1 deals custodian %d's share to its escrow key of the policy, and not to the key of its word", i+1)
		}
	}
	// Custodians two and three take generation 1 — each share held to the
	// word of turn 0 beside it —; custodian one is behind from here on.
	tend(t, ks[2], ks[3])
	holds(1, [2]uint64{0, 0})
	for _, i := range []int{2, 3} {
		holds(i, [2]uint64{0, 0}, [2]uint64{1, 0})
		if w := says(ks[i], 0, 0, 1); w.Sentinel != s1.id() || w.Restored != nil {
			t.Fatalf("custodian %d's word of turn 0: %+v", i, w)
		}
		for _, h := range heldOn(t, r.custodians[i-1]) {
			if h.Sentinel != s1.id() {
				t.Fatalf("custodian %d's record of a share of turn 0 names the sentinel %s", i, h.Sentinel)
			}
		}
	}
	// The sentinel seals on: generation 2, which nobody has taken when the
	// ring moves.
	r.wordsTaken(1, 0, map[int]*Keeper{2: ks[2], 3: ks[3]})
	writeModel(t, r.state, "weights v3", 1.5, -2)
	gen2 := r.sealed(1, 0, 2)

	// What the sentinel says in another turn is no word of this one's:
	// beside the records of turn 0, a heartbeat its key signed in turn 2
	// names generation 2, and the keeper of turn 0 takes nothing by it. By
	// the sentinel's heartbeat of turn 0 it takes that generation.
	mixed := t.TempDir()
	copyOutbox(t, r.outboxOf(1, 0), mixed)
	s1.beat(t, mixed, 900, time.Now().UTC(), sentinel.StatusWatching, r.under(2), gen2.Link())
	cfg := r.turnKeeperConfig(2, 0, 1)
	cfg.Outbox = mixed
	k, err := NewKeeper(cfg)
	must(t, err)
	before := events(2)
	tend(t, k)
	if got := events(2); got != before {
		t.Fatalf("by a heartbeat of turn 2 the keeper of turn 0 put %d records on its custodian's log", got-before)
	}
	// Nor is what the sentinel's key signs under no turn — as a sentinel
	// under one standby does —, or in turn 0 of another policy of this
	// serial, any part of the chain: a keeper of turn 0 that reads an outbox
	// of such records takes nothing.
	another := r.pol
	another.Schema, another.Signature = "", nil
	another.NotAfter = another.NotAfter.Add(time.Hour)
	another, err = Sign(another, r.operator)
	must(t, err)
	ofNoTurn, err := r.pol.sentinelCustody(r.machineVerifiers())
	must(t, err)
	ofAnother, err := another.RingSentinelCustody(r.machineVerifiers(), 0, 1)
	must(t, err)
	for what, custody := range map[string]*sentinel.CustodyConfig{"under no turn": ofNoTurn, "under another policy of the serial": ofAnother} {
		state, outbox := t.TempDir(), t.TempDir()
		custody.Ask, custody.AskEvery, custody.Lineage = &keeperWords{keepers: map[string]*Keeper{}}, 5*time.Millisecond, r.lineageOf()
		custody.WordsBeforeFirstSeal = 0 // the drill's: no custodian's keeper gives these sentinels a word
		if custody.Turn != nil {
			// The sentinel of a turn goes on under the lease: custodians one and
			// three say it words of its policy that answer its heartbeat.
			made := &wordsOf{p: another, outbox: outbox, sentinel: s1.key.Public(), keepers: map[string]*Keeper{}, of: map[string]*custodian{}, said: map[string][]byte{}}
			for _, i := range []int{1, 3} {
				made.keepers[endpoint(i)], made.of[endpoint(i)] = ks[i], r.custodians[i-1]
			}
			custody.Ask = made
		}
		writeModel(t, state, "weights of another chain", 1.5, -2)
		r.sentinelOf(1, outbox, state, "", custody)
		r.sealedIn(1, outbox, 0)
		cfg := r.turnKeeperConfig(2, 0, 1)
		cfg.Outbox = outbox
		k, err := NewKeeper(cfg)
		must(t, err)
		before := events(2)
		tend(t, k)
		if got := events(2); got != before {
			t.Fatalf("by what the sentinel's key sealed %s the keeper of turn 0 put %d records on its custodian's log", what, got-before)
		}
	}
	tend(t, ks[2])
	holds(2, [2]uint64{0, 0}, [2]uint64{1, 0}, [2]uint64{2, 0})

	// The ring moves: custodians two and three released generation 1 to
	// fleet server 2 and confirmed its restore there, as their logs have
	// it. Each gives that server's sentinel its word of turn 1, which names
	// the generation restored and offers a key no word offered before; the
	// sentinel goes on from that generation under those words, and deals
	// custodian one's share, whose word it does not hold, to its escrow key
	// of the policy.
	restored := t.TempDir()
	writeModel(t, restored, "weights v2", 1.5, -2)
	words1 := &keeperWords{keepers: map[string]*Keeper{}}
	next := map[int]*Keeper{}
	for _, i := range []int{2, 3} {
		c := r.custodians[i-1]
		r.decided(c, "d-0", 0, 2)
		r.restoredThere(c, "d-0", gen1)
		had := len(r.store(c).Keys())
		next[i] = r.turnKeeper(i, 1, 2)
		tend(t, next[i])
		w := says(next[i], 1)
		if w.Sentinel != s2.id() || w.Restored == nil || w.Restored.Generation != 1 || w.Restored.BundleSHA256 != gen1.BundleSHA256 || len(r.store(c).Keys()) != had+1 {
			t.Fatalf("custodian %d's first word of turn 1: %+v", i, w)
		}
	}
	// The sentinel of turn 1 seals nothing under the word of one custodian:
	// the move is done under the words of as many as give a key back.
	words1.answer(endpoint(2), next[2])
	r.primary(2, 1, restored, filepath.Join(r.outboxOf(1, 0), gen1.Bundle), words1)
	r.heard(2, 1, map[int]*Keeper{2: next[2]})
	r.wordsTaken(2, 1, map[int]*Keeper{2: next[2]})
	writeModel(t, restored, "weights v4, trained on server 2", 1.5, -2)
	time.Sleep(300 * time.Millisecond)
	if _, _, err := sentinel.ReadRecord(r.outboxOf(2, 1), 2, s2.key.Public()); !errors.Is(err, sentinel.ErrAbsent) {
		t.Fatalf("under the word of one custodian the sentinel of turn 1 sealed its first generation (%v)", err)
	}
	words1.answer(endpoint(3), next[3])
	r.heard(2, 1, map[int]*Keeper{2: next[2], 3: next[3]})
	first := r.sealed(2, 1, 2)
	if first.Custody == nil || first.Custody.Turn == nil || *first.Custody.Turn != 1 || first.Sentinel != s2.id() || first.ParentBundleSHA256 != gen1.BundleSHA256 {
		t.Fatalf("the first generation of turn 1: %+v, custody %+v", first, first.Custody)
	}
	if got := first.Custody.Custodians[0].EscrowKey; got != r.pol.Custody.Custodians[0].escrowTag() {
		t.Fatalf("custodian one gave no word in turn 1, and its share went to %s, not to its escrow key of the policy", got)
	}
	tend(t, next[2], next[3])
	holds(2, [2]uint64{0, 0}, [2]uint64{1, 0}, [2]uint64{2, 0}, [2]uint64{2, 1})
	holds(3, [2]uint64{0, 0}, [2]uint64{1, 0}, [2]uint64{2, 1})
	// The move is done on their logs: the keeper of turn 1 goes on, the one
	// of turn 0 is over.
	for _, i := range []int{2, 3} {
		r.continued(r.custodians[i-1], "d-0", 0, 2, gen1, first)
		next[i].Changed()
		tend(t, next[i])
		if w := says(next[i], 1, 2); w.Restored == nil || w.Restored.Generation != 1 {
			t.Fatalf("custodian %d's word of turn 1: %+v", i, w)
		}
		if h := heldOn(t, r.custodians[i-1]); h[len(h)-1].Sentinel != s2.id() {
			t.Fatalf("custodian %d's record of a share of turn 1 names the sentinel %s", i, h[len(h)-1].Sentinel)
		}
		ks[i].Changed()
		if err := ks[i].Tend(ctx); err == nil || !strings.Contains(err.Error(), "the chain of turn 0 is tended closed") {
			t.Fatalf("custodian %d's keeper of turn 0, its move done: %v", i, err)
		}
	}

	// The machine's keepers give what each holds (Keepers): the keeper of
	// turn 1, asked first, holds nothing of turn 0 — no record of its
	// sentinel's, no share of its generations —; a round of the machine
	// deals generation 0 of turn 0, and what the sentinel's record of it
	// says and the machine's share of it come from the keeper of turn 0, its
	// chain tended closed.
	for _, i := range []int{2, 3} {
		machine, sharing := Keepers{next[i], ks[i]}, gen0.Custody.Commitments.ID()
		held, err := next[i].Held()
		must(t, err)
		if slices.Contains(held, gen0.KeyID) {
			t.Fatalf("custodian %d's keeper of turn 1 holds generation 0 of turn 0", i)
		}
		if _, ok := next[i].Sealed(gen0.KeyID); ok {
			t.Fatalf("custodian %d's keeper of turn 1 has the sentinel's record of generation 0 of turn 0", i)
		}
		if _, err := next[i].ShareOf(gen0.KeyID, sharing); err == nil {
			t.Fatalf("custodian %d's keeper of turn 1 gives a share of generation 0 of turn 0", i)
		}
		dealt, err := machine.Held()
		must(t, err)
		if !slices.Contains(dealt, gen0.KeyID) {
			t.Fatalf("a round of custodian %d's machine deals %v: not generation 0 of turn 0, which its keeper of turn 0 holds", i, dealt)
		}
		got, ok := machine.Sealed(gen0.KeyID)
		if want, had := ks[i].Sealed(gen0.KeyID); !ok || !had || !reflect.DeepEqual(got, want) {
			t.Fatalf("custodian %d's machine has the record of generation 0 say %+v (%v); its keeper of turn 0, %+v (%v)", i, got, ok, want, had)
		}
		share, err := machine.ShareOf(gen0.KeyID, sharing)
		must(t, err)
		if want, err := ks[i].ShareOf(gen0.KeyID, sharing); err != nil || !reflect.DeepEqual(share, want) {
			t.Fatalf("custodian %d's machine's share of generation 0 is not the one its keeper of turn 0 holds (%v)", i, err)
		}
	}

	// Custodian one released nothing and follows the two. In turn 1 it takes
	// its share of the turn's first generation — dealt to its escrow key of
	// the policy while the sentinel held no word of it —, gives its word as
	// the others do, and takes what is dealt after that to the key of its
	// word.
	c1 := r.custodians[0]
	r.continued(c1, "", 0, 2, gen1, first, FollowedWord{Index: 2, Custodian: "custodian-2", WordSHA256: []byte{2}}, FollowedWord{Index: 3, Custodian: "custodian-3", WordSHA256: []byte{3}})
	had := len(r.store(c1).Keys())
	next[1] = r.turnKeeper(1, 1, 2)
	tend(t, next[1])
	holds(1, [2]uint64{0, 0}, [2]uint64{2, 1})
	if w := says(next[1], 1, 2); w.Restored == nil || w.Restored.Generation != 1 || w.Restored.BundleSHA256 != gen1.BundleSHA256 || len(r.store(c1).Keys()) != had+1 {
		t.Fatalf("custodian one's first word of turn 1: %+v", w)
	}
	words1.answer(endpoint(1), next[1])
	r.wordsTaken(2, 1, next)
	writeModel(t, restored, "weights v5, trained on server 2", 1.5, -2)
	gen3 := r.sealed(2, 1, 3)
	if got := gen3.Custody.Custodians[0].EscrowKey; got == r.pol.Custody.Custodians[0].escrowTag() {
		t.Fatal("generation 3 deals custodian one's share to its escrow key of the policy, and not to the key of its word of turn 1")
	}
	tend(t, next[1])
	holds(1, [2]uint64{0, 0}, [2]uint64{2, 1}, [2]uint64{3, 1})
	says(next[1], 1, 2, 3)

	// The ring comes back to fleet server 1: turn 2, under the sentinel key
	// of turn 0.
	r.decided(c1, "d-1", 1, 1)
	r.restoredThere(c1, "d-1", gen3)
	r.continued(c1, "d-1", 1, 1, gen3, sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64), KeyID: "gk-4", SealedAt: time.Now().UTC()})

	// The chain of turn 0 is closed for custodian one — by the move of turn
	// 0, and by no move after it —: it takes late its share of generation 1,
	// the one that move restored, and nothing of generation 2, which fleet
	// server 1 sealed after it. Made anew, the keeper of that chain reads
	// from the log what it took, and by which record.
	closed := r.turnKeeperConfig(1, 0, 1)
	closed.Closed = true
	kc, err := NewKeeper(closed)
	must(t, err)
	tend(t, kc)
	holds(1, [2]uint64{0, 0}, [2]uint64{2, 1}, [2]uint64{3, 1}, [2]uint64{1, 0})
	if kc.Word() != nil {
		t.Fatal("the keeper of a closed chain gives a word")
	}
	again, err := NewKeeper(closed)
	must(t, err)
	if held, err := again.Held(); err != nil || len(held) != 2 || held[0] != gen0.KeyID || held[1] != gen1.KeyID || !again.TookBy(gen1) || again.TookBy(gen2) {
		t.Fatalf("the keeper of the closed chain of turn 0 holds %v (%v); it took generation 1 by its record: %v, generation 2: %v", held, err, again.TookBy(gen1), again.TookBy(gen2))
	}

	// What custodian one holds of turn 0 it does not hold of turn 2, and the
	// records of turn 0 — put where its keeper of turn 2 reads, under a
	// heartbeat the same key signed in turn 2 — are no part of that turn's
	// chain: the keeper takes nothing by them.
	replayed := r.outboxOf(1, 2)
	copyOutbox(t, r.outboxOf(1, 0), replayed)
	s1.beat(t, replayed, 1, time.Now().UTC(), sentinel.StatusWatching, r.under(2), gen2.Link())
	had = len(r.store(c1).Keys())
	back := r.turnKeeper(1, 2, 1)
	before = events(1)
	tend(t, back)
	if got := events(1); got != before {
		t.Fatalf("by the records of turn 0 the keeper of turn 2 put %d records on its custodian's log", got-before)
	}
	if w := says(back, 2); w.Sentinel != s1.id() || w.Restored == nil || w.Restored.Generation != 3 || w.Restored.BundleSHA256 != gen3.BundleSHA256 || len(r.store(c1).Keys()) != had+1 {
		t.Fatalf("custodian one's first word of turn 2: %+v", w)
	}
	if held, err := back.Held(); err != nil || len(held) != 0 || back.TookBy(gen0) || back.TookBy(gen1) {
		t.Fatalf("the keeper of turn 2 holds %v (%v) of what its custodian holds of turn 0; it took generation 0 by its record: %v, generation 1: %v", held, err, back.TookBy(gen0), back.TookBy(gen1))
	}
	// Which chain a generation is of, the custodian's log says: the sentinel
	// that sealed it, and the turn it sealed it in — what a dealing of the
	// generation names (replace.Member.Chain; statement.GenerationDealing).
	zero, one := uint64(0), uint64(1)
	for keyID, want := range map[string]replace.Chain{
		gen1.KeyID: {Sentinel: s1.id(), Turn: &zero},
		gen3.KeyID: {Sentinel: s2.id(), Turn: &one},
	} {
		if got := back.ChainOf(keyID); !got.Same(want) || got.Turn == nil {
			t.Fatalf("the generation of %s is of the chain %+v on custodian one's log, want %s in turn %d", keyID, got, want.Sentinel, *want.Turn)
		}
	}

	// Custodian one's own copy keeps the chain of each turn in a place of
	// its own: what fleet server 1's sentinel sealed in turn 0, what server
	// 2's sealed in turn 1 — and of turn 2 on server 1, under the key of
	// turn 0, the policy and the heartbeat of that turn and no record: the
	// records put there were of turn 0.
	chains, err := kept.Chains()
	must(t, err)
	if want := []string{s1.id() + "-p7-t0", s1.id() + "-p7-t2", s2.id() + "-p7-t1"}; !slices.Equal(chains, slices.Sorted(slices.Values(want))) {
		t.Fatalf("custodian one's copy holds the chains %v, want %v", chains, want)
	}
	for name, want := range map[string][]string{
		s1.id() + "-p7-t0": {sentinel.RecordName(0), sentinel.RecordName(1), sentinel.RecordName(2)},
		s2.id() + "-p7-t1": {sentinel.RecordName(2), sentinel.RecordName(3)},
		s1.id() + "-p7-t2": nil,
	} {
		dir, err := kept.Outbox(name)
		must(t, err)
		if got := recordsIn(t, dir); !slices.Equal(got, want) {
			t.Fatalf("the copy of the chain %s holds the records %v, want %v", name, got, want)
		}
		if _, err := os.Stat(filepath.Join(dir, "policy-7.json")); err != nil {
			t.Fatalf("the copy of the chain %s keeps no policy: %v", name, err)
		}
	}
}

// A fault a keeper finds of a share is on its custodian's log in the chain
// of the keeper's turn, and is read back so: it is found once, and ends
// nothing the custodian holds of that sentinel in another turn — nor does
// a fault of another turn end what it holds in this one.
func TestRingKeeper_RecordsAFaultInTheChainOfItsTurn(t *testing.T) {
	r := newRing(t)
	s1 := r.servers[0]
	c := r.custodians[0]
	// The drill's sentinel of turn 0 goes on under the words of custodians
	// two and three, which answer its heartbeat (ADR 0045, decision 5), and
	// deals custodian one's share, whose word it does not hold, to its
	// escrow key of the policy. In custodian one's copy the dealing of
	// generation 1 is one the sentinel got wrong: the custodian's envelope
	// does not open.
	custody, err := r.pol.RingSentinelCustody(r.machineVerifiers(), 0, 1)
	must(t, err)
	words := &keeperWords{keepers: map[string]*Keeper{}}
	others := map[int]*Keeper{2: r.turnKeeper(2, 0, 1), 3: r.turnKeeper(3, 0, 1)}
	for i, kp := range others {
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, kp)
	}
	custody.Ask, custody.AskEvery, custody.Lineage = words, 5*time.Millisecond, r.lineageOf()
	r.sentinelOf(1, r.outboxOf(1, 0), r.state, "", custody)
	r.heard(1, 0, others)
	gen0 := r.sealed(1, 0, 0)
	writeModel(t, r.state, "weights v2", 1.5, -2)
	gen1 := r.sealed(1, 0, 1)
	wrong := t.TempDir()
	copyOutbox(t, r.outboxOf(1, 0), wrong)
	dealtSpoiled(t, s1.key, s1.watch, wrong, gen1, 1)
	cfg := r.turnKeeperConfig(1, 0, 1)
	cfg.Outbox = wrong
	check := func(k *Keeper) {
		t.Helper()
		tend(t, k)
		var faults []custodyFaultPayload
		for _, f := range faultsOn(t, c) {
			if f.Turn != nil && *f.Turn == 0 {
				faults = append(faults, f)
			}
		}
		if len(faults) != 1 || faults[0].Generation != 1 || faults[0].Sentinel != s1.id() || faults[0].PolicySerial != r.pol.Serial {
			t.Fatalf("the faults of turn 0 on custodian one's log: %+v, of %+v", faults, faultsOn(t, c))
		}
		held := heldOn(t, c)
		if len(held) != 1 || held[0].Generation != 0 || held[0].Turn == nil || *held[0].Turn != 0 {
			t.Fatalf("the shares custodian one's log has it take: %+v", held)
		}
		w := wordOf(t, k.Word())
		if !equalGenerations(heldGenerations(w), 0) || len(w.Faults) != 1 || w.Faults[0].Generation != 1 {
			t.Fatalf("custodian one's word: %+v", w)
		}
		if keys, err := k.Held(); err != nil || len(keys) != 1 || keys[0] != gen0.KeyID {
			t.Fatalf("custodian one holds %v (%v)", keys, err)
		}
	}
	k, err := NewKeeper(cfg)
	must(t, err)
	check(k)
	// The log comes to hold a fault of the same sentinel's in turn 2, of the
	// genome key of generation 0: no record of this turn's chain. A keeper
	// of turn 0 made anew reads its own fault back — it finds it no second
	// time —, and that one not at all: it holds generation 0 as it did.
	r.emit(c, audit_event.KindCustodyFault, custodyFaultPayload{PolicySerial: r.pol.Serial, Sentinel: s1.id(), Turn: turnOf(2), Index: 1, Generation: 0,
		KeyID: ids.KeyID(gen0.KeyID), Sharing: gen0.Custody.Commitments.ID(), Reason: "found in another turn", FoundAt: time.Now().UTC()})
	again, err := NewKeeper(cfg)
	must(t, err)
	check(again)
}

// A fleet server's sentinel deals in a turn of the ring, and a sentinel
// under one standby in none: each is given its custody by the policy that
// has it.
func TestPolicy_GivesASentinelTheCustodyOfItsTurn(t *testing.T) {
	r := newRing(t)
	if _, err := r.pol.SentinelCustody(r.machineVerifiers()); err == nil || !strings.Contains(err.Error(), "deals in a turn of the ring (RingSentinelCustody)") {
		t.Errorf("the custody of a sentinel of no turn under a fleet: %v", err)
	}
	for turn, continues := range map[uint64]bool{0: false, 1: true, 7: true} {
		c, err := r.pol.RingSentinelCustody(r.machineVerifiers(), turn, 3)
		must(t, err)
		if c.Turn == nil || *c.Turn != turn || c.Continues != continues || c.WordsBeforeFirstSeal != 2 || c.PolicySerial != r.pol.Serial || c.Threshold != 2 || len(c.Custodians) != 3 || c.Server != 3 ||
			c.Operator.Suite != r.operator.Public().Suite || !bytes.Equal(c.Operator.Bytes, r.operator.Public().Bytes) || c.OperatorKey != r.pol.SigningKeyID || c.Lease != r.pol.Fleet.Rule.Lease() {
			t.Errorf("the custody of the sentinel of turn %d: %+v", turn, c)
		}
		if c.From != 0 || c.Began != r.pol.name() {
			t.Errorf("the ring of the sentinel of turn %d, which began with this policy: from turn %d, under %+v", turn, c.From, c.Began)
		}
	}
	// Under the operator's next policy of the ring it is told in which turn
	// that policy took the ring up, and under which one the ring began; the
	// sentinel of that turn goes on from nothing restored.
	next := signedBy(t, r.operator, goingOn(r.pol, 3, 2))
	for turn, continues := range map[uint64]bool{3: false, 4: true} {
		c, err := next.RingSentinelCustody(r.machineVerifiers(), turn, 2)
		must(t, err)
		if c.Turn == nil || *c.Turn != turn || c.Continues != continues || c.From != 3 || c.Began != r.pol.name() || c.PolicySerial != next.Serial {
			t.Errorf("the custody of the sentinel of turn %d under the next policy: %+v", turn, c)
		}
	}
	// The sentinel holds the operator's stop list to the key the policy was
	// signed with or read under (ADR 0045, decision 3): read back, the
	// policy gives that key; one neither signed nor read here gives none.
	raw, err := json.Marshal(r.pol)
	must(t, err)
	read, err := Parse(raw, r.operator.Public(), r.pol.SigningKeyID)
	must(t, err)
	if c, err := read.RingSentinelCustody(r.machineVerifiers(), 0, 1); err != nil || !bytes.Equal(c.Operator.Bytes, r.operator.Public().Bytes) || c.OperatorKey != r.pol.SigningKeyID {
		t.Errorf("the custody of the sentinel of a policy read under the operator's key: %+v, %v", c, err)
	}
	unread := read
	unread.signer = crypto.SuitePublicKey{}
	if _, err := unread.RingSentinelCustody(r.machineVerifiers(), 0, 1); err == nil || !strings.Contains(err.Error(), "was not read under the operator's key") {
		t.Errorf("the custody of the sentinel of a policy read under no key: %v", err)
	}
	if _, err := r.pol.RingSentinelCustody(r.machineVerifiers(), 0, 9); err == nil || !strings.Contains(err.Error(), "names no fleet server of index 9 for the sentinel of turn 0 to run on") {
		t.Errorf("the custody of a sentinel on a server the fleet has not: %v", err)
	}
	q := newQuorum(t)
	if _, err := q.pol.RingSentinelCustody(q.machineVerifiers(), 0, 1); err == nil || !strings.Contains(err.Error(), "names no fleet: its sentinel deals in no turn (SentinelCustody)") {
		t.Errorf("the custody of a sentinel of a turn under one standby: %v", err)
	}
	c, err := q.pol.SentinelCustody(q.machineVerifiers())
	must(t, err)
	if c.Turn != nil || c.Continues || c.WordsBeforeFirstSeal != 0 {
		t.Errorf("the custody of a sentinel under one standby: %+v", c)
	}
}
