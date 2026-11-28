// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// The standby goes on by itself under custodians (ADR 0041 with ADR 0042,
// step 9a): its own sentinel, under the key the policy names for it, deals
// every new key to the policy's custodians in shares, and each custodian
// that carried the failover out records the chain it continues and holds
// its shares of the standby's generations.

// turning signs the quorum's policy again, naming the standby's own
// sentinel beside the custodians.
func (q *quorum) turning(side *standbySide) {
	q.t.Helper()
	q.resign(func(p *Policy) {
		p.Standby.Sentinel = &StandbySentinel{PublicKey: side.key.Public().Bytes,
			Measurements: []string{hex.EncodeToString(side.chip.Measurement())}, AttestorPublicKey: side.chip.PublicKey()}
	})
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(q.t, err)
}

// goesOn starts the standby's own sentinel on the restored tree, the
// bundle it was restored from as its parent, the standby's TEE vouching
// for every record: it deals every key to the policy's custodians, each
// share to the key its custodian's word names, as words gives them. edit,
// when given, changes how it is told to deal before it starts.
func (q *quorum) goesOn(side *standbySide, restored, parentBundle string, words sentinel.WordSource, edit ...func(*sentinel.CustodyConfig)) (canaryPath string) {
	q.t.Helper()
	parent, err := bundle.Identify(parentBundle)
	must(q.t, err)
	canary := filepath.Join(q.t.TempDir(), "canary")
	must(q.t, os.WriteFile(canary, []byte("no process reads this"), 0o600))
	custody, err := q.pol.SentinelCustody(q.machineVerifiers())
	must(q.t, err)
	custody.Ask, custody.AskEvery, custody.Lineage = words, 5*time.Millisecond, q.lineageOf()
	// The standby's sentinel goes on after the failover: it takes the words
	// that name the generation it goes on from (acpctl does the same).
	custody.Continues = true
	for _, e := range edit {
		e(custody)
	}
	sn, err := sentinel.New(sentinel.Config{
		Source: dirSource{restored}, Outbox: side.outbox, Key: side.key, Parent: &parent, Custody: custody,
		Attestor: side.chip, AttestorKind: tee.ProviderSimulated,
		Wires: []sentinel.Wire{&sentinel.PathWire{Path: canary}}, Interval: 20 * time.Millisecond, Settle: 40 * time.Millisecond,
	})
	must(q.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	q.t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		if _, err := sn.Run(ctx); err != nil {
			q.t.Errorf("the standby's sentinel: %v", err)
		}
	}()
	return canary
}

// failedOver has the custodians named carry the failover out under a
// policy that names the standby's sentinel, each reading the standby's
// outbox where side has it. It returns each one's executor, its report
// and what it released.
func (q *quorum) failedOver(side *standbySide, which ...int) (map[int]*Executor, map[int]Report, map[int]Released) {
	q.t.Helper()
	exs, reports, released := map[int]*Executor{}, map[int]Report{}, map[int]Released{}
	type result struct {
		i   int
		rep Report
		err error
	}
	done := make(chan result, len(which))
	for _, i := range which {
		ex, err := q.executorWith(i, func(cfg *Config) { cfg.StandbyOutbox, cfg.StandbySentinel = side.outbox, side.verifier })
		must(q.t, err)
		exs[i] = ex
		go func(i int) {
			rep, err := ex.Run(context.Background())
			done <- result{i, rep, err}
		}(i)
	}
	for range which {
		r := <-done
		must(q.t, r.err)
		if r.rep.Status != StatusRestored || r.rep.Genome == nil {
			q.t.Fatalf("custodian %d's failover %+v", r.i, r.rep)
		}
		rel, err := ReleasedBy(r.rep)
		must(q.t, err)
		reports[r.i], released[r.i] = r.rep, rel
	}
	return exs, reports, released
}

// continuing is custodian i's keeper of the chain the standby continues:
// its copy of the standby's outbox, the standby sentinel's key and chip.
func (q *quorum) continuing(i int, side *standbySide) *Keeper {
	q.t.Helper()
	cfg := q.keeperConfig(i, shared_time.NewSystemClock())
	cfg.Continued, cfg.Outbox, cfg.Primary = true, side.outbox, side.verifier
	// What it goes on from is what its log has it release — or follow —,
	// as sagvd gives it (custodianHost.tendStandby).
	if pr, err := ReadProgress(q.pol, q.custodians[i-1].audit.Events()); err == nil && pr.Released != nil {
		cfg.Restored = &sentinel.RestoredGeneration{Generation: pr.Released.Generation, BundleSHA256: pr.Released.BundleSHA256}
	}
	// No standby is asked after a failover: nothing goes on the policy's
	// count. The custodian's stop list is read as before a failover: the key
	// of a share a re-dealing replaced goes only while it does not stop
	// everything.
	cfg.Standby, cfg.StandbyVerifier = nil, nil
	k, err := NewKeeper(cfg)
	must(q.t, err)
	return k
}

// wordTaken waits until the standby's sentinel has taken custodian i's
// word as it stands.
func wordTaken(t *testing.T, side *standbySide, i int, k *Keeper) {
	t.Helper()
	want := wordOf(t, k.Word()).Seq
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(filepath.Join(side.outbox, sentinel.WordFile(uint32(i))))
		if err == nil && wordOf(t, raw).Seq >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the standby's sentinel did not take word %d of custodian %d", want, i)
}

// named waits until the standby sentinel's heartbeat names generation g:
// a keeper takes what the heartbeat names.
func (s *standbySide) named(t *testing.T, g uint64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if h, _, err := sentinel.ReadHeartbeat(s.outbox, s.key.Public()); err == nil && h.Last != nil && h.Last.Generation >= g {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no heartbeat of the standby's sentinel names generation %d", g)
}

// The plan's acceptance with the standby going on: the primary and a
// custodian are lost, two custodians give the key, the standby restores —
// and continues. Its sentinel asks the two for their words, seals the next
// state and deals its key in shares: theirs to the keys of their words,
// the lost custodian's to its escrow key of the policy, where nobody takes
// it. Each of the two records the chain it continues, by itself, and
// holds its share of the standby's generation. Nothing is destroyed.
func TestCustodians_EachRecordsTheChainTheStandbyContinues(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	if q.pol.Schema != SchemaV3 || !q.pol.ContinuesChain() {
		t.Fatalf("policy %s, continues %v", q.pol.Schema, q.pol.ContinuesChain())
	}
	chain := q.compromised()
	exs, reports, released := q.failedOver(side, 1, 3) // custodian two is lost with the primary
	restored := filepath.Join(q.restores, chain[1].KeyID)
	_, primaryID := q.pol.Sentinel()
	_, standbyID, _ := q.pol.StandbySentinel()

	// After the restore each custodian tends the standby's chain: its first
	// word to the standby's sentinel offers a key no word offered before.
	words := &keeperWords{keepers: map[string]*Keeper{}}
	keepers := map[int]*Keeper{}
	for _, i := range []int{1, 3} {
		c := q.custodians[i-1]
		before := q.store(c).Keys()
		k := q.continuing(i, side)
		must(t, k.Tend(context.Background()))
		w := wordOf(t, k.Word())
		after := q.store(c).Keys()
		if w.Sentinel != standbyID || w.Sentinel == primaryID || len(w.Held) != 0 || len(after) != len(before)+1 {
			t.Fatalf("custodian %d's first word to the standby's sentinel: %+v; %d keys before, %d after", i, w, len(before), len(after))
		}
		check, err := q.pol.WordCheck(q.pol.Custody.Custodians[i-1], standbyID, q.verifiers)
		must(t, err)
		_, next, err := sentinel.ParseWord(k.Word(), check)
		must(t, err)
		if escrow.KeyTag(next) != after[len(after)-1].Tag {
			t.Fatalf("custodian %d offers %s; its newest key is %s", i, escrow.KeyTag(next), after[len(after)-1].Tag)
		}
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
		keepers[i] = k
	}

	// The standby's sentinel starts on the state as it was restored — its
	// parent's: nothing is sealed from it — and takes the two words.
	q.goesOn(side, restored, filepath.Join(q.outbox, reports[1].Genome.Bundle), words)
	for _, i := range []int{1, 3} {
		wordTaken(t, side, i, keepers[i])
		c, rejected, err := FindCustodianContinuation(side.outbox, q.pol, released[i], OwnSet(q.pol, q.verifiers), side.verifier)
		must(t, err)
		if c != nil || rejected != nil {
			t.Fatalf("custodian %d: the restored state continued the chain: %+v %+v", i, c, rejected)
		}
	}

	// Training goes on there, and the next state is sealed in shares.
	writeModel(t, restored, "weights v3, trained on the standby", 1.5, -2)
	rec := side.wait(t, 2)
	side.named(t, 2)
	if rec.Custody == nil || rec.Custody.Threshold != 2 || len(rec.Custody.Custodians) != 3 || rec.ParentBundleSHA256 != chain[1].BundleSHA256 {
		t.Fatalf("the standby's generation %+v", rec)
	}
	lost := q.custodians[1]
	if got := rec.Custody.Custodians[1].EscrowKey; got != escrow.KeyTag(lost.escrow.PublicKey()) {
		t.Fatalf("the lost custodian's share went to %s, not to its escrow key of the policy", got)
	}

	for _, i := range []int{1, 3} {
		c := q.custodians[i-1]
		got, rejected, err := FindCustodianContinuation(side.outbox, q.pol, released[i], OwnSet(q.pol, q.verifiers), side.verifier)
		must(t, err)
		if got == nil || rejected != nil || got.Record.Generation != 2 || got.Record.BundleSHA256 != rec.BundleSHA256 || !got.Measurement.Equal(side.chip.Measurement()) {
			t.Fatalf("custodian %d: continuation %+v, set aside %+v", i, got, rejected)
		}
		// The record is held to the set it names, as the custodian's lineage
		// holds that set. One that knows no such set yet waits for it: the
		// record is neither taken nor set aside. One that holds another set
		// there finds the dealing not that set's.
		unknown := func(string) ([]Custodian, CustodianVerifiers, bool) { return nil, nil, false }
		if c, rejected, err := FindCustodianContinuation(side.outbox, q.pol, released[i], unknown, side.verifier); err != nil || c != nil || rejected != nil {
			t.Fatalf("custodian %d, the set unknown: %+v, set aside %+v, %v", i, c, rejected, err)
		}
		swapped := slices.Clone(q.pol.Custody.Custodians)
		swapped[0], swapped[2] = swapped[2], swapped[0]
		swapped[0].Index, swapped[2].Index = 1, 3
		other := func(string) ([]Custodian, CustodianVerifiers, bool) { return swapped, q.verifiers, true }
		if c, rejected, err := FindCustodianContinuation(side.outbox, q.pol, released[i], other, side.verifier); err != nil || c != nil || rejected == nil {
			t.Fatalf("custodian %d, another set in the record's name: %+v, set aside %+v, %v", i, c, rejected, err)
		}
		cr, err := exs[i].RecordContinuation(*got, released[i])
		must(t, err)
		if cr.Generation != 2 || cr.ParentGeneration != 1 || cr.ParentBundleSHA256 != chain[1].BundleSHA256 || cr.Sentinel != standbyID ||
			cr.MeasurementHex != hex.EncodeToString(side.chip.Measurement()) || cr.SealedAfterRestoreSeconds == nil {
			t.Fatalf("custodian %d recorded %+v", i, cr)
		}
		kinds := c.audit.kinds()
		if kinds[len(kinds)-1] != audit_event.KindChainContinued {
			t.Fatalf("custodian %d's audit log ends %v", i, kinds)
		}
		var p continuedPayload
		events := c.audit.Events()
		must(t, json.Unmarshal(events[len(events)-1].Payload, &p))
		if p.DecisionID != reports[i].Decision.DecisionID || !bytes.Equal(p.PolicySHA256, q.pol.Digest()) || p.Generation != 2 || string(p.KeyID) != rec.KeyID {
			t.Fatalf("custodian %d's record %+v", i, p)
		}
		// Asked again, it records nothing twice — also by the way the
		// daemon waits for a continuation.
		again, err := exs[i].RecordContinuation(*got, released[i])
		must(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		waited, err := exs[i].Continue(ctx, released[i])
		cancel()
		must(t, err)
		if again.AuditID != cr.AuditID || waited.AuditID != cr.AuditID || waited.Generation != 2 || len(c.audit.Events()) != len(events) {
			t.Fatalf("custodian %d recorded the chain twice: %+v, %+v", i, again, waited)
		}

		// And it holds its share of the standby's generation, and says so to
		// the standby's sentinel.
		before := len(c.audit.Events())
		tend(t, keepers[i])
		held := 0
		for _, e := range c.audit.Events()[before:] {
			if e.Kind != audit_event.KindKeyShareHeld {
				continue
			}
			var h shareHeldPayload
			must(t, json.Unmarshal(e.Payload, &h))
			if h.Sentinel != standbyID || h.Generation != 2 || string(h.KeyID) != rec.KeyID || h.EscrowKey != rec.Custody.Custodians[i-1].EscrowKey {
				t.Fatalf("custodian %d holds %+v", i, h)
			}
			held++
		}
		w := wordOf(t, keepers[i].Word())
		if held != 1 || !equalGenerations(heldGenerations(w), 2) || w.Sentinel != standbyID {
			t.Fatalf("custodian %d: %d shares held, word %+v", i, held, w)
		}
		if n := kindsOf(c)[audit_event.KindKeyShareDestroyed]; n != 0 {
			t.Fatalf("custodian %d destroyed %d keys after the failover", i, n)
		}
	}
	// The custodian that was lost with the primary has nothing of it.
	if n := len(lost.audit.Events()); n != 0 {
		t.Fatalf("the lost custodian's log holds %d events", n)
	}

	// A custodian that is started again reads its place from its own log:
	// the failover it carried out, the restore, the chain it continues.
	for _, i := range []int{1, 3} {
		pr, err := ReadProgress(q.pol, q.custodians[i-1].audit.Events())
		must(t, err)
		if !pr.Spent() || pr.Released == nil || pr.Released.Generation != 1 || pr.Released.BundleSHA256 != chain[1].BundleSHA256 ||
			pr.Continued == nil || pr.Continued.Generation != 2 {
			t.Fatalf("custodian %d's progress %+v", i, pr)
		}
	}
}

// What does not continue the chain is set aside by a custodian with its
// reason, or waited for — and nothing is recorded.
func TestCustodians_WhatDoesNotContinueTheChain(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	_, reports, released := q.failedOver(side, 1, 3)
	restored := filepath.Join(q.restores, chain[1].KeyID)
	parentBundle := filepath.Join(q.outbox, reports[1].Genome.Bundle)
	words := &keeperWords{keepers: map[string]*Keeper{}}
	for _, i := range []int{1, 3} {
		k := q.continuing(i, side)
		must(t, k.Tend(context.Background()))
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
		defer func(i int, k *Keeper) { _ = k }(i, k)
	}
	q.goesOn(side, restored, parentBundle, words)
	for _, i := range []int{1, 3} {
		wordTaken(t, side, i, wordsKeeper(words, q.pol.Custody.Custodians[i-1].Endpoint))
	}
	writeModel(t, restored, "weights v3, trained on the standby", 1.5, -2)
	side.wait(t, 2)
	side.named(t, 2)

	find := func(outbox string, p Policy, rel Released, verifier tee.Verifier) (*Continuation, *sentinel.Rejected) {
		t.Helper()
		c, rejected, err := FindCustodianContinuation(outbox, p, rel, OwnSet(p, q.verifiers), verifier)
		must(t, err)
		return c, rejected
	}
	if c, rejected := find(side.outbox, q.pol, released[1], side.verifier); c == nil || rejected != nil {
		t.Fatalf("the continuation as it is: %+v %+v", c, rejected)
	}

	// Another parent than the bundle this custodian decided for.
	other := released[1]
	other.BundleSHA256 = strings.Repeat("ab", 32)
	if c, rejected := find(side.outbox, q.pol, other, side.verifier); c != nil || rejected == nil || !strings.Contains(rejected.Reason, "as its parent") {
		t.Fatalf("another parent: %+v %+v", c, rejected)
	}
	// The standby's chip at a measurement the policy does not pin.
	stranger, err := tee.NewSimulated([]byte("another-image"), bytes.Repeat([]byte{0x31}, 32))
	must(t, err)
	if c, rejected := find(side.outbox, q.pol, released[1], tee.NewSimulatedVerifier(stranger.PublicKey(), stranger.Measurement())); c != nil || rejected == nil {
		t.Fatalf("another chip: %+v %+v", c, rejected)
	}
	// A copy of the standby's outbox whose shares have not arrived: waited for.
	copyDir := replica(t, side.outbox)
	must(t, os.Remove(filepath.Join(copyDir, sentinel.SharesName(2))))
	if c, rejected := find(copyDir, q.pol, released[1], side.verifier); c != nil || rejected != nil {
		t.Fatalf("shares still on their way: %+v %+v", c, rejected)
	}
	// A record under the standby sentinel's key that deals to others than
	// the policy's custodians: another policy's custodians.
	foreign := newQuorum(t, 1.5, -2)
	p := q.pol
	p.Schema, p.Signature = "", nil
	p.Custody = foreign.pol.Custody
	strange, err := Sign(p, q.operator)
	must(t, err)
	if c, rejected := find(side.outbox, strange, released[1], side.verifier); c != nil || rejected == nil {
		t.Fatalf("dealt to others than the policy's custodians: %+v %+v", c, rejected)
	}
	// A policy that names no standby sentinel has no chain to look for.
	one := q.pol
	one.Standby.Sentinel = nil
	if _, _, err := FindCustodianContinuation(side.outbox, one, released[1], OwnSet(one, q.verifiers), side.verifier); err == nil || !strings.Contains(err.Error(), "names no standby sentinel") {
		t.Fatalf("no standby sentinel: %v", err)
	}
	// And one authority's policy is not a custodian's to read by.
	single := q.pol
	single.Custody = nil
	if _, _, err := FindCustodianContinuation(side.outbox, single, released[1], OwnSet(single, q.verifiers), side.verifier); err == nil || !strings.Contains(err.Error(), "names no custodians") {
		t.Fatalf("no custodians: %v", err)
	}
}

// wordsKeeper is the keeper that answers at endpoint.
func wordsKeeper(w *keeperWords, endpoint string) *Keeper {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.keepers[endpoint]
}

// After a failover a custodian destroys no key: the standby is the primary
// now, and until a new policy names a standby no machine can say it holds
// a later generation whole. The keeper of the standby's chain asks nobody
// — it has no way to the standby and no stop list — however many
// generations the standby seals; and a keeper started again takes its
// place from the custodian's own log.
func TestKeeper_OfAStandbysChainHoldsEveryGenerationAndDestroysNothing(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	_, reports, _ := q.failedOver(side, 1, 3)
	restored := filepath.Join(q.restores, chain[1].KeyID)
	_, standbyID, _ := q.pol.StandbySentinel()
	c := q.custodians[0]

	words := &keeperWords{keepers: map[string]*Keeper{}}
	keepers := map[int]*Keeper{}
	for _, i := range []int{1, 3} {
		keepers[i] = q.continuing(i, side)
		must(t, keepers[i].Tend(context.Background()))
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, keepers[i])
	}
	// A keeper started again before it holds a share of the standby's
	// offers another key that no word offered: it cannot know whether the
	// one before reached the standby's sentinel.
	first := wordOf(t, keepers[1].Word())
	again := q.continuing(1, side)
	must(t, again.Tend(context.Background()))
	if w := wordOf(t, again.Word()); w.NextKeyPEM == first.NextKeyPEM || w.Seq <= first.Seq || w.Sentinel != standbyID {
		t.Fatalf("started again before a share: %+v after %+v", w, first)
	}
	keepers[1] = again
	words.answer(q.pol.Custody.Custodians[0].Endpoint, again)

	q.goesOn(side, restored, filepath.Join(q.outbox, reports[1].Genome.Bundle), words)
	// Five generations on the standby, each dealt to the keys of the two
	// custodians' newest words: far more than the policy has a custodian
	// keep while a standby could say what it holds.
	for g := uint64(2); g <= 6; g++ {
		for _, i := range []int{1, 3} {
			wordTaken(t, side, i, keepers[i])
		}
		writeModel(t, restored, fmt.Sprintf("weights v%d, trained on the standby", g+1), 1.5, -2)
		rec := side.wait(t, g)
		side.named(t, g)
		for _, i := range []int{1, 3} {
			must(t, keepers[i].Tend(context.Background()))
			w := wordOf(t, keepers[i].Word())
			if got := heldGenerations(w); len(got) != int(g-1) || got[len(got)-1] != g || len(w.Faults) != 0 {
				t.Fatalf("custodian %d after generation %d holds %v, faults %v", i, g, got, w.Faults)
			}
			if rec.Custody.Custodians[i-1].EscrowKey == escrow.KeyTag(q.custodians[i-1].escrow.PublicKey()) {
				t.Fatalf("generation %d: custodian %d's share went to its escrow key of the policy, not to the key of its word", g, i)
			}
		}
	}
	for _, i := range []int{1, 3} {
		ci := q.custodians[i-1]
		kinds := kindsOf(ci)
		if kinds[audit_event.KindKeyShareHeld] != 5 || kinds[audit_event.KindKeyShareDestroyed] != 0 || kinds[audit_event.KindCustodyFault] != 0 {
			t.Fatalf("custodian %d's log: %v", i, kinds)
		}
		for _, key := range q.store(ci).Keys() {
			if !key.Held() {
				t.Fatalf("custodian %d destroyed key %s after the failover", i, key.Tag)
			}
		}
	}

	// Started again now, it reads what it holds from its log and says the
	// same: the key its word offered is offered again, and none is made.
	before := len(q.store(c).Keys())
	was := wordOf(t, keepers[1].Word())
	restarted := q.continuing(1, side)
	must(t, restarted.Tend(context.Background()))
	w := wordOf(t, restarted.Word())
	if w.NextKeyPEM != was.NextKeyPEM || !equalGenerations(heldGenerations(w), 2, 3, 4, 5, 6) || len(q.store(c).Keys()) != before {
		t.Fatalf("started again with shares held: %+v; %d keys, %d before", w, len(q.store(c).Keys()), before)
	}
}

// A destruction a custodian recorded before the failover and did not carry
// out — it stopped between the record and the act, and the primary was
// lost before it was started again — is carried out by its keeper of the
// standby's chain, at the first pass: the record stands, on the word it
// was made on (ADR 0042, decisions 9 and 11). Nothing is recorded for it
// again, and no other key goes.
func TestKeeper_OfAStandbysChainFinishesADestructionOnItsRecord(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	q.failedOver(side, 1, 3)
	c := q.custodians[0]
	_, primaryID := q.pol.Sentinel()

	tag := chain[0].Custody.Custodians[0].EscrowKey
	if key, ok := q.store(c).Lookup(tag); !ok || !key.Held() {
		t.Fatalf("the key custodian 1's share of generation 0 went to, before its destruction: %+v %v", key, ok)
	}
	raw, err := json.Marshal(shareDestroyedPayload{PolicySerial: q.pol.Serial, Sentinel: primaryID, Index: 1, EscrowKey: tag,
		Generations: []uint64{0}, KeyIDs: []ids.KeyID{ids.KeyID(chain[0].KeyID)}, Reason: "recorded by a run that did not finish", DestroyedAt: time.Now().UTC()})
	must(t, err)
	_, err = c.audit.Emit(audit_event.KindKeyShareDestroyed, raw, "", "", "")
	must(t, err)
	events := len(c.audit.Events())

	k := q.continuing(1, side)
	must(t, k.Tend(context.Background()))
	for _, key := range q.store(c).Keys() {
		if key.Held() == (key.Tag == tag) {
			t.Fatalf("after the keeper's first pass, key %s: held %v (the destruction on record is of %s)", key.Tag, key.Held(), tag)
		}
	}
	if n := len(c.audit.Events()); n != events {
		t.Fatalf("the destruction on record was carried out with %d events more on the log", n-events)
	}
	// And once: the next pass, and a keeper started again, find nothing
	// left to do.
	must(t, k.Tend(context.Background()))
	must(t, q.continuing(1, side).Tend(context.Background()))
	if n := len(c.audit.Events()); n != events {
		t.Fatalf("%d events more on the log after the passes that followed", n-events)
	}
}

// What the keeper of a standby's chain is held to before it tends.
func TestKeeper_OfAStandbysChainRefusals(t *testing.T) {
	q := newQuorum(t)
	side := newStandbySide(t)
	// A policy that names no standby sentinel has no chain of the standby's.
	cfg := q.keeperConfig(1, shared_time.NewSystemClock())
	cfg.Continued, cfg.Outbox, cfg.Primary = true, side.outbox, side.verifier
	if _, err := NewKeeper(cfg); err == nil || !strings.Contains(err.Error(), "names no standby sentinel") {
		t.Fatalf("a policy without a standby sentinel: %v", err)
	}
	q.turning(side)
	// Its records count only with the standby chip's report.
	cfg = q.keeperConfig(1, shared_time.NewSystemClock())
	cfg.Continued, cfg.Outbox, cfg.Primary = true, side.outbox, nil
	if _, err := NewKeeper(cfg); err == nil || !strings.Contains(err.Error(), "count only with the report of the standby's") {
		t.Fatalf("no verifier for the standby's chip: %v", err)
	}
	// It names in every word the generation the standby's chain goes on
	// from: without it, no keeper.
	cfg = q.keeperConfig(1, shared_time.NewSystemClock())
	cfg.Continued, cfg.Outbox, cfg.Primary = true, side.outbox, side.verifier
	if _, err := NewKeeper(cfg); err == nil || !strings.Contains(err.Error(), "Restored required") {
		t.Fatalf("no generation restored: %v", err)
	}
	cfg.Restored = &sentinel.RestoredGeneration{Generation: 0, BundleSHA256: strings.Repeat("ab", 32)}
	// A record of the standby's sentinel that its chip did not vouch for at
	// the pinned measurement is no generation to hold: nothing is taken.
	stranger, err := tee.NewSimulated([]byte("another-image"), bytes.Repeat([]byte{0x31}, 32))
	must(t, err)
	cfg.Primary = tee.NewSimulatedVerifier(stranger.PublicKey(), stranger.Measurement())
	k, err := NewKeeper(cfg)
	must(t, err)
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); len(w.Held) != 0 || len(q.custodians[0].audit.Events()) != 0 {
		t.Fatalf("a keeper with another chip's verifier holds %+v", w)
	}
}

// Started again after the failover, a custodian takes its place from its
// own log (Resume): the failover it carried out, the restore, the chain.
// And it watches the standby as it watched the primary: a trigger there is
// declined on its record — one serial performs one failover — once.
func TestCustodians_StartedAgainAndATriggerOnTheStandby(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	_, reports, released := q.failedOver(side, 1, 3)
	restored := filepath.Join(q.restores, chain[1].KeyID)
	going := func(cfg *Config) { cfg.StandbyOutbox, cfg.StandbySentinel = side.outbox, side.verifier }

	// A new executor under the same policy is refused, as before: the
	// policy is spent. What is left is to go on.
	if _, err := q.executorWith(1, going); err == nil || !strings.Contains(err.Error(), "already carried out a failover") {
		t.Fatalf("a second failover under the same serial: %v", err)
	}
	// Without the standby's outbox there is nothing to go on with.
	if _, _, err := Resume(q.config(1, nil)); err == nil || !strings.Contains(err.Error(), "the standby's outbox and a verifier for its TEE are required") {
		t.Fatalf("resumed without the standby's outbox: %v", err)
	}
	resumed := map[int]*Executor{}
	for _, i := range []int{1, 3} {
		ex, pr, err := Resume(q.config(i, going))
		must(t, err)
		if ex.me == nil || int(ex.me.Index) != i || !pr.Spent() || pr.DecisionID != reports[i].Decision.DecisionID || pr.Released == nil ||
			pr.Released.Generation != 1 || pr.Released.BundleSHA256 != chain[1].BundleSHA256 || pr.Continued != nil {
			t.Fatalf("custodian %d resumed as %+v with %+v", i, ex.me, pr)
		}
		resumed[i] = ex
	}
	// The custodian that carried nothing out has nothing to go on with.
	if _, _, err := Resume(q.config(2, going)); err == nil || !strings.Contains(err.Error(), "has not carried out a failover") {
		t.Fatalf("the custodian that was lost resumed: %v", err)
	}

	words := &keeperWords{keepers: map[string]*Keeper{}}
	for _, i := range []int{1, 3} {
		k := q.continuing(i, side)
		must(t, k.Tend(context.Background()))
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
	}
	canary := q.goesOn(side, restored, filepath.Join(q.outbox, reports[1].Genome.Bundle), words)
	for _, i := range []int{1, 3} {
		wordTaken(t, side, i, wordsKeeper(words, q.pol.Custody.Custodians[i-1].Endpoint))
	}
	writeModel(t, restored, "weights v3, trained on the standby", 1.5, -2)
	side.wait(t, 2)
	side.named(t, 2)

	// The resumed executor records the chain, as the first run would have.
	for _, i := range []int{1, 3} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cr, err := resumed[i].Continue(ctx, released[i])
		cancel()
		must(t, err)
		if cr.Generation != 2 || cr.ParentBundleSHA256 != chain[1].BundleSHA256 {
			t.Fatalf("custodian %d, resumed, recorded %+v", i, cr)
		}
	}

	// An intruder on the standby: its sentinel reports it, and each
	// custodian declines on its own record.
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	for _, i := range []int{1, 3} {
		c := q.custodians[i-1]
		w, err := NewStandbyWatcher(q.pol, side.outbox, time.Now, side.verifier)
		must(t, err)
		var trig *Trigger
		deadline := time.Now().Add(10 * time.Second)
		for trig == nil && time.Now().Before(deadline) {
			if trig = w.Observe(); trig == nil {
				time.Sleep(10 * time.Millisecond)
			}
		}
		if trig == nil || trig.Kind != TriggerCompromise {
			t.Fatalf("custodian %d saw no compromise on the standby: %+v", i, trig)
		}
		before := len(c.audit.Events())
		declined, err := resumed[i].DeclineStandbyTrigger(*trig)
		must(t, err)
		if declined.Decision == nil || declined.Decision.Decision != DecisionDeclined || !strings.Contains(declined.Decision.Reason, "one serial performs one failover") ||
			len(c.audit.Events()) != before+1 {
			t.Fatalf("custodian %d: %+v, %d events after %d", i, declined.Decision, len(c.audit.Events()), before)
		}
		again, err := resumed[i].DeclineStandbyTrigger(*trig)
		must(t, err)
		if again.Decision.AuditID != declined.Decision.AuditID || len(c.audit.Events()) != before+1 {
			t.Fatalf("custodian %d declined the same trigger twice", i)
		}
	}
}

// A custodian's decision names no generation: the standby names the key it
// assembles, and the custodian vouches for it after. What its failover
// released is then what the restore's own record on its log says — once:
// a second restore under the same decision that says otherwise is refused.
// One authority's decision without its generation is refused as before.
func TestReadProgress_ACustodiansDecisionNamesNoGeneration(t *testing.T) {
	q := newQuorum(t)
	side := newStandbySide(t)
	q.turning(side)
	type restoredPayload struct {
		DecisionID   string    `json:"decision_id"`
		Generation   uint64    `json:"generation"`
		BundleSHA256 string    `json:"bundle_sha256"`
		RestoredAt   time.Time `json:"restored_at"`
	}
	bundleB, bundleC := strings.Repeat("b", 64), strings.Repeat("c", 64)
	decided := eventOf(t, 1, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: q.pol.Serial, PolicySHA256: q.pol.Digest(), DecisionID: "dec-9"})
	restored := eventOf(t, 2, audit_event.KindCrossCloudRestoreCompleted, restoredPayload{"dec-9", 4, bundleB, t0})

	// Decided, and no restore confirmed: the decision is open, and the
	// policy is not spent by it (decision 5).
	pr, err := ReadProgress(q.pol, []audit_event.AuditEvent{decided})
	must(t, err)
	if pr.Spent() || pr.Released != nil || pr.Open == nil || pr.Open.DecisionID != "dec-9" {
		t.Fatalf("decided, not yet restored: %+v", pr)
	}
	must(t, CheckNotSpent(q.pol, []audit_event.AuditEvent{decided}))
	pr, err = ReadProgress(q.pol, []audit_event.AuditEvent{decided, restored, restored})
	must(t, err)
	if !pr.Spent() || pr.Open != nil || pr.DecisionID != "dec-9" || pr.Released == nil || pr.Released.Generation != 4 || pr.Released.BundleSHA256 != bundleB || !pr.Released.RestoredAt.Equal(t0) {
		t.Fatalf("restored: %+v", pr)
	}
	if err := CheckNotSpent(q.pol, []audit_event.AuditEvent{decided, restored}); err == nil || !strings.Contains(err.Error(), "already carried out a failover (decision dec-9)") {
		t.Fatalf("a policy whose restore this custodian confirmed: %v", err)
	}

	// A decision that ran out its life is closed by a record of its own,
	// and the custodian may decide again: the second is open, the first is
	// not. Two open at once are not a log this code wrote.
	closed := eventOf(t, 2, audit_event.KindFailoverNotCompleted, notCompletedPayload{DecisionID: "dec-9", PolicySerial: q.pol.Serial, PolicySHA256: q.pol.Digest(), Index: 1, Reason: "no confirmed restore", DecidedAt: t0, ClosedAt: t0})
	pr, err = ReadProgress(q.pol, []audit_event.AuditEvent{decided, closed})
	must(t, err)
	if pr.Spent() || pr.Open != nil {
		t.Fatalf("a decision closed on the record: %+v", pr)
	}
	second := eventOf(t, 3, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: q.pol.Serial, PolicySHA256: q.pol.Digest(), DecisionID: "dec-10", DecidedAt: t0.Add(time.Hour)})
	pr, err = ReadProgress(q.pol, []audit_event.AuditEvent{decided, closed, second})
	must(t, err)
	if pr.Spent() || pr.Open == nil || pr.Open.DecisionID != "dec-10" || !pr.Open.DecidedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("a second decision after the first was closed: %+v", pr)
	}
	later := eventOf(t, 4, audit_event.KindCrossCloudRestoreCompleted, restoredPayload{"dec-10", 4, bundleB, t0})
	pr, err = ReadProgress(q.pol, []audit_event.AuditEvent{decided, closed, second, later})
	must(t, err)
	if !pr.Spent() || pr.DecisionID != "dec-10" || pr.Open != nil {
		t.Fatalf("the second decision's restore confirmed: %+v", pr)
	}
	if _, err := ReadProgress(q.pol, []audit_event.AuditEvent{decided, second}); err == nil || !strings.Contains(err.Error(), "two open decisions under policy serial") {
		t.Fatalf("two decisions open at once: %v", err)
	}
	if _, err := ReadProgress(q.pol, []audit_event.AuditEvent{decided, restored, closed, second, later}); err == nil || !strings.Contains(err.Error(), "two failovers carried out under policy serial") {
		t.Fatalf("two restores confirmed under two decisions: %v", err)
	}
	for name, second := range map[string]restoredPayload{
		"another generation": {"dec-9", 5, bundleB, t0},
		"another bundle":     {"dec-9", 4, bundleC, t0},
	} {
		if _, err := ReadProgress(q.pol, []audit_event.AuditEvent{decided, restored, eventOf(t, 3, audit_event.KindCrossCloudRestoreCompleted, second)}); err == nil ||
			!strings.Contains(err.Error(), "which the log already holds as the restore of generation 4") {
			t.Errorf("a second restore of %s: %v", name, err)
		}
	}

	// One authority decides which generation: its record must say it.
	single := q.pol
	single.Schema, single.Signature, single.Custody = "", nil, nil
	one, err := Sign(single, q.operator)
	must(t, err)
	lone := eventOf(t, 1, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: one.Serial, PolicySHA256: one.Digest(), DecisionID: "dec-9"})
	if _, err := ReadProgress(one, []audit_event.AuditEvent{lone}); err == nil || !strings.Contains(err.Error(), "without its decision ID or its generation") {
		t.Fatalf("one authority's decision without its generation: %v", err)
	}
}
