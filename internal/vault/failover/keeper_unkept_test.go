// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// unkept are the records, on a custodian's log, of shares kept of
// re-dealings that its keeper destroyed, in the order of the log.
func unkept(t *testing.T, c *custodian) []redealtDestroyedPayload {
	t.Helper()
	var out []redealtDestroyedPayload
	for _, e := range c.audit.Events() {
		if e.Kind != audit_event.KindKeyShareDestroyed {
			continue
		}
		var p redealtDestroyedPayload
		must(t, json.Unmarshal(e.Payload, &p))
		if p.Redealing != "" {
			out = append(out, p)
		}
	}
	return out
}

// keeps says whether a custodian's store of re-dealings has the share of
// that generation.
func (r redealt) keeps(rec sentinel.SealRecord) bool {
	_, ok := r[[2]string{aRedealing, rec.KeyID}]
	return ok
}

// The policy's count of generations is of what opens a share, and after a
// re-dealing that is the share the re-dealing made. A custodian keeps it
// while the policy has it keep the generation, and destroys it then as it
// destroys a key: on the standby's word that it holds a later generation
// whole, with the record first. Its word names the generation no more, and
// a custodian started again reads all of it from its log.
func TestKeeper_AShareKeptOfARedealingGoesWhenThePolicyNoLongerKeepsIt(t *testing.T) {
	r := newReplacing(t)
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]
	in0 := r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	// The key of the share replaced has gone; the share the re-dealing made
	// is one of the two generations the policy keeps.
	if r.keyHeld(2, gen0.Custody.Custodians[1].EscrowKey) || !r.kept.keeps(gen0) {
		t.Fatalf("after the re-dealing: the key held %v, the share kept %v", r.keyHeld(2, gen0.Custody.Custodians[1].EscrowKey), r.kept.keeps(gen0))
	}
	// Generation 2 puts generation 0 past what the policy keeps. The standby
	// does not answer, and nothing goes.
	gen2 := r.next(r.ks, 3, "weights v3")
	tend(t, r.ks...)
	if w := wordOf(t, k.Word()); !r.kept.keeps(gen0) || len(unkept(t, c2)) != 0 || !equalGenerations(heldGenerations(w), 0, 1, 2) || w.Held[0].Sharing != in0.ID() {
		t.Fatalf("with the standby silent: the share kept %v, %d destroyed, the word holds %+v", r.kept.keeps(gen0), len(unkept(t, c2)), w.Held)
	}

	// The standby answers: it holds generation 2 whole. The custodian's
	// store of re-dealings fails at the destruction: the record is on the
	// log, the pass says what failed, and the next one carries it out.
	r.holder.set(func(h *holder) { h.fail = nil })
	fail := errors.New("the disk does not answer")
	k.cfg.Redealt = failing{r.kept, &fail, nil}
	k.nextAsk = time.Time{}
	wantErr(t, "a store that fails at the destruction", k.Tend(context.Background()), "the disk does not answer")
	if !r.kept.keeps(gen0) || len(unkept(t, c2)) != 1 || len(k.unkept) != 1 {
		t.Fatalf("after the act failed: the share kept %v, %d records, to carry out %v", r.kept.keeps(gen0), len(unkept(t, c2)), k.unkept)
	}
	fail = nil
	tend(t, k)
	u := unkept(t, c2)
	_, sid := r.pol.Sentinel()
	if r.kept.keeps(gen0) || len(u) != 1 {
		t.Fatalf("with the standby's word: the share kept %v, %d records", r.kept.keeps(gen0), len(u))
	}
	if got := u[0]; got.Redealing != aRedealing || got.Generation != 0 || got.KeyID != ids.KeyID(gen0.KeyID) || got.Sharing != in0.ID() || got.Index != 2 ||
		got.Sentinel != sid || got.PolicySerial != r.pol.Serial || got.PolicySHA256 != hex.EncodeToString(r.pol.Digest()) || got.DestroyedAt.IsZero() ||
		got.Standby == nil || got.Standby.Generation != gen2.Generation || got.Standby.BundleSHA256 != gen2.BundleSHA256 ||
		!strings.Contains(got.Reason, "it has held generation 1, a later one, for the policy's quarantine; the standby holds generation 2 whole") {
		t.Fatalf("the record of the share's destruction: %+v, on %+v", got, got.Standby)
	}
	w := wordOf(t, k.Word())
	if !equalGenerations(heldGenerations(w), 1, 2) || len(w.Faults) != 0 || len(k.unkept) != 0 {
		t.Fatalf("the word after it: %+v; destructions not carried out: %v", w.Held, k.unkept)
	}
	// The shares of generations 1 and 2 are the sentinel's still, and stay.
	tend(t, k)
	again := r.keeperOf(2, r.clock, r.kept)
	tend(t, again)
	if w := wordOf(t, again.Word()); len(unkept(t, c2)) != 1 || !equalGenerations(heldGenerations(w), 1, 2) || len(again.redealt) != 0 || len(again.unkept) != 0 {
		t.Fatalf("after a pass more and a restart: %d records, the word holds %v, in force by a re-dealing %v, not carried out %v", len(unkept(t, c2)), heldGenerations(w), again.redealt, again.unkept)
	}
	_ = results
}

// What a custodian keeps of a re-dealing it keeps as it keeps a key: for
// the generations the sentinel's records and the policy's quarantine have
// it keep, and until it has itself held a later generation for the
// quarantine, by its own clock. The standby's word that it holds a later
// generation whole does not shorten either.
func TestKeeper_AShareKeptOfARedealingIsKeptForTheQuarantine(t *testing.T) {
	q := newQuorum(t)
	q.resign(func(p *Policy) { p.QuarantineSeconds = 3600 })
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	var leap atomic.Int64
	q.primaryClock = func() time.Time { return time.Now().Add(time.Duration(leap.Load())) }
	own := shared_time.NewFakeClock(time.Now().UTC())
	q.words = &keeperWords{keepers: map[string]*Keeper{}}
	kept := redealt{}
	c1 := q.custodians[0]
	c1.outbox = t.TempDir()
	k := q.keeperOf(1, own, kept)
	only := []*Keeper{k, nil, nil}
	// pass is one pass on the custodian's copy of the outbox as it is then,
	// less the files named: they are on their way.
	pass := func(less ...string) {
		t.Helper()
		copyOutbox(t, q.outbox, c1.outbox)
		for _, name := range less {
			must(t, os.Remove(filepath.Join(c1.outbox, name)))
		}
		tend(t, k)
	}
	pass()
	q.sentinel(context.Background())

	// Generation 0, and a re-dealing that puts it in force. An hour later, by
	// the custodian's clock, generation 1, and the same.
	gen0 := q.next(only, 1, "weights v1")
	// Generation 1 is sealed two minutes after generation 0 by the
	// primary's clock: in a later segment of a quarantine of an hour (a
	// segment is its 58th part; sentinel.Retention), so that generation 0
	// is not the anchor a custodian keeps under the quarantine.
	leap.Store(int64(2 * time.Minute))
	pass()
	q.inForceAt(c1, 1, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), kept, own.Now().UTC())
	// And a share of that generation it only keeps, of another re-dealing:
	// held to the same.
	apart := strings.Repeat("33", 32)
	kept[[2]string{apart, gen0.KeyID}] = kept[[2]string{aRedealing, gen0.KeyID}]
	only0 := func() bool {
		_, ok := kept[[2]string{apart, gen0.KeyID}]
		return ok
	}
	k.Changed()
	pass()
	own.Step(time.Hour + time.Second)
	gen1 := q.next(only, 2, "weights v2")
	pass()
	q.inForceAt(c1, 1, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), kept, own.Now().UTC())
	kept[[2]string{apart, gen1.KeyID}] = kept[[2]string{aRedealing, gen1.KeyID}]
	only1 := func() bool {
		_, ok := kept[[2]string{apart, gen1.KeyID}]
		return ok
	}
	k.Changed()
	pass()
	// The primary's clock leaps two hours: generations 2 and 3 are sealed
	// then, and generation 1 is the newest older than the quarantine — the
	// one a failover would choose. The standby holds generation 3 whole. The
	// shares of generation 3 have not reached the custodian's copy: it has
	// recorded nothing of that generation.
	leap.Store(int64(2 * time.Hour))
	q.next(only, 3, "weights v3")
	pass()
	gen3 := q.next(only, 4, "weights v4")
	pass(sentinel.SharesName(gen3.Generation))
	if _, recorded := k.seen[gen3.KeyID]; recorded {
		t.Fatal("the custodian recorded a generation whose shares have not reached it")
	}
	// Generation 0 is past what the sentinel's records have the custodian
	// keep. It has held generation 0 itself for an hour, and no later one for
	// that long; one later generation it has not held at all. The share
	// stays.
	if !kept.keeps(gen0) || !kept.keeps(gen1) || !only0() || len(unkept(t, c1)) != 0 {
		t.Fatalf("before a later generation was held for the quarantine: shares kept %v and %v, the one it only keeps %v, %d destroyed", kept.keeps(gen0), kept.keeps(gen1), only0(), len(unkept(t, c1)))
	}
	// An hour on it has held generation 1 for the quarantine, and the share
	// of generation 0 goes. That of generation 1 stays: a failover would
	// choose it, whatever the standby holds and however long the custodian
	// has held what followed.
	own.Step(time.Hour + time.Second)
	pass()
	if u := unkept(t, c1); kept.keeps(gen0) || only0() || !kept.keeps(gen1) || !only1() || len(u) != 2 || u[0].Generation != 0 || u[1].Generation != 0 || u[0].Redealing == u[1].Redealing {
		t.Fatalf("after the quarantine: shares kept %v and %v, those it only keeps %v and %v, records %+v", kept.keeps(gen0), kept.keeps(gen1), only0(), only1(), u)
	}
	own.Step(time.Hour)
	pass()
	if !kept.keeps(gen1) || !only1() || len(unkept(t, c1)) != 2 {
		t.Fatal("a share of the generation a failover would choose went")
	}
}

// A standby that is behind, a stop of the operator's — of everything, or
// of that standby alone, since this destruction rests on its word — and a
// stop list that cannot be read each keep the share, as they keep a key.
func TestKeeper_WhatKeepsAShareOfARedealing(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]
	// The escrow key of the policy has gone, on the standby's word; from
	// here the standby does not answer. The key of generation 0 goes for
	// the re-dealing, and after generation 2 no key of custodian two's is
	// past what the policy keeps: what is, is the share of the re-dealing.
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	r.next(r.ks, 3, "weights v3")
	tend(t, r.ks...)
	if d := destructions(t, c2); len(d) != 2 || len(d[0].Generations) != 0 || d[0].Standby == nil || len(d[1].Replaced) != 1 {
		t.Fatalf("the keys custodian two destroyed before: %+v", d)
	}
	// A keeper with no way to what the custodian keeps of re-dealings
	// destroys nothing of it, and records nothing of it.
	r.holder.set(func(h *holder) { h.fail = nil })
	tend(t, r.keeperOf(2, r.clock, nil))
	if !r.kept.keeps(gen0) || len(unkept(t, c2)) != 0 {
		t.Fatalf("a keeper with no way to the store: the share kept %v, %d destroyed on the record", r.kept.keeps(gen0), len(unkept(t, c2)))
	}
	r.words.answer(r.endpoint(2), k)
	stays := func(why, waiting string) {
		t.Helper()
		tend(t, k)
		if !r.kept.keeps(gen0) || len(unkept(t, c2)) != 0 || !strings.Contains(k.waiting, waiting) {
			t.Fatalf("%s: the share kept %v, %d destroyed, waiting because %q", why, r.kept.keeps(gen0), len(unkept(t, c2)), k.waiting)
		}
	}

	// The standby holds generation 0 whole and no later one: it may be the
	// last it could restore.
	r.holder.set(func(h *holder) {
		h.fail = nil
		h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen0), true }
	})
	stays("a standby that is behind", "the standby holds generation 0 whole: what opens it and the 1 before it is kept")

	r.holder.set(func(h *holder) { h.say = nil })
	c2.stop = revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"}
	stays("the operator's stop", "the operator's stop: operator stop in force (revocation serial 2)")

	m := r.standby.Measurement()
	c2.stop = revocation.List{Serial: 3, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(m[:])}}}
	stays("the standby stopped", "destination measurement revoked by the operator")

	stop := k.cfg.Stop
	k.cfg.Stop = func(tee.Provider, []byte) (bool, string, error) {
		return false, "", errors.New("the list does not verify")
	}
	k.nextAsk = time.Time{}
	wantErr(t, "a stop list that cannot be read", k.Tend(context.Background()), "the operator's stop list: the list does not verify")
	if !r.kept.keeps(gen0) {
		t.Fatal("the share went with the stop list unread")
	}
	k.cfg.Stop = stop

	c2.stop = revocation.List{Serial: 4}
	tend(t, k)
	if r.kept.keeps(gen0) || len(unkept(t, c2)) != 1 || k.waiting != "" || len(k.unkept) != 0 {
		t.Fatalf("with the stop lifted: the share kept %v, %d destroyed, waiting %q, to carry out still %v", r.kept.keeps(gen0), len(unkept(t, c2)), k.waiting, k.unkept)
	}
	_ = results
}

// A custodian that took no share from the sentinel — the machine that came
// in — holds every generation by the re-dealing alone. When it first
// recorded a generation is then the time on the re-dealing's record, and
// the policy's count goes by that: the share of the oldest generation
// goes when the policy no longer keeps it. A copy of the outbox that has
// lost that generation's record keeps nothing alive: the generation is on
// the custodian's own log.
func TestKeeper_TheMachineThatCameInKeepsWhatThePolicyHasItKeep(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(context.Background())
	// Custodian three says nothing more and takes nothing: its shares go to
	// the key its first word offered, and it holds what a re-dealing puts in
	// force for it.
	others := []*Keeper{r.ks[0], r.ks[1], nil}
	r.taken(3, r.ks[2])
	r.words.answer(r.endpoint(3), nil)
	var gens []sentinel.SealRecord
	for i, content := range []string{"weights v1", "weights v2", "weights v3", "weights v4"} {
		gens = append(gens, r.next(others, i+1, content))
		tend(t, others...)
	}
	c3 := r.custodians[2]
	for _, g := range gens {
		r.inForce(c3, 3, aRedealing, g.Generation, g.KeyID, g.Custody.Commitments.ID(), r.kept)
	}
	// Its copy of the outbox has lost the record of generation 0.
	cut := t.TempDir()
	copyOutbox(t, c3.outbox, cut)
	must(t, os.Remove(filepath.Join(cut, sentinel.RecordName(0))))
	c3.outbox = cut
	k := r.keeperOf(3, r.clock, r.kept)
	tend(t, k)
	// The two oldest go, the older first; the policy keeps two.
	u := unkept(t, c3)
	if r.kept.keeps(gens[0]) || r.kept.keeps(gens[1]) || !r.kept.keeps(gens[2]) || !r.kept.keeps(gens[3]) ||
		len(u) != 2 || u[0].Generation != 0 || u[1].Generation != 1 || kindsOf(c3)[audit_event.KindKeyShareHeld] != 0 {
		t.Fatalf("the machine that came in: shares kept %v %v %v %v, records %+v", r.kept.keeps(gens[0]), r.kept.keeps(gens[1]), r.kept.keeps(gens[2]), r.kept.keeps(gens[3]), u)
	}
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 2, 3) || len(k.unkept) != 0 {
		t.Fatalf("its word holds %v; to carry out still: %v", heldGenerations(w), k.unkept)
	}
	_ = results
}

// failing is a custodian's store of re-dealings that destroys nothing
// while fail is set, and remembers the time of the last destruction it was
// asked for.
type failing struct {
	redealt
	fail *error
	at   *time.Time
}

func (f failing) Destroy(redealing, keyID string, at time.Time) error {
	if f.at != nil {
		*f.at = at
	}
	if *f.fail != nil {
		return *f.fail
	}
	return f.redealt.Destroy(redealing, keyID, at)
}

// A destruction that is on the custodian's log and was not carried out —
// it stopped between the record and the act, or the act failed — is
// carried out at its next pass, before anything else, with nothing
// recorded again: the record stands. Which share a record is of, it says
// itself — the re-dealing and the sharing: a record of the generation's
// share in another re-dealing, or of another sharing of it, takes nothing
// from what the custodian holds.
func TestKeeper_ADestructionOfAShareOnTheRecordIsCarriedOut(t *testing.T) {
	r := newReplacing(t)
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	// Generation 2 puts generation 0 past the two the policy keeps.
	r.next(r.ks, 3, "weights v3")
	tend(t, r.ks...)
	c2 := r.custodians[1]
	in0 := r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	emit := func(p any) {
		t.Helper()
		raw, err := json.Marshal(p)
		must(t, err)
		_, err = c2.audit.Emit(audit_event.KindKeyShareDestroyed, raw, "", "", "")
		must(t, err)
	}
	gone := replace.GoneSharePayload{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), Index: 2, InForce: aRedealing,
		Generation: gen0.Generation, KeyID: gen0.KeyID, Reason: "the generation is in force in another re-dealing of the set", DestroyedAt: time.Now().UTC()}
	// The generation's share in another re-dealing, of the same sharing by
	// its name; and another sharing of it in this one.
	other := gone
	other.Redealing, other.Sharing = strings.Repeat("22", 32), in0.ID()
	emit(other)
	other.Redealing, other.Sharing = aRedealing, strings.Repeat("ab", 32)
	emit(other)
	k := r.keeperOf(2, r.clock, r.kept)
	tend(t, k)
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0, 1, 2) || w.Held[0].Sharing != in0.ID() || !r.kept.keeps(gen0) || len(k.unkept) != 0 {
		t.Fatalf("records of other shares of the generation: the word holds %+v, the share kept %v, to carry out %v", w.Held, r.kept.keeps(gen0), k.unkept)
	}

	// The record of this share's destruction, and the custodian stops.
	at := time.Now().UTC().Add(-time.Minute)
	_, sid := r.pol.Sentinel()
	emit(redealtDestroyedPayload{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), Sentinel: sid, Index: 2,
		Redealing: aRedealing, Generation: gen0.Generation, KeyID: ids.KeyID(gen0.KeyID), Sharing: in0.ID(), Reason: "a destruction on the record", DestroyedAt: at})
	records := len(c2.audit.Events())

	// Started again with no way to what it keeps of re-dealings, it cannot
	// carry the record out, and says so.
	bare := r.keeperOf(2, r.clock, nil)
	wantErr(t, "no way to what it keeps", bare.Tend(context.Background()), "its keeper has no way to what it keeps of re-dealings")

	// Started again with a store that fails, it holds the generation no more
	// and goes on trying; then the store works.
	fail := errors.New("the disk does not answer")
	var asked time.Time
	k = r.keeperOf(2, r.clock, failing{r.kept, &fail, &asked})
	if _, holds := k.redealt[gen0.KeyID]; holds || !k.unkept[[2]string{aRedealing, gen0.KeyID}].Equal(at) {
		t.Fatalf("started on the record: holds %v, to carry out %v", holds, k.unkept)
	}
	wantErr(t, "a store that fails", k.Tend(context.Background()), "the disk does not answer")
	if !r.kept.keeps(gen0) || len(k.unkept) != 1 {
		t.Fatalf("after the act failed: the share kept %v, to carry out %v", r.kept.keeps(gen0), k.unkept)
	}
	fail = nil
	tend(t, k)
	if w := wordOf(t, k.Word()); r.kept.keeps(gen0) || len(k.unkept) != 0 || len(c2.audit.Events()) != records || !equalGenerations(heldGenerations(w), 1, 2) || len(w.Faults) != 0 {
		t.Fatalf("carried out: the share kept %v, to carry out %v, %d records more, the word holds %v and says the faults %+v", r.kept.keeps(gen0), k.unkept, len(c2.audit.Events())-records, heldGenerations(w), w.Faults)
	}
	// At the time the record says, as the record stands.
	if !asked.Equal(at) {
		t.Fatalf("the destruction was carried out as of %s; the record says %s", asked, at)
	}
	_ = results
}

// unlisted is a custodian's store of re-dealings that cannot say what it
// keeps.
type unlisted struct{ redealt }

func (unlisted) Kept() ([]KeptShare, error) { return nil, errors.New("the store is not read") }

// The count is of every share a custodian keeps of a re-dealing, and not
// only of the one it holds a generation by. A share it made in a re-dealing
// that never put it in force — one that did not come to stand, or whose
// generation a later re-dealing overtook — is kept while the policy has it
// keep the generation, and destroyed then as the other is: on the standby's
// word, the record first, and carried out by a custodian that was started
// again between the record and the act — on the record that is there, and
// no second one.
func TestKeeper_AShareItOnlyKeepsOfARedealingGoesByTheSameCount(t *testing.T) {
	r := newReplacing(t)
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	gen1 := r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]
	// The rig's store of re-dealings is custodian two's here: the other two
	// keep nothing, and count nothing of what is another machine's.
	r.ks[0], r.ks[2] = r.keeperOf(1, r.clock, redealt{}), r.keeperOf(3, r.clock, redealt{})
	// Custodian two made a share of each generation in a re-dealing that
	// put neither in force for it.
	apart := strings.Repeat("33", 32)
	made := func(rec sentinel.SealRecord) keyshare.Commitments {
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		must(t, err)
		shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
		must(t, err)
		r.kept[[2]string{apart, rec.KeyID}] = struct {
			share       keyshare.Share
			commitments keyshare.Commitments
		}{shares[1], cm}
		return cm
	}
	of0 := made(gen0)
	made(gen1)
	keeps := func(rec sentinel.SealRecord) bool {
		_, ok := r.kept[[2]string{apart, rec.KeyID}]
		return ok
	}
	// And something the store has under a name that is no genome key's: of
	// no generation, and never counted.
	nameless := [2]string{apart, "what is no genome key"}
	r.kept[nameless] = r.kept[[2]string{apart, gen0.KeyID}]
	tend(t, k)
	// What it only keeps is none of what it holds: its word names the
	// sentinel's sharings. And its opening would name nothing: the
	// re-dealing those shares are of does not stand for it.
	said, err := k.Holdings()
	must(t, err)
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0, 1) || w.Held[0].Sharing != gen0.Custody.Commitments.ID() || len(said) != 0 {
		t.Fatalf("with shares it only keeps: the word holds %+v, by re-dealings %+v", w.Held, said)
	}
	// Generation 2 puts generation 0 past what the policy keeps. The standby
	// does not answer, and nothing goes.
	gen2 := r.next(r.ks, 3, "weights v3")
	tend(t, r.ks...)
	if !keeps(gen0) || !keeps(gen1) || len(unkept(t, c2)) != 0 {
		t.Fatalf("with the standby silent: kept %v and %v, %d destroyed", keeps(gen0), keeps(gen1), len(unkept(t, c2)))
	}
	// A store that cannot say what it keeps: the pass says so, and nothing
	// is destroyed.
	r.holder.set(func(h *holder) { h.fail = nil })
	k.cfg.Redealt = unlisted{r.kept}
	k.nextAsk = time.Time{}
	wantErr(t, "a store that cannot say what it keeps", k.Tend(context.Background()), "what this custodian keeps of re-dealings: the store is not read")
	if !keeps(gen0) || len(unkept(t, c2)) != 0 {
		t.Fatalf("with the store unread: kept %v, %d destroyed", keeps(gen0), len(unkept(t, c2)))
	}
	// The standby holds generation 2 whole, and the store fails at the
	// destruction: the record is on the log, and the share is there still.
	fail := errors.New("the disk does not answer")
	k.cfg.Redealt = failing{r.kept, &fail, nil}
	k.nextAsk = time.Time{}
	wantErr(t, "a store that fails at the destruction", k.Tend(context.Background()), "the disk does not answer")
	if !keeps(gen0) || len(unkept(t, c2)) != 1 {
		t.Fatalf("after the act failed: the share kept %v, %d records", keeps(gen0), len(unkept(t, c2)))
	}
	// The custodian is started again. Its keeper has the destruction on its
	// record to carry out, and carries it out: no second record.
	again := r.keeperOf(2, r.clock, r.kept)
	r.ks[1] = again
	if len(again.unkept) != 1 {
		t.Fatalf("a keeper started again has %d destructions on its record to carry out", len(again.unkept))
	}
	tend(t, again)
	tend(t, again)
	u := unkept(t, c2)
	_, sid := r.pol.Sentinel()
	if keeps(gen0) || !keeps(gen1) || len(u) != 1 || len(again.unkept) != 0 {
		t.Fatalf("after the restart: generation 0 kept %v, generation 1 kept %v, %d records, to carry out %v", keeps(gen0), keeps(gen1), len(u), again.unkept)
	}
	if got := u[0]; got.Redealing != apart || got.Generation != 0 || got.KeyID != ids.KeyID(gen0.KeyID) || got.Sharing != of0.ID() || got.Index != 2 || got.Sentinel != sid ||
		got.Standby == nil || got.Standby.Generation != gen2.Generation ||
		!strings.Contains(got.Reason, "it has held generation 1, a later one, for the policy's quarantine; the standby holds generation 2 whole") {
		t.Fatalf("the record of the share's destruction: %+v, on %+v", got, got.Standby)
	}

	// Generation 1 comes in force by a re-dealing, and the custodian keeps a
	// share of it of the other re-dealing still. When the policy no longer
	// has it keep the generation both go: the one it holds it by, and the
	// one it only keeps.
	r.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), r.kept)
	again.Changed()
	tend(t, again)
	r.next(r.ks, 4, "weights v4")
	tend(t, r.ks...)
	again.nextAsk = time.Time{}
	tend(t, again)
	u = unkept(t, c2)
	if keeps(gen1) || r.kept.keeps(gen1) || len(u) != 3 || u[1].Generation != 1 || u[2].Generation != 1 || u[1].Redealing != aRedealing || u[2].Redealing != apart {
		t.Fatalf("generation 1, held by one re-dealing and kept of another, past the count: kept %v and %v, records %+v", r.kept.keeps(gen1), keeps(gen1), u)
	}
	if _, there := r.kept[nameless]; !there {
		t.Fatal("what the store has under a name that is no genome key's was counted with a generation, and destroyed")
	}
	_ = results
}
