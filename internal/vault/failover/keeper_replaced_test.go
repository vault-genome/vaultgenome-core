// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// replacing is three custodians' keepers, each with the way to what its
// custodian keeps of re-dealings, and the sentinel asking them for their
// words. Each has said its first word, which offers the key of its first
// share.
type replacing struct {
	*quorum
	clock shared_time.Clock
	words *keeperWords
	kept  redealt
	ks    []*Keeper
}

func newReplacing(t *testing.T) *replacing {
	t.Helper()
	r := &replacing{quorum: newQuorum(t, 1.5, -2), clock: shared_time.NewSystemClock(), words: &keeperWords{keepers: map[string]*Keeper{}}, kept: redealt{}}
	r.quorum.words = r.words
	for i := 1; i <= 3; i++ {
		r.ks = append(r.ks, r.keeperOf(i, r.clock, r.kept))
	}
	tend(t, r.ks...)
	return r
}

// endpoint is where the sentinel asks custodian i for its word.
func (r *replacing) endpoint(i int) string { return r.pol.Custody.Custodians[i-1].Endpoint }

// said waits until the sentinel's heartbeat says that the sentinel holds a
// word of custodian i's with that number, or a later one.
func (r *replacing) said(i int, seq uint64) {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		h, _, err := sentinel.ReadHeartbeat(r.outbox, r.sentinelKey.Public())
		if err == nil && h.Custody != nil && h.Custody.Holders[i-1].Word >= seq {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.t.Fatalf("no heartbeat says that the sentinel holds word %d of custodian %d", seq, i)
}

// keyHeld says whether custodian i's store still has the key with that tag.
func (r *replacing) keyHeld(i int, tag string) bool {
	r.t.Helper()
	key, ok := r.store(r.custodians[i-1]).Lookup(tag)
	if !ok {
		r.t.Fatalf("custodian %d has no record of the key %s", i, tag)
	}
	return key.Held()
}

// The acceptance of the rule. A re-dealing puts the new share of a
// generation in force for a custodian; the share the sentinel dealt it is
// of a sharing that is replaced, and what opens its envelope is destroyed:
// the key, once the sentinel's records show that it deals to a later one.
// No standby is asked, and the policy's count of generations to keep is
// not waited for — the generation is held still, by the re-dealing, and the
// custodian's word goes on naming it. The record of the destruction names
// what it rests on. Started again, the custodian reads all of it from its
// log and does nothing twice.
func TestKeeper_TheKeyOfAShareARedealingReplacedIsDestroyed(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	gen1 := r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]
	tag0, tag1 := gen0.Custody.Custodians[1].EscrowKey, gen1.Custody.Custodians[1].EscrowKey
	if tag0 == tag1 || !r.keyHeld(2, tag0) || !r.keyHeld(2, tag1) {
		t.Fatalf("custodian two's keys of generations 0 and 1: %s and %s", tag0, tag1)
	}
	// The policy has a custodian keep two generations, and from here the
	// standby does not answer: by the policy and on the standby's word
	// neither key goes.
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	tend(t, k)
	before := destructions(t, c2)

	in0 := r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	d := destructions(t, c2)
	if len(d) != len(before)+1 {
		t.Fatalf("%d destructions on custodian two's log, %d before the re-dealing", len(d), len(before))
	}
	got := d[len(d)-1]
	want := replacedGround{Generation: 0, KeyID: ids.KeyID(gen0.KeyID), Redealing: aRedealing, Sharing: in0.ID()}
	if got.EscrowKey != tag0 || !equalGenerations(got.Generations, 0) || len(got.KeyIDs) != 1 || got.KeyIDs[0] != ids.KeyID(gen0.KeyID) ||
		got.Standby != nil || len(got.Replaced) != 1 || got.Replaced[0] != want || got.Index != 2 || got.PolicySerial != r.pol.Serial || got.DestroyedAt.IsZero() ||
		!strings.Contains(got.Reason, "a re-dealing replaced") || !strings.Contains(got.Reason, "the sentinel deals to a later key of this custodian's since generation 1") {
		t.Fatalf("the record of the destruction: %+v", got)
	}
	if r.keyHeld(2, tag0) || !r.keyHeld(2, tag1) {
		t.Fatalf("the key of generation 0 held: %v; of generation 1: %v", r.keyHeld(2, tag0), r.keyHeld(2, tag1))
	}
	if _, err := r.store(c2).Private(tag0); !errors.Is(err, sharekeys.ErrDestroyed) {
		t.Fatalf("the key of the envelope after its destruction: %v", err)
	}
	held := func(k *Keeper) string {
		w := wordOf(t, k.Word())
		return fmt.Sprintf("%v %v", heldGenerations(w), w.Held)
	}
	w := wordOf(t, k.Word())
	if !equalGenerations(heldGenerations(w), 0, 1) || w.Held[0].Sharing != in0.ID() || w.Held[1].Sharing != gen1.Custody.Commitments.ID() || len(w.Faults) != 0 {
		t.Fatalf("the word after the destruction: %+v", w)
	}
	// Nothing again at the next pass, and nothing by a custodian started
	// again: it reads from its log what it holds and what it destroyed.
	tend(t, k)
	again := r.keeperOf(2, r.clock, r.kept)
	tend(t, again)
	if n := len(destructions(t, c2)); n != len(d) || held(again) != held(k) {
		t.Fatalf("%d destructions after a pass more and a restart, %d before; the word %s, and %s before", n, len(d), held(again), held(k))
	}
	if _, taken := again.held[gen0.KeyID]; taken || again.redealt[gen0.KeyID].sharing != in0.ID() || !again.destroyed[tag0] {
		t.Fatalf("started again it knows: taken %v, in force %+v, destroyed %v", taken, again.redealt[gen0.KeyID], again.destroyed[tag0])
	}

	// The key of generation 1 goes the same way once generation 1 is in
	// force by a re-dealing and the sentinel has dealt to a later key. Where
	// what the sentinel dealt to it began is shown by the record of
	// generation 0, which deals to another key.
	r.ks[1] = again
	gen2 := r.next(r.ks, 3, "weights v3")
	tend(t, r.ks...)
	in1 := r.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), r.kept)
	again.Changed()
	tend(t, again)
	d = destructions(t, c2)
	got = d[len(d)-1]
	if got.EscrowKey != tag1 || !equalGenerations(got.Generations, 1) || len(got.Replaced) != 1 || got.Replaced[0].Sharing != in1.ID() || got.Standby != nil ||
		!strings.Contains(got.Reason, "since generation 2") || r.keyHeld(2, tag1) || !r.keyHeld(2, gen2.Custody.Custodians[1].EscrowKey) {
		t.Fatalf("the destruction of the key of generation 1: %+v", got)
	}
	if w := wordOf(t, again.Word()); !equalGenerations(heldGenerations(w), 0, 1, 2) || w.Held[1].Sharing != in1.ID() {
		t.Fatalf("the word after both: %+v", w.Held)
	}
	_ = results
}

// A custodian's record of a chain another sentinel continued says nothing
// of where this sentinel's chain begins: the key of the first generation of
// this one goes as it would without that record.
func TestKeeper_AnotherSentinelsContinuedChainSaysNothingOfWhereThisOneBegins(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	raw, err := json.Marshal(continuedPayload{PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(), Sentinel: "sentinel-0000000000000000",
		Generation: 5, ParentGeneration: 4, ParentBundleSHA256: strings.Repeat("ab", 32), RecordedAt: time.Now().UTC()})
	must(t, err)
	_, err = c2.audit.Emit(audit_event.KindChainContinued, raw, "", "", "")
	must(t, err)
	before := len(destructions(t, c2))

	tag0 := gen0.Custody.Custodians[1].EscrowKey
	r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	if d := destructions(t, c2); k.chainBegins != 0 || r.keyHeld(2, tag0) || len(d) != before+1 || d[len(d)-1].EscrowKey != tag0 {
		t.Fatalf("with another sentinel's chain on the log: the chain begins at %d, the key of generation 0 held %v, %d destructions more", k.chainBegins, r.keyHeld(2, tag0), len(d)-before)
	}
	// Nor does it say where this one ends, to a keeper whose chain is not
	// closed: the end of a chain is for the keeper that tends it closed.
	if k.ended != nil {
		t.Fatalf("the keeper of a chain that is not closed has it end at %+v", k.ended)
	}
	_ = results
}

// held is a custodian whose key of generation 0 a re-dealing has made the
// key of a replaced share, and nothing has destroyed: the sentinel took
// the word that offers the custodian's next key — its third — and is given
// no later one; and the share the re-dealing made is not where the
// custodian keeps it.
type held struct {
	*replacing
	c2      *custodian
	k       *Keeper
	gen0    sentinel.SealRecord
	in0     string
	tag0    string
	third   uint64
	before  int
	results <-chan sentinel.Result
	// back puts the share of the re-dealing where the custodian keeps it.
	back func()
}

// The sentinel deals a custodian's next share to the key of the newest
// word it holds of it. While that is the word that offered a key, the key
// stays, whatever a re-dealing replaced: the next generation may come to
// it. And it stays while the share the re-dealing made is not where the
// custodian keeps it.
func newHeld(t *testing.T) *held {
	t.Helper()
	r := newReplacing(t)
	h := &held{replacing: r, c2: r.custodians[1], k: r.ks[1]}
	h.results = r.sentinel(context.Background())
	h.gen0 = r.next(r.ks, 1, "weights v1")
	c2, k := h.c2, h.k
	h.tag0 = h.gen0.Custody.Custodians[1].EscrowKey
	first := wordOf(t, k.Word()).Seq
	// Custodian two is not asked from here: the sentinel keeps its first
	// word, which offers the key generation 0 went to.
	r.words.answer(r.endpoint(2), nil)
	tend(t, k)
	second := wordOf(t, k.Word()).Seq
	if k.offers.since != second || second <= first || k.offers.key == h.tag0 {
		t.Fatalf("after generation 0 the word offers %+v; words %d and %d", k.offers, first, second)
	}
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	h.before = len(destructions(t, c2))

	h.in0 = r.inForce(c2, 2, aRedealing, h.gen0.Generation, h.gen0.KeyID, h.gen0.Custody.Commitments.ID(), r.kept).ID()
	k.Changed()
	tend(t, k)
	if !r.keyHeld(2, h.tag0) || len(destructions(t, c2)) != h.before || k.staying != "" || k.sentinelHolds != first {
		t.Fatalf("the sentinel holds word %d, which offers the key: held %v, %d destructions, staying %q", k.sentinelHolds, r.keyHeld(2, h.tag0), len(destructions(t, c2)), k.staying)
	}
	h.third = wordOf(t, k.Word()).Seq
	if h.third <= second || k.offers.since != second {
		t.Fatalf("the word that names the new sharing is word %d after %d; the key is offered since %d", h.third, second, k.offers.since)
	}

	// The sentinel takes that word, and is given no later one.
	r.words.answer(r.endpoint(2), k)
	r.taken(2, k)
	r.said(2, h.third)
	r.words.answer(r.endpoint(2), nil)
	// The share the re-dealing made is not where the custodian keeps it: the
	// key stays, the custodian says why, and its word names the generation
	// no more — a word later than the one the sentinel holds.
	at := [2]string{aRedealing, h.gen0.KeyID}
	share := r.kept[at]
	delete(r.kept, at)
	h.back = func() { r.kept[at] = share }
	tend(t, k)
	fourth := wordOf(t, k.Word())
	if !r.keyHeld(2, h.tag0) || !strings.Contains(k.staying, "generation 0 is in force by a re-dealing, and the share it made is not where this custodian keeps it") ||
		fourth.Seq <= h.third || len(fourth.Held) != 0 || k.sentinelHolds != h.third {
		t.Fatalf("without the share of the re-dealing: held %v, staying %q, word %d holds %v, the sentinel holds word %d", r.keyHeld(2, h.tag0), k.staying, fourth.Seq, fourth.Held, k.sentinelHolds)
	}
	return h
}

// The key of a replaced share goes when the sentinel's heartbeat names a
// word of the custodian's that offers a later key — a word, and not the
// newest: what the custodian has said since without making another key
// changes nothing of where the sentinel deals.
func TestKeeper_AKeyOfReplacedSharesWaitsUntilTheSentinelHoldsALaterWord(t *testing.T) {
	h := newHeld(t)
	// With the share there again the key goes: the sentinel holds word
	// three, and the key that word offers is offered since word two.
	h.back()
	tend(t, h.k)
	d := destructions(t, h.c2)
	if h.keyHeld(2, h.tag0) || len(d) != h.before+1 || d[len(d)-1].EscrowKey != h.tag0 || len(d[len(d)-1].Replaced) != 1 || d[len(d)-1].Replaced[0].Sharing != h.in0 ||
		!strings.Contains(d[len(d)-1].Reason, fmt.Sprintf("the sentinel holds this custodian's word %d, which offers a later key", h.third)) || h.k.staying != "" {
		t.Fatalf("once the sentinel holds a word that offers a later key: held %v, destructions %+v, staying %q", h.keyHeld(2, h.tag0), d, h.k.staying)
	}
	_ = h.results
}

// What a heartbeat says of the word the sentinel holds counts at the pass
// that reads it, with the copy of the outbox as it is then. A heartbeat
// that names a generation the copy does not hold yet says nothing of where
// that generation went — to the key, for all the custodian can see — and
// what an earlier heartbeat said, when the copy was whole, does not stand
// in for it.
func TestKeeper_AHeartbeatAheadOfTheCopySaysNothingOfWhereTheSentinelDeals(t *testing.T) {
	h := newHeld(t)
	k := h.k
	// The sentinel seals generation 1; its record has not reached custodian
	// two's copy, and the heartbeat that names it has.
	gen1 := h.next([]*Keeper{h.ks[0], nil, h.ks[2]}, 2, "weights v2")
	if gen1.Custody.Custodians[1].EscrowKey == h.tag0 {
		t.Fatal("generation 1 went to the key of generation 0")
	}
	whole, behind := k.cfg.Outbox, t.TempDir()
	copyOutbox(t, whole, behind)
	must(t, os.Remove(filepath.Join(behind, sentinel.RecordName(1))))
	k.cfg.Outbox = behind
	h.back()
	tend(t, k)
	if !h.keyHeld(2, h.tag0) || k.sentinelHolds != 0 || len(destructions(t, h.c2)) != h.before {
		t.Fatalf("on a copy behind the heartbeat: the key held %v, the sentinel's word counts as %d", h.keyHeld(2, h.tag0), k.sentinelHolds)
	}
	// The record arrives: generation 1 went to a later key.
	k.cfg.Outbox = whole
	tend(t, k)
	d := destructions(t, h.c2)
	if h.keyHeld(2, h.tag0) || len(d) != h.before+1 || d[len(d)-1].EscrowKey != h.tag0 || !strings.Contains(d[len(d)-1].Reason, "since generation 1") {
		t.Fatalf("with the record there: held %v, destructions %+v", h.keyHeld(2, h.tag0), d)
	}
	_ = h.results
}

// A key the custodian's word offers is not destroyed, though every share
// it opens is replaced and the sentinel holds that very word: that word is
// why the next generation would come to it. A re-dealing can be that fast —
// it deals a generation anew before the custodian's keeper has passed.
func TestKeeper_TheKeyItsWordOffersStays(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(context.Background())
	r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]
	// The sentinel takes the word that offers custodian two's next key, and
	// deals generation 1 to it. Custodian two's keeper has not passed since.
	offered := k.offers
	gen1 := r.next(r.ks, 2, "weights v2")
	tag1 := gen1.Custody.Custodians[1].EscrowKey
	if tag1 != offered.key {
		t.Fatalf("generation 1 went to %s; the word offers %s", tag1, offered.key)
	}
	r.said(2, offered.since)
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	before := len(destructions(t, c2))

	r.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	if !r.keyHeld(2, tag1) || len(destructions(t, c2)) != before {
		t.Fatalf("the key the word offered when the pass began: held %v, %d destructions more", r.keyHeld(2, tag1), len(destructions(t, c2))-before)
	}
	// That pass made the next key and said so. Once the sentinel holds that
	// word, the key of generation 1 goes.
	if k.offers.key == tag1 || kindsOf(c2)["KEY_SHARE_HELD"] != 1 {
		t.Fatalf("after the pass the word offers %+v, and the log has %d shares taken", k.offers, kindsOf(c2)["KEY_SHARE_HELD"])
	}
	r.taken(2, k)
	r.said(2, k.offers.since)
	tend(t, k)
	if d := destructions(t, c2); r.keyHeld(2, tag1) || len(d) != before+1 || d[len(d)-1].EscrowKey != tag1 {
		t.Fatalf("once the sentinel holds the word that offers the next key: held %v, %+v", r.keyHeld(2, tag1), d)
	}
	_ = results
}

// The sentinel dealt two generations to one key of a custodian's: it held
// the same word of that custodian for both. The key opens both shares, and
// stays while one of them is of a sharing no re-dealing replaced.
func TestKeeper_AKeyThatOpensAShareNotReplacedStays(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(context.Background())
	c2, k := r.custodians[1], r.ks[1]
	r.taken(2, k)
	r.words.answer(r.endpoint(2), nil)
	others := []*Keeper{r.ks[0], nil, r.ks[2]}
	gen0 := r.next(others, 1, "weights v1")
	tend(t, r.ks...)
	gen1 := r.next(others, 2, "weights v2")
	tend(t, r.ks...)
	tag := gen0.Custody.Custodians[1].EscrowKey
	if gen1.Custody.Custodians[1].EscrowKey != tag {
		t.Fatalf("generations 0 and 1 went to %s and %s", tag, gen1.Custody.Custodians[1].EscrowKey)
	}
	// The sentinel takes custodian two's word again, and generation 2 goes
	// to a later key.
	r.words.answer(r.endpoint(2), k)
	gen2 := r.next(r.ks, 3, "weights v3")
	tend(t, r.ks...)
	if gen2.Custody.Custodians[1].EscrowKey == tag {
		t.Fatal("generation 2 went to the key of generations 0 and 1")
	}
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	before := len(destructions(t, c2))

	in0 := r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	if !r.keyHeld(2, tag) || len(destructions(t, c2)) != before {
		t.Fatal("the key went with the share of generation 1 not replaced")
	}
	in1 := r.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	d := destructions(t, c2)
	if r.keyHeld(2, tag) || len(d) != before+1 {
		t.Fatalf("with both replaced: held %v, %d destructions more", r.keyHeld(2, tag), len(d)-before)
	}
	got := d[len(d)-1]
	if got.EscrowKey != tag || !equalGenerations(got.Generations, 0, 1) || len(got.Replaced) != 2 ||
		got.Replaced[0] != (replacedGround{Generation: 0, KeyID: ids.KeyID(gen0.KeyID), Redealing: aRedealing, Sharing: in0.ID()}) ||
		got.Replaced[1] != (replacedGround{Generation: 1, KeyID: ids.KeyID(gen1.KeyID), Redealing: aRedealing, Sharing: in1.ID()}) {
		t.Fatalf("the record: %+v", got)
	}
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0, 1, 2) || w.Held[0].Sharing != in0.ID() || w.Held[1].Sharing != in1.ID() {
		t.Fatalf("the word: %+v", w.Held)
	}
	_ = results
}

// Only a person stops it (ADR 0042, decision 10): the operator's stop of
// everything keeps this key too, and a stop list that cannot be read
// destroys nothing. A stop of the standby alone does not keep it: this
// destruction rests on no standby's word.
func TestKeeper_AKeyOfReplacedSharesAndTheOperatorsStop(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]
	tag0 := gen0.Custody.Custodians[1].EscrowKey
	before := len(destructions(t, c2))

	c2.stop = revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"}
	r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	if !r.keyHeld(2, tag0) || len(destructions(t, c2)) != before || !strings.Contains(k.staying, "the operator's stop: operator stop in force (revocation serial 2): an intrusion is being looked into") {
		t.Fatalf("under the stop: held %v, staying %q", r.keyHeld(2, tag0), k.staying)
	}

	stop := k.cfg.Stop
	k.cfg.Stop = func(tee.Provider, []byte) (bool, string, error) {
		return false, "", errors.New("the list does not verify")
	}
	wantErr(t, "a stop list that cannot be read", k.Tend(context.Background()), "the operator's stop list: the list does not verify")
	if !r.keyHeld(2, tag0) {
		t.Fatal("the key went with the stop list unread")
	}
	k.cfg.Stop = stop

	m := r.standby.Measurement()
	c2.stop = revocation.List{Serial: 3, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(m[:])}}}
	tend(t, k)
	if d := destructions(t, c2); r.keyHeld(2, tag0) || len(d) != before+1 || d[len(d)-1].EscrowKey != tag0 || k.staying != "" {
		t.Fatalf("with the standby alone stopped: held %v, %d destructions more, staying %q", r.keyHeld(2, tag0), len(d)-before, k.staying)
	}
	_ = results
}

// A copy of the outbox that does not show everything the sentinel dealt to
// a key destroys nothing: one that lost its oldest records does not show
// where that began, and one that is behind the sentinel's heartbeat does
// not show that it is over — the generation on its way may be dealt to the
// key. With the records there, the keys go.
func TestKeeper_ACopyThatDoesNotShowAllOfAKeysSharesDestroysNothing(t *testing.T) {
	r := newReplacing(t)
	// The standby does not answer: by the policy's count, on its word, no
	// key goes.
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	gen1 := r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	gen2 := r.next(r.ks, 3, "weights v3")
	tend(t, r.ks...)
	c2 := r.custodians[1]
	tag0, tag1 := gen0.Custody.Custodians[1].EscrowKey, gen1.Custody.Custodians[1].EscrowKey
	if !r.keyHeld(2, tag0) || !r.keyHeld(2, tag1) {
		t.Fatalf("before any re-dealing: keys held %v and %v", r.keyHeld(2, tag0), r.keyHeld(2, tag1))
	}
	r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	r.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), r.kept)
	before := len(destructions(t, c2))

	// A copy with nothing in it: no word of the sentinel's at all.
	whole := c2.outbox
	c2.outbox = t.TempDir()
	if k := r.keeperOf(2, r.clock, r.kept); steady(t, "a pass on an empty copy", func() error { return k.Tend(context.Background()) }) != nil ||
		!r.keyHeld(2, tag0) || !r.keyHeld(2, tag1) || len(destructions(t, c2)) != before {
		t.Fatalf("on an empty copy: keys held %v and %v", r.keyHeld(2, tag0), r.keyHeld(2, tag1))
	}

	// A copy that lost the record of generation 0. The key of generation 0
	// is known from the custodian's own log to open it, and nothing shows
	// what else went to it; the key of generation 1 is the first the copy
	// shows anything of.
	cut := t.TempDir()
	copyOutbox(t, whole, cut)
	must(t, os.Remove(filepath.Join(cut, sentinel.RecordName(0))))
	c2.outbox = cut
	k := r.keeperOf(2, r.clock, r.kept)
	tend(t, k)
	if !r.keyHeld(2, tag0) || !r.keyHeld(2, tag1) || len(destructions(t, c2)) != before {
		t.Fatalf("on a copy that lost generation 0: keys held %v and %v", r.keyHeld(2, tag0), r.keyHeld(2, tag1))
	}

	// A copy that is behind: the sentinel's heartbeat names generation 2 and
	// the word custodian two has said, and the record of generation 2 has
	// not arrived. Generation 1's key may have been dealt generation 2.
	r.taken(2, k)
	r.said(2, wordOf(t, k.Word()).Seq)
	behind := t.TempDir()
	copyOutbox(t, whole, behind)
	must(t, os.Remove(filepath.Join(behind, sentinel.RecordName(2))))
	c2.outbox = behind
	k = r.keeperOf(2, r.clock, r.kept)
	tend(t, k)
	r.taken(2, k)
	r.said(2, wordOf(t, k.Word()).Seq)
	copyOutbox(t, whole, behind)
	must(t, os.Remove(filepath.Join(behind, sentinel.RecordName(2))))
	tend(t, k)
	if k.sentinelHolds != 0 || k.offers.since == 0 || !r.keyHeld(2, tag1) {
		t.Fatalf("on a copy behind the heartbeat: the sentinel's word counts as %d, the key of generation 1 held %v", k.sentinelHolds, r.keyHeld(2, tag1))
	}
	// Generation 0's key goes on that copy all the same: generation 1 is in
	// it, dealt to a later key.
	if d := destructions(t, c2); r.keyHeld(2, tag0) || len(d) != before+1 || d[len(d)-1].EscrowKey != tag0 || !strings.Contains(d[len(d)-1].Reason, "since generation 1") {
		t.Fatalf("the key of generation 0 on a copy that is behind: held %v, %d destructions more", r.keyHeld(2, tag0), len(d)-before)
	}

	// The record arrives.
	copyOutbox(t, whole, behind)
	tend(t, k)
	if d := destructions(t, c2); r.keyHeld(2, tag1) || len(d) != before+2 || d[len(d)-1].EscrowKey != tag1 || !r.keyHeld(2, gen2.Custody.Custodians[1].EscrowKey) {
		t.Fatalf("with the copy whole: the key of generation 1 held %v, %d destructions more", r.keyHeld(2, tag1), len(d)-before)
	}
	_ = results
}

// After a failover a custodian destroys no key on the policy's count (ADR
// 0042, decision 11), and the key of a share that a re-dealing replaced in
// the chain the standby continues it destroys, as it does before one: that
// rests on no standby's word, and until the key is gone the share of the
// machine that was lost can still be put together with the old one. Where
// what the standby's sentinel dealt to the key of its first generation
// began, the custodian's own record of the chain it continues says
// (CHAIN_CONTINUED): a custodian whose log has no such record yet keeps that
// key, and destroys the next one, whose run an earlier generation shows
// begun. Under the operator's stop nothing goes; started again, the
// custodian does nothing twice.
func TestKeeper_OfAStandbysChainTheKeyOfAReplacedShareIsDestroyed(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	exs, reports, released := q.failedOver(side, 1, 3)
	restored := filepath.Join(q.restores, chain[1].KeyID)
	kept := map[int]redealt{1: {}, 3: {}}
	words := &keeperWords{keepers: map[string]*Keeper{}}
	keepers := map[int]*Keeper{}
	for _, i := range []int{1, 3} {
		keepers[i] = q.continuing(i, side)
		keepers[i].cfg.Redealt = kept[i]
		must(t, keepers[i].Tend(context.Background()))
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, keepers[i])
	}
	q.goesOn(side, restored, filepath.Join(q.outbox, reports[1].Genome.Bundle), words)
	recs := map[uint64]sentinel.SealRecord{}
	for g := uint64(2); g <= 4; g++ {
		for _, i := range []int{1, 3} {
			wordTaken(t, side, i, keepers[i])
		}
		writeModel(t, restored, fmt.Sprintf("weights v%d, trained on the standby", g+1), 1.5, -2)
		recs[g] = side.wait(t, g)
		side.named(t, g)
		for _, i := range []int{1, 3} {
			must(t, keepers[i].Tend(context.Background()))
		}
	}
	tag := func(i int, g uint64) string { return recs[g].Custody.Custodians[i-1].EscrowKey }
	held := func(i int, g uint64) bool {
		key, ok := q.store(q.custodians[i-1]).Lookup(tag(i, g))
		if !ok {
			t.Fatalf("custodian %d has no record of the key of generation %d", i, g)
		}
		return key.Held()
	}
	for _, i := range []int{1, 3} {
		if tag(i, 2) == tag(i, 3) || tag(i, 3) == tag(i, 4) || !held(i, 2) || !held(i, 3) || !held(i, 4) {
			t.Fatalf("custodian %d's keys of generations 2, 3 and 4: %s, %s, %s", i, tag(i, 2), tag(i, 3), tag(i, 4))
		}
	}
	// Custodian one records the chain it continues, as its run does once it
	// finds the standby sentinel's first record; custodian three not yet.
	continued := func(i int) {
		c, _, err := FindCustodianContinuation(side.outbox, q.pol, released[i], OwnSet(q.pol, q.verifiers), side.verifier)
		must(t, err)
		if c == nil || c.Record.Generation != 2 {
			t.Fatalf("custodian %d finds the continuation %+v", i, c)
		}
		_, err = exs[i].RecordContinuation(*c, released[i])
		must(t, err)
		keepers[i].Changed()
	}
	continued(1)

	// Generations 2 and 3 of the standby's chain are in force by a re-dealing
	// for both.
	base := map[int]int{}
	in := map[int]map[uint64]string{}
	for _, i := range []int{1, 3} {
		base[i] = len(destructions(t, q.custodians[i-1]))
		in[i] = map[uint64]string{}
		for _, g := range []uint64{2, 3} {
			in[i][g] = q.inForce(q.custodians[i-1], uint32(i), aRedealing, g, recs[g].KeyID, recs[g].Custody.Commitments.ID(), kept[i]).ID()
		}
		keepers[i].Changed()
	}
	pass := func(i int) {
		t.Helper()
		must(t, steady(t, fmt.Sprintf("custodian %d's pass", i), func() error { return keepers[i].Tend(context.Background()) }))
	}
	byKey := func(i int) map[string]shareDestroyedPayload {
		out := map[string]shareDestroyedPayload{}
		for _, d := range destructions(t, q.custodians[i-1]) {
			out[d.EscrowKey] = d
		}
		return out
	}
	gone := func(i int, g uint64, since string) {
		t.Helper()
		d, ok := byKey(i)[tag(i, g)]
		want := replacedGround{Generation: g, KeyID: ids.KeyID(recs[g].KeyID), Redealing: aRedealing, Sharing: in[i][g]}
		if !ok || held(i, g) || d.Standby != nil || !equalGenerations(d.Generations, g) || len(d.Replaced) != 1 || d.Replaced[0] != want ||
			d.Sentinel != keepers[i].sid || !strings.Contains(d.Reason, "a re-dealing replaced") || !strings.Contains(d.Reason, since) {
			t.Fatalf("custodian %d, the key of generation %d: held %v, its record %+v", i, g, held(i, g), d)
		}
	}

	// Custodian one: both keys go — the first generation's run begins where
	// its record of the chain says, the second's after the first.
	pass(1)
	gone(1, 2, "since generation 3")
	gone(1, 3, "since generation 4")
	if n := len(destructions(t, q.custodians[0])) - base[1]; !held(1, 4) || n != 2 {
		t.Fatalf("custodian one: the key of generation 4 held %v; %d destructions", held(1, 4), n)
	}
	if w := wordOf(t, keepers[1].Word()); !equalGenerations(heldGenerations(w), 2, 3, 4) || w.Held[0].Sharing != in[1][2] || w.Held[1].Sharing != in[1][3] ||
		w.Held[2].Sharing != recs[4].Custody.Commitments.ID() {
		t.Fatalf("custodian one's word after the destructions: %+v", w.Held)
	}

	// Custodian three: the first generation's key stays — nothing on its log
	// says where the standby sentinel's chain begins —, the second's goes.
	pass(3)
	gone(3, 3, "since generation 4")
	if n := len(destructions(t, q.custodians[2])) - base[3]; !held(3, 2) || n != 1 {
		t.Fatalf("custodian three without its record of the chain: the key of generation 2 held %v; %d destructions", held(3, 2), n)
	}
	// Once it records the chain it continues, that key goes too — but not
	// while the operator's stop stops everything.
	q.custodians[2].stop = revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"}
	continued(3)
	pass(3)
	if !held(3, 2) || !strings.Contains(keepers[3].staying, "the operator's stop: operator stop in force (revocation serial 2): an intrusion is being looked into") {
		t.Fatalf("under the stop: the key of generation 2 held %v, staying %q", held(3, 2), keepers[3].staying)
	}
	q.custodians[2].stop = revocation.List{Serial: 3}
	pass(3)
	gone(3, 2, "since generation 3")

	// Nothing on the policy's count, and nothing twice: started again, each
	// reads from its log what it destroyed and where the chain begins.
	for _, i := range []int{1, 3} {
		before := destructions(t, q.custodians[i-1])
		again := q.continuing(i, side)
		again.cfg.Redealt = kept[i]
		if again.chainBegins != 2 {
			t.Fatalf("custodian %d started again: the chain begins at %d", i, again.chainBegins)
		}
		must(t, steady(t, "a pass after a restart", func() error { return again.Tend(context.Background()) }))
		if n := len(destructions(t, q.custodians[i-1])); n != len(before) || !held(i, 4) {
			t.Fatalf("custodian %d started again: %d destructions, %d before; the key of generation 4 held %v", i, n, len(before), held(i, 4))
		}
		for _, d := range before[base[i]:] {
			if d.Standby != nil {
				t.Fatalf("custodian %d destroyed a key on the standby's word after the failover: %+v", i, d)
			}
		}
	}
}

// What a heartbeat says of this custodian's word counts when it is said
// under this custodian's policy — the policy of that digest, whatever
// serial the heartbeat names beside it —, of its place and of its signing
// key.
func TestKeeper_WhichWordTheHeartbeatSaysTheSentinelHolds(t *testing.T) {
	defer noPanic(t)
	q := newQuorum(t, 1.5, -2)
	k := q.keeper(2, shared_time.NewSystemClock())
	me := string(q.custodians[1].kid)
	holders := func(custodian string, index uint32) []sentinel.Holder {
		return []sentinel.Holder{{Index: 1, Custodian: string(q.custodians[0].kid), Word: 3}, {Index: index, Custodian: custodian, Word: 7}}
	}
	digest, other := hex.EncodeToString(q.pol.Digest()), strings.Repeat("cd", 32)
	for name, c := range map[string]struct {
		custody *sentinel.HeartbeatCustody
		want    uint64
	}{
		"of this custodian":                      {&sentinel.HeartbeatCustody{PolicySerial: q.pol.Serial, PolicySHA256: digest, Holders: holders(me, 2)}, 7},
		"no custody in the heartbeat":            {nil, 0},
		"under another policy":                   {&sentinel.HeartbeatCustody{PolicySerial: q.pol.Serial + 1, PolicySHA256: other, Holders: holders(me, 2)}, 0},
		"under another policy of that serial":    {&sentinel.HeartbeatCustody{PolicySerial: q.pol.Serial, PolicySHA256: other, Holders: holders(me, 2)}, 0},
		"under a policy the heartbeat names not": {&sentinel.HeartbeatCustody{PolicySerial: q.pol.Serial, Holders: holders(me, 2)}, 0},
		"of another place":                       {&sentinel.HeartbeatCustody{PolicySerial: q.pol.Serial, PolicySHA256: digest, Holders: holders(me, 3)}, 0},
		"of another machine there":               {&sentinel.HeartbeatCustody{PolicySerial: q.pol.Serial, PolicySHA256: digest, Holders: holders("another-machine", 2)}, 0},
	} {
		if got := k.wordHeld(sentinel.Heartbeat{Custody: c.custody}); got != c.want {
			t.Errorf("%s: the sentinel holds word %d, want %d", name, got, c.want)
		}
	}
}
