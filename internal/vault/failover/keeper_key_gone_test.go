// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// withoutTheKeyOf takes the file of the key custodian i's share of a
// generation was dealt to out of its keys — as a disk that lost a file
// leaves them: no record of the key destroyed stands in its place — and
// gives a way to have the custodian read its keys again, as it does when
// it is started: a keeper made after that is one started on what is left.
func (q *quorum) withoutTheKeyOf(i int, rec sentinel.SealRecord) (tag string, readAgain func()) {
	q.t.Helper()
	c := q.custodians[i-1]
	standing := escrow.KeyTag(c.escrow.PublicKey())
	tag = rec.Custody.Custodians[i-1].EscrowKey
	if tag == standing {
		q.t.Fatalf("generation %d was dealt to custodian %d's escrow key of the policy, not to a key of its word", rec.Generation, i)
	}
	key, ok := q.store(c).Lookup(tag)
	if !ok || !key.Held() {
		q.t.Fatalf("custodian %d's key %s before it is lost: %+v, %v", i, tag, key, ok)
	}
	dir := filepath.Join(c.dirs[standing], "share-keys")
	must(q.t, os.Remove(filepath.Join(dir, fmt.Sprintf("key-%06d.json", key.Seq))))
	return tag, func() {
		q.t.Helper()
		store, err := sharekeys.Open(dir, sharekeys.Sealing{Sealer: c.chip, Provider: tee.ProviderSimulated, Measurement: c.chip.Measurement()},
			filepath.Join(c.dirs[standing], "escrow.key"))
		must(q.t, err)
		if _, ok := store.Lookup(tag); ok {
			q.t.Fatalf("custodian %d's keys, read again, hold a record of the key %s", i, tag)
		}
		c.stores[standing] = store
	}
}

// sealOnWords has the rig's sentinel seal generation 0 once it holds every
// custodian's word (CustodyConfig.WordsBeforeFirstSeal). These tests take
// away the key a share of generation 0 was dealt to, and that is a key of
// its custodian's word. Sealed at once, generation 0 went to an escrow key
// of the policy whenever the sentinel sealed it before that word came in:
// once in a run of the whole package here, with the other packages' tests
// beside it.
func (q *quorum) sealOnWords() {
	q.dealing = func(cc *sentinel.CustodyConfig) { cc.WordsBeforeFirstSeal = len(cc.Custodians) }
}

// A custodian that is started again without a key its log has it hold a
// share under — the file of the key gone from its keys, and no record of
// the key destroyed — can give that share no more. It says so: a fault on
// its log, once, and in its word in the place of the holding. On that word
// the sentinel seals the state anew, and the custodian holds its share of
// it under a key it has: the newest generation stands on three custodians
// again, and no person had to see that it stood on two.
func TestKeeper_AShareWhoseKeyIsGoneIsAFault(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	q.sealOnWords()
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	c2 := q.custodians[1]
	if w := wordOf(t, ks[1].Word()); !equalGenerations(heldGenerations(w), 0) || len(w.Faults) != 0 {
		t.Fatalf("custodian two's word before its key is gone: %+v", w)
	}

	tag, readAgain := q.withoutTheKeyOf(2, gen0)
	started := func() *Keeper {
		readAgain()
		k := q.keeper(2, clock)
		q.words.(*keeperWords).answer(q.pol.Custody.Custodians[1].Endpoint, k)
		return k
	}
	ks[1] = started()
	tend(t, ks[1])
	said := func(when string) sentinel.Word {
		t.Helper()
		w := wordOf(t, ks[1].Word())
		if len(w.Held) != 0 || len(w.Faults) != 1 || w.Faults[0].Generation != 0 || w.Faults[0].KeyID != gen0.KeyID ||
			!strings.Contains(w.Faults[0].Reason, "is dealt to the key "+tag+", which this custodian has no record of") {
			t.Fatalf("%s, custodian two's word: %+v", when, w)
		}
		if got := kindsOf(c2); got[audit_event.KindCustodyFault] != 1 || got[audit_event.KindKeyShareHeld] != 1 {
			t.Fatalf("%s, custodian two's log: %v", when, got)
		}
		return w
	}
	first := said("at the pass after it was started again")
	// The fault is found once: not again at the next pass, nor by a keeper
	// started again on that log, which gives the word that was given.
	tend(t, ks[1])
	said("at the pass after that")
	ks[1] = started()
	tend(t, ks[1])
	if again := said("started again on the log that holds the fault"); len(again.Faults) != 1 || again.Faults[0] != first.Faults[0] {
		t.Fatalf("the fault said after a start is another than the one recorded: %+v, then %+v", first.Faults, again.Faults)
	}
	// The two others found nothing.
	for _, i := range []int{0, 2} {
		if got := kindsOf(q.custodians[i]); got[audit_event.KindCustodyFault] != 0 {
			t.Fatalf("custodian %d's log: %v", i+1, got)
		}
	}

	// The sentinel takes the word and seals the state anew; custodian two
	// takes its share of that with a key it has.
	q.taken(2, ks[1])
	chain := q.waitChain(2)
	gen1 := chain[1]
	if gen1.PayloadSHA256 != gen0.PayloadSHA256 || gen1.KeyID == gen0.KeyID {
		t.Fatalf("generation 1 is not the same state under a new key: %+v", gen1)
	}
	deadline := time.Now().Add(10 * time.Second)
	var w sentinel.Word
	for {
		tend(t, ks...)
		if w = wordOf(t, ks[1].Word()); len(w.Held) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("custodian two never held generation 1: %+v", w)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if w.Held[0].Generation != 1 || len(w.Faults) != 1 || w.Faults[0].Generation != 0 {
		t.Fatalf("custodian two's word after the new generation: %+v", w)
	}
	if got := kindsOf(c2); got[audit_event.KindCustodyFault] != 1 || got[audit_event.KindKeyShareHeld] != 2 {
		t.Fatalf("custodian two's log after the new generation: %v", got)
	}
	if to := gen1.Custody.Custodians[1].EscrowKey; to == tag {
		t.Fatalf("generation 1 was dealt to the key %s, which is gone", to)
	}
	q.taken(2, ks[1])
	deadline = time.Now().Add(10 * time.Second)
	for {
		h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
		if err == nil && h.Custody != nil && len(h.Custody.Holders) == 3 && h.Custody.Holders[1].Held != nil && *h.Custody.Holders[1].Held == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the sentinel's heartbeat never said that custodian two holds generation 1: %+v, %v", h.Custody, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Of a closed chain nothing is found at fault — a fault is the custodian's
// word to the sentinel, which then seals anew, and the sentinel of a
// closed chain is given no word —: a share of it whose key is gone is said
// in the log, and stays what the custodian's log has of it.
func TestKeeper_AShareOfAClosedChainWhoseKeyIsGoneIsNoFault(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	q.sealOnWords()
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	c2 := q.custodians[1]
	tag, readAgain := q.withoutTheKeyOf(2, gen0)
	readAgain()
	q.continuedFrom(c2, gen0)
	var said strings.Builder
	cfg := q.keeperConfig(2, clock)
	cfg.Closed, cfg.Log = true, slog.New(slog.NewTextHandler(&said, nil))
	closed, err := NewKeeper(cfg)
	must(t, err)
	for range 3 {
		tend(t, closed)
	}
	if got := kindsOf(c2); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 1 {
		t.Fatalf("custodian two's log of a closed chain whose key is gone: %v", got)
	}
	const unsure = "this custodian could not hold its share to the record: it holds it again at its next pass"
	if log := said.String(); strings.Count(log, unsure) != 1 || !strings.Contains(log, "is dealt to the key "+tag+", which this custodian has no record of") {
		t.Fatalf("the keeper of the closed chain said that it could not hold its share %d times:\n%s", strings.Count(log, unsure), log)
	}
}

// A generation in force for a custodian by a re-dealing it holds by the
// share the re-dealing made: the key its envelope of the sentinel's
// dealing went to is nothing it gives the generation by. That key gone
// from its keys is no fault, and its word names the generation as it did.
func TestKeeper_AKeyGoneOfAGenerationARedealingPutInForceIsNoFault(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	q.words = &keeperWords{keepers: map[string]*Keeper{}}
	kept := redealt{}
	ks := []*Keeper{q.keeperOf(1, clock, kept), q.keeperOf(2, clock, kept), q.keeperOf(3, clock, kept)}
	tend(t, ks...)
	q.sealOnWords()
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	c2 := q.custodians[1]
	if w := wordOf(t, ks[1].Word()); !equalGenerations(heldGenerations(w), 0) || w.Held[0].Sharing != gen0.Custody.Commitments.ID() {
		t.Fatalf("custodian two's word before the re-dealing: %+v", w)
	}
	// A re-dealing puts generation 0 in force for custodian two. Before
	// its keeper has passed again, the file of the key its envelope went
	// to is gone, and it is started again.
	in := q.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), kept)
	_, readAgain := q.withoutTheKeyOf(2, gen0)
	readAgain()
	k := q.keeperOf(2, clock, kept)
	for range 2 {
		tend(t, k)
		if got := kindsOf(c2); got[audit_event.KindCustodyFault] != 0 {
			t.Fatalf("custodian two's log: %v; it holds the generation by a re-dealing, and the key of the sentinel's envelope is nothing it gives it by", got)
		}
		if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0) || w.Held[0].Sharing != in.ID() || len(w.Faults) != 0 {
			t.Fatalf("custodian two's word: %+v", w)
		}
	}
}
