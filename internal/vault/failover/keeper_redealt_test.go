// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// redealt is where a custodian of the test keeps the shares a re-dealing
// made: by the re-dealing and the genome key.
type redealt map[[2]string]struct {
	share       keyshare.Share
	commitments keyshare.Commitments
}

func (r redealt) Share(redealing, keyID string) (keyshare.Share, keyshare.Commitments, error) {
	s, ok := r[[2]string{redealing, keyID}]
	if !ok {
		return keyshare.Share{}, nil, errors.New("no share of that key in that re-dealing")
	}
	return s.share, s.commitments, nil
}

func (r redealt) Destroy(redealing, keyID string, _ time.Time) error {
	delete(r, [2]string{redealing, keyID})
	return nil
}

// SpendOver: this store keeps no offered keys.
func (redealt) SpendOver(string, uint32, time.Time, replace.Journal) error { return nil }

func (redealt) SpendGone(string, uint32, time.Time, replace.Journal) error { return nil }

func (r redealt) Kept() ([]KeptShare, error) {
	var out []KeptShare
	for of, s := range r {
		out = append(out, KeptShare{Redealing: of[0], KeyID: of[1], Sharing: s.commitments.ID()})
	}
	return out, nil
}

// sharesAs is a custodian's way to what it keeps of re-dealings that opens
// what a test has it open, and destroys nothing.
type sharesAs func(redealing, keyID string) (keyshare.Share, keyshare.Commitments, error)

func (f sharesAs) Share(redealing, keyID string) (keyshare.Share, keyshare.Commitments, error) {
	return f(redealing, keyID)
}

func (f sharesAs) Destroy(string, string, time.Time) error {
	return errors.New("nothing is destroyed here")
}

func (f sharesAs) Kept() ([]KeptShare, error) { return nil, nil }

// SpendOver: nothing is destroyed here.
func (f sharesAs) SpendOver(string, uint32, time.Time, replace.Journal) error { return nil }

func (f sharesAs) SpendGone(string, uint32, time.Time, replace.Journal) error { return nil }

// keeperOf is custodian i's keeper as it is started on its log now, with
// the way to what the custodian keeps of re-dealings; the sentinel asks it
// for its word from then on.
func (q *quorum) keeperOf(i int, clock shared_time.Clock, kept RedealtShares) *Keeper {
	q.t.Helper()
	cfg := q.keeperConfig(i, clock)
	cfg.Redealt = kept
	k, err := NewKeeper(cfg)
	must(q.t, err)
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
	return k
}

// knows is what a keeper has read from its custodian's log.
func knows(k *Keeper) []any {
	return []any{k.held, k.redealt, k.seen, k.faulted, k.destroyed, k.read}
}

const aRedealing = "1111111111111111111111111111111111111111111111111111111111111111"

// inForce puts on a custodian's log that a re-dealing put the new shares
// of a generation in force for the custodian in a place, and returns the
// new sharing: a sharing of some key, two of three.
func (q *quorum) inForce(c *custodian, index uint32, redealing string, generation uint64, keyID, replaced string, kept redealt) keyshare.Commitments {
	q.t.Helper()
	return q.inForceAt(c, index, redealing, generation, keyID, replaced, kept, time.Now().UTC())
}

// inForceAt is inForce with the time on the record: the custodian's clock
// when it put the shares in force.
func (q *quorum) inForceAt(c *custodian, index uint32, redealing string, generation uint64, keyID, replaced string, kept redealt, at time.Time) keyshare.Commitments {
	q.t.Helper()
	_, sid := q.pol.Sentinel()
	return q.inForceOf(c, index, redealing, generation, keyID, sid, replaced, kept, at)
}

// inForceOf is inForceAt with the chain the record names for the generation,
// by the ID of its sentinel: none for a record that names none.
func (q *quorum) inForceOf(c *custodian, index uint32, redealing string, generation uint64, keyID, chain, replaced string, kept redealt, at time.Time) keyshare.Commitments {
	q.t.Helper()
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	must(q.t, err)
	shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
	must(q.t, err)
	if kept != nil {
		kept[[2]string{redealing, keyID}] = struct {
			share       keyshare.Share
			commitments keyshare.Commitments
		}{shares[index-1], cm}
	}
	payload, err := json.Marshal(replace.StoodPayload{PolicySerial: q.pol.Serial, PolicySHA256: hex.EncodeToString(q.pol.Digest()), Index: index, Redealing: redealing, Rank: 1,
		InForce: strings.Repeat("cd", 32), Says: strings.Repeat("ef", 32), Acceptances: []statement.AcceptanceRef{},
		Generations: []replace.RedealtGeneration{{Generation: generation, KeyID: keyID, Sentinel: chain, Sharing: replaced, NewSharing: cm.ID()}}, At: at})
	must(q.t, err)
	_, err = c.audit.Emit(audit_event.KindCustodySetChanged, payload, "", "", "")
	must(q.t, err)
	return cm
}

// A re-dealing put new shares of a generation in force for a custodian:
// from that record of its log on, the custodian's keeper holds, of that
// generation, its share of the new sharing — where it keeps the
// re-dealing — and its word names that sharing. The other generations are
// held as they were. A record of another custodian's place, or under
// another policy, changes nothing; nor is a share destroyed where a
// re-dealing is kept a key of the custodian's destroyed.
func TestKeeper_ARedealingInForceIsWhatTheWordNames(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	results := q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	c2 := q.custodians[1]
	before := wordOf(t, ks[1].Word())
	if !equalGenerations(heldGenerations(before), 0, 1) || before.Held[1].Sharing != gen1.Custody.Commitments.ID() {
		t.Fatalf("custodian two's word before the re-dealing: %+v", before)
	}

	// Generation 1 is in force by a re-dealing, for custodian two.
	const redealing = aRedealing
	kept := redealt{}
	in := q.inForce(c2, 2, redealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), kept)
	// Records that are not this custodian's: of another place, and under
	// another policy.
	q.inForce(c2, 3, redealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), nil)
	other := q.pol
	q.pol.Serial++
	q.inForce(c2, 2, redealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), nil)
	// Under a policy of this serial that is another policy: what it gives
	// the standby's sentinel is taken away, and with it the digest changes.
	q.pol = other
	q.pol.MaxRPOSeconds++
	if hex.EncodeToString(q.pol.Digest()) == hex.EncodeToString(other.Digest()) {
		t.Fatal("the policy changed and its digest did not")
	}
	q.inForce(c2, 2, redealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), nil)
	q.pol = other
	// And a share destroyed where another re-dealing is kept.
	gone, err := json.Marshal(replace.GoneSharePayload{PolicySerial: q.pol.Serial, PolicySHA256: hex.EncodeToString(q.pol.Digest()), Index: 2,
		Redealing: strings.Repeat("22", 32), InForce: redealing, Generation: gen1.Generation, KeyID: gen1.KeyID, Sharing: strings.Repeat("ab", 32),
		Reason: "the generation is in force in another re-dealing of the set", DestroyedAt: time.Now().UTC()})
	must(t, err)
	_, err = c2.audit.Emit(audit_event.KindKeyShareDestroyed, gone, "", "", "")
	must(t, err)

	// The custodian is started again: it reads its log.
	started := func(kept RedealtShares) *Keeper {
		t.Helper()
		k := q.keeperOf(2, clock, kept)
		tend(t, k)
		return k
	}
	k := started(kept)
	if k.destroyed[""] {
		t.Fatal("a share destroyed where a re-dealing is kept was read as a key of the store destroyed")
	}
	w := wordOf(t, k.Word())
	if !equalGenerations(heldGenerations(w), 0, 1) {
		t.Fatalf("the word after the re-dealing holds %v", heldGenerations(w))
	}
	if w.Held[0].Sharing != gen0.Custody.Commitments.ID() || w.Held[0].KeyID != gen0.KeyID {
		t.Fatalf("generation 0, which no re-dealing of this custodian's touched: %+v", w.Held[0])
	}
	if w.Held[1].Sharing != in.ID() || w.Held[1].KeyID != gen1.KeyID {
		t.Fatalf("generation 1 is in force by the re-dealing: the word names the sharing %s, and the new one is %s", w.Held[1].Sharing, in.ID())
	}
	if w.Seq <= before.Seq {
		t.Fatalf("the word was not said again: seq %d after %d", w.Seq, before.Seq)
	}
	if n := kindsOf(c2)[audit_event.KindKeyShareHeld]; n != 2 {
		t.Fatalf("custodian two recorded %d shares held: a generation in force by a re-dealing is not taken again", n)
	}

	// What it can give no more it does not name: the share is not where the
	// re-dealing is kept, the custodian has no way to it, or what is kept
	// there is of another sharing. Nor does it say a fault of it: one on its
	// log is of the sentinel's dealing, which the re-dealing replaced.
	_, sid := q.pol.Sentinel()
	fault, err := json.Marshal(custodyFaultPayload{PolicySerial: q.pol.Serial, Sentinel: sid, Index: 2, Generation: gen1.Generation, KeyID: ids.KeyID(gen1.KeyID),
		Sharing: gen1.Custody.Commitments.ID(), Reason: "the envelope did not open", FoundAt: time.Now().UTC()})
	must(t, err)
	_, err = c2.audit.Emit(audit_event.KindCustodyFault, fault, "", "", "")
	must(t, err)
	if again := wordOf(t, started(kept).Word()); !equalGenerations(heldGenerations(again), 0, 1) || len(again.Faults) != 0 {
		t.Fatalf("with a fault of the sentinel's dealing on the log: held %v, faults %+v", heldGenerations(again), again.Faults)
	}
	for name, kept := range map[string]RedealtShares{
		"nothing is kept":        redealt{},
		"no way to what is kept": nil,
		"another sharing is kept": sharesAs(func(string, string) (keyshare.Share, keyshare.Commitments, error) {
			return keyshare.Share{}, gen1.Custody.Commitments, nil
		}),
	} {
		if w := wordOf(t, started(kept).Word()); !equalGenerations(heldGenerations(w), 0) || len(w.Faults) != 0 {
			t.Fatalf("%s: the word holds %v, and says the faults %+v", name, heldGenerations(w), w.Faults)
		}
	}
	_ = results
}

// A keeper that is running is told when a re-dealing has put something on
// the custodian's log (Changed), and reads the log on before its next pass
// does anything else: from then on it names the new sharing. Until it is
// told it goes by what it had read — the share the sentinel dealt, which
// the custodian holds still. What it reads on leaves it knowing what a
// keeper started on the same log knows: its own records, read again with
// the rest, change nothing.
func TestKeeper_ToldOfARedealingReadsItsLogOn(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	q.words = &keeperWords{keepers: map[string]*Keeper{}}
	// The standby does not answer, so that no key goes by the policy's count.
	q.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	kept := redealt{}
	ks := []*Keeper{q.keeperOf(1, clock, kept), q.keeperOf(2, clock, kept), q.keeperOf(3, clock, kept)}
	tend(t, ks...)
	results := q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	c2, k := q.custodians[1], ks[1]
	if k.read != len(c2.audit.Events()) || k.read == 0 {
		t.Fatalf("the keeper has read %d of the %d events of its log, all of them its own", k.read, len(c2.audit.Events()))
	}

	in := q.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), kept)
	// Not told, it goes by what it had read — and what it puts on the log
	// itself meanwhile, the share of the next generation, does not pass for
	// having read what lies before it there.
	gen2 := q.next(ks, 3, "weights v3")
	tend(t, k)
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0, 1, 2) || w.Held[0].Sharing != gen0.Custody.Commitments.ID() {
		t.Fatalf("the word of a keeper that was told nothing: %+v", w.Held)
	}
	if k.read != len(c2.audit.Events())-2 {
		t.Fatalf("a keeper that was told nothing has read %d of %d events: the record of the re-dealing and its own after it are not read", k.read, len(c2.audit.Events()))
	}
	// Told, it reads on, and names the new sharing of generation 0 and the
	// sentinel's of the others. The key of the share replaced goes in that
	// pass, and what the keeper records of it, it has read.
	k.Changed()
	tend(t, k)
	w := wordOf(t, k.Word())
	if !equalGenerations(heldGenerations(w), 0, 1, 2) || w.Held[0].Sharing != in.ID() || w.Held[1].Sharing != gen1.Custody.Commitments.ID() || w.Held[2].Sharing != gen2.Custody.Commitments.ID() {
		t.Fatalf("the word of a keeper that was told of the re-dealing: %+v", w.Held)
	}
	// The record says since which generation the sentinel deals to a later
	// key: the first, of the two there are by now.
	if d := destructions(t, c2); len(d) != 1 || len(d[0].Replaced) != 1 || !strings.Contains(d[0].Reason, "since generation 1") {
		t.Fatalf("the destructions on the log: %+v", d)
	}
	if k.read != len(c2.audit.Events()) || k.changed.Load() {
		t.Fatalf("the keeper read %d of %d events, told still: %v", k.read, len(c2.audit.Events()), k.changed.Load())
	}
	// What it knows is what a keeper started on that log knows.
	fresh, err := NewKeeper(q.keeperConfig(2, clock))
	must(t, err)
	if !reflect.DeepEqual(knows(k), knows(fresh)) {
		t.Fatalf("a keeper that read its log on knows\n%+v\nand one started on that log\n%+v", knows(k), knows(fresh))
	}
	// Told again with nothing new on the log, it reads nothing, and says
	// nothing again.
	k.Changed()
	tend(t, k)
	if again := wordOf(t, k.Word()); again.Seq != w.Seq || !reflect.DeepEqual(knows(k), knows(fresh)) {
		t.Fatalf("told again with nothing new: word %d after %d", again.Seq, w.Seq)
	}

	// A log shorter than what the keeper has read is not this custodian's
	// log as it was: nothing of it is read.
	if err := steady(t, "a log shorter than what was read", func() error { return k.readOn(c2.audit.Events()[:k.read-1], nil) }); err == nil ||
		!strings.Contains(err.Error(), "has read") {
		t.Fatalf("a log shorter than what was read: %v", err)
	}
	// And a pass that cannot read the log on is told still at the next.
	journal := k.cfg.Journal
	k.cfg.Journal = func(func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return errors.New("the log does not open")
	}
	k.Changed()
	if err := k.Tend(context.Background()); err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Fatalf("a pass that could not read the log on: %v", err)
	}
	if !k.changed.Load() {
		t.Fatal("a keeper that could not read its log on forgot that it was told")
	}
	k.cfg.Journal = journal
	tend(t, k)
	if k.changed.Load() {
		t.Fatal("the keeper read its log on and is told still")
	}

	// The log is read on as it is written to: by the host's leave. A host
	// that has left its shares for a failover gives none, and nothing is read.
	read := k.read
	q.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), kept)
	k.cfg.Acts = func(func() error) error { return errors.New("the custodian has left its shares for a failover") }
	k.Changed()
	if err := k.Tend(context.Background()); err == nil || !strings.Contains(err.Error(), "left its shares") {
		t.Fatalf("a pass of a custodian that has left its shares: %v", err)
	}
	if k.read != read || !k.changed.Load() {
		t.Fatalf("the keeper read %d events, %d before, without its host's leave", k.read, read)
	}
	_ = results
}

// The destruction of a key of the custodian's store says nothing of a
// share it keeps of a re-dealing: the envelope that key opened held the
// share of the sharing replaced. A custodian whose log has, of one
// generation, the share taken, the re-dealing that put its new share in
// force, and the destruction of the key of the envelope, holds the
// generation by the re-dealing — started on that log, and reading it on.
func TestKeeper_ADestroyedKeyLeavesWhatARedealingPutInForce(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	q.words = &keeperWords{keepers: map[string]*Keeper{}}
	kept := redealt{}
	ks := []*Keeper{q.keeperOf(1, clock, kept), q.keeperOf(2, clock, kept), q.keeperOf(3, clock, kept)}
	tend(t, ks...)
	results := q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	c2, k := q.custodians[1], ks[1]
	tag := gen0.Custody.Custodians[1].EscrowKey
	if h := k.held[gen0.KeyID]; h.tag != tag || tag == escrow.KeyTag(c2.escrow.PublicKey()) {
		t.Fatalf("custodian two holds generation 0 under %q; the record deals it to %q", h.tag, tag)
	}

	in := q.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), kept)
	_, sid := q.pol.Sentinel()
	gone, err := json.Marshal(shareDestroyedPayload{PolicySerial: q.pol.Serial, Sentinel: sid, Index: 2, EscrowKey: tag,
		Generations: []uint64{gen0.Generation}, KeyIDs: []ids.KeyID{ids.KeyID(gen0.KeyID)}, Reason: "a destruction on the record", DestroyedAt: time.Now().UTC()})
	must(t, err)
	_, err = c2.audit.Emit(audit_event.KindKeyShareDestroyed, gone, "", "", "")
	must(t, err)

	holdsByTheRedealing := func(how string, k *Keeper) {
		t.Helper()
		tend(t, k)
		if key, ok := q.store(c2).Lookup(tag); !ok || key.Held() {
			t.Fatalf("%s: the destruction on the record was not carried out", how)
		}
		if _, ok := k.held[gen0.KeyID]; ok {
			t.Fatalf("%s: the share of the envelope is held still, and its key is destroyed", how)
		}
		w := wordOf(t, k.Word())
		if !equalGenerations(heldGenerations(w), 0) || w.Held[0].Sharing != in.ID() {
			t.Fatalf("%s: the word holds %+v; generation 0 is in force by the re-dealing, of the sharing %s", how, w.Held, in.ID())
		}
	}
	k.Changed()
	holdsByTheRedealing("reading its log on", k)
	holdsByTheRedealing("started again", q.keeperOf(2, clock, kept))
	_ = results
}

// A custodian takes nothing from the sentinel's record of a generation
// that a re-dealing put in force for it: its share is the one the
// re-dealing made. So the machine that came in — to whose place the record
// deals a share at a key of the machine it replaced — records neither a
// share taken there nor a fault, and its word names the generation by the
// new sharing.
func TestKeeper_TakesNothingOfAGenerationARedealingPutInForce(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	q.words = &keeperWords{keepers: map[string]*Keeper{}}
	kept := redealt{}
	ks := []*Keeper{q.keeperOf(1, clock, kept), q.keeperOf(2, clock, kept), nil}
	tend(t, ks...)
	results := q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	// Custodian three has taken nothing yet, and a re-dealing put generation
	// 0 in force for it.
	c3 := q.custodians[2]
	in := q.inForce(c3, 3, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), kept)
	k := q.keeperOf(3, clock, kept)
	tend(t, k)
	if got := kindsOf(c3); got[audit_event.KindKeyShareHeld] != 0 || got[audit_event.KindCustodyFault] != 0 {
		t.Fatalf("custodian three's log: %v; a generation in force by a re-dealing is not taken from the sentinel's record", got)
	}
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0) || w.Held[0].Sharing != in.ID() || len(w.Faults) != 0 {
		t.Fatalf("custodian three's word: %+v", w)
	}
	// The next generation, which no re-dealing dealt, it takes as ever.
	ks[2] = k
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, k)
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0, 1) || w.Held[1].Sharing != gen1.Custody.Commitments.ID() || kindsOf(c3)[audit_event.KindKeyShareHeld] != 1 {
		t.Fatalf("custodian three's word after generation 1: %+v", w)
	}
	_ = results
}

// A share taken ends the fault the custodian recorded of that generation
// before: the pass that takes it forgets the fault, and so does a keeper
// that reads the two records from the log.
func TestKeeper_AShareTakenEndsTheFaultBeforeItOnTheLog(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	c1 := q.custodians[0]
	_, sid := q.pol.Sentinel()
	const keyID = "genome-key-000000000007-aaaaaaaaaaaaaaaa"
	at := time.Now().UTC()
	for _, e := range []struct {
		kind    audit_event.Kind
		payload any
	}{
		{audit_event.KindCustodyFault, custodyFaultPayload{PolicySerial: q.pol.Serial, Sentinel: sid, Index: 1, Generation: 7, KeyID: keyID, Sharing: strings.Repeat("ab", 32), Reason: "the envelope did not open", FoundAt: at}},
		{audit_event.KindKeyShareHeld, shareHeldPayload{PolicySerial: q.pol.Serial, Sentinel: sid, Index: 1, Generation: 7, KeyID: keyID, Sharing: strings.Repeat("ab", 32), EscrowKey: "a-key", HeldAt: at.Add(time.Second)}},
	} {
		raw, err := json.Marshal(e.payload)
		must(t, err)
		_, err = c1.audit.Emit(e.kind, raw, "", "", "")
		must(t, err)
	}
	k, err := NewKeeper(q.keeperConfig(1, clock))
	must(t, err)
	if _, faulted := k.faulted[keyID]; faulted || k.held[keyID].tag != "a-key" || !k.seen[keyID].Equal(at) {
		t.Fatalf("after a fault and then the share taken: faulted %v, held %+v, first seen %s", k.faulted, k.held[keyID], k.seen[keyID])
	}
}

// A custodian tends the chain the standby continues, and a re-dealing puts
// a generation of the primary's chain in force for it. Started again before
// it holds a share of the standby's chain, it offers another key that no
// word offered, as every custodian does then — it cannot know whether the
// key before reached the standby's sentinel: what a re-dealing put in force
// is no share it took of the standby's chain.
func TestKeeper_OfAStandbysChainOffersANewKeyAfterARedealing(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	q.failedOver(side, 1, 3)
	c1 := q.custodians[0]
	k := q.continuing(1, side)
	must(t, k.Tend(context.Background()))
	first := wordOf(t, k.Word())

	q.inForce(c1, 1, aRedealing, chain[1].Generation, chain[1].KeyID, chain[1].Custody.Commitments.ID(), redealt{})
	before := q.store(c1).Keys()
	again := q.continuing(1, side)
	if len(again.redealt) != 1 || len(again.held) != 0 {
		t.Fatalf("the keeper of the standby's chain read %d generations in force by a re-dealing and %d shares taken", len(again.redealt), len(again.held))
	}
	must(t, again.Tend(context.Background()))
	after := q.store(c1).Keys()
	_, standbyID, _ := q.pol.StandbySentinel()
	check, err := q.pol.WordCheck(q.pol.Custody.Custodians[0], standbyID, q.verifiers)
	must(t, err)
	w, next, err := sentinel.ParseWord(again.Word(), check)
	must(t, err)
	if w.NextKeyPEM == first.NextKeyPEM || w.Seq <= first.Seq || len(after) != len(before)+1 || escrow.KeyTag(next) != after[len(after)-1].Tag || len(w.Held) != 0 {
		t.Fatalf("started again before a share of the standby's chain, with a re-dealing on its log: word %d offers %s after word %d; %d keys before, %d after",
			w.Seq, escrow.KeyTag(next), first.Seq, len(before), len(after))
	}
}

// What a re-dealing put in force is a generation the custodian holds, by its
// log, whatever its store of re-dealings lists: the keeper of the standby's
// chain took no share of the primary's, and holds the generation a
// re-dealing put in force for it, which its store does not list. When its
// set is dealt anew that generation is dealt, and the dealing says why its
// share cannot be given — it is not left out unsaid.
func TestKeeper_HoldsWhatARedealingPutInForceByItsLog(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	q.failedOver(side, 1, 3)
	q.inForce(q.custodians[0], 1, aRedealing, chain[1].Generation, chain[1].KeyID, chain[1].Custody.Commitments.ID(), redealt{})
	k := q.continuing(1, side)
	if len(k.redealt) != 1 || len(k.held) != 0 {
		t.Fatalf("the keeper of the standby's chain read %d generations in force by a re-dealing and %d shares taken", len(k.redealt), len(k.held))
	}
	if held, err := k.Held(); err != nil || len(held) != 1 || held[0] != chain[1].KeyID {
		t.Fatalf("the generations the keeper holds: %v, %v; the one a re-dealing put in force is %s", held, err, chain[1].KeyID)
	}
}
