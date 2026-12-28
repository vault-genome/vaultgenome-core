// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// A key of a custodian's is for one share, but the escrow key of the policy
// takes one from every sentinel that holds no word of the custodian yet: the
// primary's at its first generation, the standby's own at the first it
// deals after this policy's failover (ADR 0042, decision 11), and those of
// the chains before the policy. So one key may open shares of more than one
// chain. Every keeper of the custodian reads the one log of them, and a
// keeper that is to destroy reads it to its end first.

// earliersChain is the ID of the sentinel of a chain before the policy.
const earliersChain = "sentinel-e0e0e0e0e0e0e0e0"

// otherKey is a genome key of generation n of another chain than the rig's.
func otherKey(t *testing.T, n uint64) string {
	t.Helper()
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	must(t, err)
	return bundle.NewKeyID("sha256:"+strings.Repeat("5c", 32), n, dek)
}

// tookUnder puts on a custodian's log the record of a share it took of a
// generation another sentinel dealt it, in an envelope to that key of its
// own: as its keeper of that sentinel's chain records the share. No keeper
// is told.
func (q *quorum) tookUnder(c *custodian, sentinelID, keyID, tag string) {
	q.t.Helper()
	n, _ := bundle.GenerationOf(keyID)
	payload, err := json.Marshal(shareHeldPayload{PolicySerial: q.pol.Serial, Sentinel: sentinelID, Index: c.index, Generation: n, KeyID: ids.KeyID(keyID),
		Sharing: strings.Repeat("9d", 32), EscrowKey: tag, HeldAt: time.Now().UTC()})
	must(q.t, err)
	_, err = c.audit.Emit(audit_event.KindKeyShareHeld, payload, "", "", "")
	must(q.t, err)
}

// destroyedSince are the keys a custodian's log has destroyed after its
// first n records of a destruction, each with the record.
func destroyedSince(t *testing.T, c *custodian, n int) map[string]shareDestroyedPayload {
	t.Helper()
	out := map[string]shareDestroyedPayload{}
	for _, d := range destructions(t, c)[n:] {
		out[d.EscrowKey] = d
	}
	return out
}

// pass is one pass of a keeper as its host has it pass: the standby is
// asked no more often than the keeper asks it.
func pass(t *testing.T, k *Keeper) {
	t.Helper()
	must(t, k.Tend(t.Context()))
}

// newUnworded is a rig in which the sentinel sealed generation 0 before it
// held any custodian's word: each share of it went to its custodian's escrow
// key of the policy. Three generations more went to the keys the custodians'
// words offered. The standby does not answer.
func newUnworded(t *testing.T) (*replacing, []sentinel.SealRecord) {
	t.Helper()
	r := &replacing{quorum: newQuorum(t, 1.5, -2), clock: shared_time.NewSystemClock(), words: &keeperWords{keepers: map[string]*Keeper{}}, kept: redealt{}}
	r.quorum.words = r.words
	for i := 1; i <= 3; i++ {
		r.ks = append(r.ks, r.keeperOf(i, r.clock, r.kept))
	}
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	results := r.sentinel(t.Context())
	t.Cleanup(func() { _ = results })
	gens := []sentinel.SealRecord{r.next(nil, 1, "weights v1")}
	tend(t, r.ks...)
	for i, content := range []string{"weights v2", "weights v3", "weights v4"} {
		gens = append(gens, r.next(r.ks, i+2, content))
		tend(t, r.ks...)
	}
	for i, c := range r.custodians {
		standing := r.store(c).Standing().Tag
		if gens[0].Custody.Custodians[i].EscrowKey != standing || gens[1].Custody.Custodians[i].EscrowKey == standing {
			t.Fatalf("%s: generation 0 was dealt to %s and generation 1 to %s; its escrow key of the policy is %s",
				c.kid, gens[0].Custody.Custodians[i].EscrowKey, gens[1].Custody.Custodians[i].EscrowKey, standing)
		}
	}
	return r, gens
}

// A key that opens a share of the chain the standby continues goes on no
// count of the primary's chain. After this policy's failover the keeper of
// the standby's chain takes the custodian's share of that chain's first
// generation, which the standby's sentinel — holding no word of this
// custodian yet — dealt to its escrow key of the policy. On the standby's
// word of the primary's chain the keys that open nothing but generations of
// that chain past the policy's count go, and that key stays: what opens a
// generation of the standby's chain is kept until the operator's next
// policy names a standby.
//
// The keeper of the closed chain was made before that share was taken. Told
// that something was put on the log beside it, as its host tells it, it
// reads the log on before its pass. Not told, it decides by what it had
// read, finds the log read short when it is to destroy, destroys nothing,
// and decides again at its next pass — when it asks the standby again, not
// the time between two questions later.
func TestKeeper_AKeyThatOpensAShareOfTheStandbysChainIsNotCountedWithTheClosedChain(t *testing.T) {
	for name, told := range map[string]bool{"told of the record beside it": true, "not told": false} {
		t.Run(name, func(t *testing.T) {
			c := newChainCount(t)
			c2 := c.custodians[1]
			standing := c.store(c2).Standing().Tag
			tag0, tag1 := c.gens[0].Custody.Custodians[1].EscrowKey, c.gens[1].Custody.Custodians[1].EscrowKey
			if standing == tag0 || tag0 == tag1 {
				t.Fatalf("the keys of custodian two: the policy's %s, of generation 0 %s, of generation 1 %s — the test wants three", standing, tag0, tag1)
			}
			// The failover is carried out: the keeper of the primary's chain,
			// closed. Then the keeper of the standby's chain takes the share.
			closed := c.closedOf(2, c.clock, c.kept)
			c.tookUnder(c2, standbysChain, otherKey(t, 1), standing)
			if told {
				closed.Changed()
			}
			before, put := len(destructions(t, c2)), closed.Recorded()
			c.holder.set(func(h *holder) { h.fail = nil })

			pass(t, closed)
			if !told {
				if gone := destroyedSince(t, c2, before); len(gone) != 0 || closed.Recorded() != put {
					t.Fatalf("on a log read short the keeper destroyed %v, and put %d events on the log", gone, closed.Recorded()-put)
				}
				pass(t, closed)
			}
			gone := destroyedSince(t, c2, before)
			if _, zero := gone[tag0]; !zero || len(gone) != 2 {
				t.Fatalf("on the standby's word that it holds generation 3 whole, the keys destroyed: %v; the keys of generations 0 and 1 were to go, and no other", gone)
			}
			if _, one := gone[tag1]; !one {
				t.Fatalf("the key of generation 1 was to go: %v", gone)
			}
			if key, ok := c.store(c2).Lookup(standing); !ok || !key.Held() {
				t.Fatal("the escrow key of the policy, which opens this custodian's share of a generation of the chain the standby continues, was destroyed on the count of the closed chain")
			}
			if closed.Recorded() != put+2 {
				t.Fatalf("the keeper put two destructions on the log, and says it put %d events there", closed.Recorded()-put)
			}
			// Started again, it reads the same of its log, and the key stays.
			again := c.closedOf(2, c.clock, c.kept)
			pass(t, again)
			if len(destroyedSince(t, c2, before)) != 2 || again.Recorded() != 0 {
				t.Fatalf("started again, the keeper destroyed more: %v", destroyedSince(t, c2, before))
			}

			// Custodian three took no such share: its escrow key of the policy
			// opens nothing, and goes on the count as it went.
			c3 := c.custodians[2]
			was := len(destructions(t, c3))
			pass(t, c.closedOf(3, c.clock, redealt{}))
			if _, went := destroyedSince(t, c3, was)[c.store(c3).Standing().Tag]; !went {
				t.Fatal("the escrow key of the policy of a custodian that took no share of the standby's chain with it did not go on the count")
			}
		})
	}
}

// A key of two chains is not the keeper's of a closed chain to destroy as
// replaced. The escrow key of the policy opened this custodian's share of
// the primary's first generation and, after the failover, its share of the
// standby's first. A re-dealing put both in force. The standby's sentinel
// may deal to that key still, while it holds no word of this custodian: how
// far its run goes the keeper of the standby's chain knows, by its copy of
// that chain, and the keeper of the closed chain does not. So the keeper of
// the closed chain leaves the key to the keeper that tends. A custodian
// whose key opened the primary's generation alone destroys it, as it did.
func TestKeeper_AKeyOfTwoChainsIsNotTheClosedChainsToDestroyAsReplaced(t *testing.T) {
	r, gens := newUnworded(t)
	c2, c3 := r.custodians[1], r.custodians[2]
	kept2, kept3 := redealt{}, redealt{}
	closed2, closed3 := r.closedOf(2, r.clock, kept2), r.closedOf(3, r.clock, kept3)
	continued := otherKey(t, 1)
	r.tookUnder(c2, standbysChain, continued, r.store(c2).Standing().Tag)
	r.inForce(c2, 2, aRedealing, gens[0].Generation, gens[0].KeyID, gens[0].Custody.Commitments.ID(), kept2)
	r.inForceOf(c2, 2, aRedealing, 1, continued, standbysChain, strings.Repeat("9d", 32), kept2, time.Now().UTC())
	r.inForce(c3, 3, aRedealing, gens[0].Generation, gens[0].KeyID, gens[0].Custody.Commitments.ID(), kept3)
	before2, before3 := len(destructions(t, c2)), len(destructions(t, c3))

	for i := 0; i < 2; i++ {
		closed2.Changed()
		closed3.Changed()
		pass(t, closed2)
		pass(t, closed3)
	}
	if gone := destroyedSince(t, c2, before2); len(gone) != 0 {
		t.Fatalf("the keeper of the closed chain destroyed %v: the key opens a share of the chain the standby continues, and is the keeper's of that chain", gone)
	}
	if key, ok := r.store(c2).Lookup(r.store(c2).Standing().Tag); !ok || !key.Held() {
		t.Fatal("custodian two's escrow key of the policy is gone")
	}
	d, went := destroyedSince(t, c3, before3)[r.store(c3).Standing().Tag]
	if !went || d.Standby != nil || len(d.Replaced) != 1 || len(d.KeyIDs) != 1 || string(d.KeyIDs[0]) != gens[0].KeyID {
		t.Fatalf("custodian three's escrow key of the policy, which opened the primary's generation 0 alone: went %v, its record %+v", went, d)
	}
}

// The keeper that tends destroys a key of two chains, on everything the key
// opens: its own generations of it and the shares the custodian took with it
// of another sentinel's dealing are each in force by a re-dealing, and what
// its own sentinel dealt to the key is over. While one of them is held by
// its sentinel's sharing still, the key stays. Its record names every
// generation, each with the re-dealing that replaced its share.
func TestKeeper_TheKeeperThatTendsDestroysAKeyOfTwoChainsOnAllItOpens(t *testing.T) {
	r, gens := newUnworded(t)
	c2, k := r.custodians[1], r.ks[1]
	standing := r.store(c2).Standing().Tag
	before := otherKey(t, 0)
	r.tookUnder(c2, earliersChain, before, standing)
	r.inForce(c2, 2, aRedealing, gens[0].Generation, gens[0].KeyID, gens[0].Custody.Commitments.ID(), r.kept)
	was := len(destructions(t, c2))
	k.Changed()
	pass(t, k)
	pass(t, k)
	if gone := destroyedSince(t, c2, was); len(gone) != 0 {
		t.Fatalf("with the share of the chain before held by its sentinel's sharing still, destroyed: %v", gone)
	}

	made := r.inForceOf(c2, 2, aRedealing, 0, before, earliersChain, strings.Repeat("9d", 32), r.kept, time.Now().UTC())
	k.Changed()
	pass(t, k)
	d, went := destroyedSince(t, c2, was)[standing]
	if !went || d.Standby != nil || len(d.Replaced) != 2 || len(d.KeyIDs) != 2 || len(d.Generations) != 2 {
		t.Fatalf("with both in force by a re-dealing: the escrow key of the policy went %v, its record %+v", went, d)
	}
	named := map[string]string{}
	for i, g := range d.Replaced {
		if g.Generation != 0 || g.Redealing != aRedealing || d.KeyIDs[i] != g.KeyID || d.Generations[i] != 0 {
			t.Fatalf("ground %d of the destruction: %+v, of the key %s of generation %d", i, g, d.KeyIDs[i], d.Generations[i])
		}
		named[string(g.KeyID)] = g.Sharing
	}
	if named[before] != made.ID() || named[gens[0].KeyID] == "" || len(named) != 2 {
		t.Fatalf("the record names %v; the generation 0 of the chain before by the sharing %.12s and the primary's generation 0 were to be", named, made.ID())
	}
	// Two generations of one number, of two chains, are named in the order
	// the statements of a re-dealing name them: by their keys.
	if want := slices.SortedFunc(slices.Values([]string{before, gens[0].KeyID}), statement.Order); string(d.KeyIDs[0]) != want[0] || string(d.KeyIDs[1]) != want[1] {
		t.Fatalf("the record names the keys %v; in the statements' order they are %v", d.KeyIDs, want)
	}
	if key, ok := r.store(c2).Lookup(standing); !ok || key.Held() {
		t.Fatal("the escrow key of the policy is held still")
	}
	if len(k.took[standing]) != 0 || !k.destroyed[standing] {
		t.Fatalf("with the key gone, the keeper has under it %v, destroyed %v", k.took[standing], k.destroyed[standing])
	}
	// Started again, a keeper has no share left under that key.
	again := r.keeperOf(2, r.clock, r.kept)
	if len(again.took[standing]) != 0 || !again.destroyed[standing] {
		t.Fatalf("started again: the shares its log has under the key destroyed %v, destroyed %v", again.took[standing], again.destroyed[standing])
	}
}

// A key that opened nothing of the chain the keeper tends, and shares of two
// chains before it, is the keeper's that tends too: neither keeper of those
// chains, each closed, has a key of two chains go. A key that opened the
// shares of one chain before alone is that chain's keeper's.
func TestKeeper_AKeyOfTwoChainsBeforeIsTheKeepersThatTends(t *testing.T) {
	c := newChainCount(t)
	c2, k := c.custodians[1], c.ks[1]
	standing := c.store(c2).Standing().Tag
	one, two := otherKey(t, 0), otherKey(t, 0)
	c.tookUnder(c2, earliersChain, one, standing)
	was := len(destructions(t, c2))
	at := time.Now().UTC()
	c.inForceOf(c2, 2, aRedealing, 0, one, earliersChain, strings.Repeat("9d", 32), c.kept, at)
	k.Changed()
	pass(t, k)
	if gone := destroyedSince(t, c2, was); len(gone) != 0 {
		t.Fatalf("a key that opened the shares of one chain before alone was destroyed by the keeper that tends: %v", gone)
	}
	c.tookUnder(c2, standbysChain, two, standing)
	k.Changed()
	pass(t, k)
	if gone := destroyedSince(t, c2, was); len(gone) != 0 {
		t.Fatalf("with a share of the second chain held by its sentinel's sharing still, destroyed: %v", gone)
	}
	c.inForceOf(c2, 2, aRedealing, 0, two, standbysChain, strings.Repeat("9e", 32), c.kept, at)
	// A keeper whose copy of the chain it tends lost that chain's first
	// record leaves the key: the copy does not show that the sentinel dealt
	// nothing to the key before the copy begins.
	short := t.TempDir()
	copyOutbox(t, c.outbox, short)
	must(t, os.Remove(filepath.Join(short, sentinel.RecordName(c.gens[0].Generation))))
	cfg := c.keeperConfig(2, c.clock)
	cfg.Redealt, cfg.Outbox = c.kept, short
	lost, err := NewKeeper(cfg)
	must(t, err)
	pass(t, lost)
	if gone := destroyedSince(t, c2, was); len(gone) != 0 || len(lost.redealt) != 2 {
		t.Fatalf("a keeper whose copy does not begin where its chain does destroyed %v; in force for it %v", gone, lost.redealt)
	}
	k.Changed()
	pass(t, k)
	d, went := destroyedSince(t, c2, was)[standing]
	if !went || len(d.Replaced) != 2 || d.Generations[0] != 0 || d.Generations[1] != 0 || d.KeyIDs[0] == d.KeyIDs[1] {
		t.Fatalf("a key of two chains before, both in force by a re-dealing: went %v, its record %+v", went, d)
	}
}

// Nothing is destroyed on a log read short. A key was due as replaced, but
// for the share its re-dealing made, which was not where the custodian
// keeps it yet. Then another keeper of the custodian took, with that key,
// its share of a generation of another chain, and put that on the log; this
// keeper was not told. The share came to where it is kept. By what the
// keeper had read the key is to go. It finds the log read short, reads it
// on, and destroys nothing; decided again on all the log says, the key
// stays: nothing has replaced the other chain's share.
func TestKeeper_NothingIsDestroyedOnALogReadShort(t *testing.T) {
	r, gens := newUnworded(t)
	c2, k := r.custodians[1], r.ks[1]
	standing := r.store(c2).Standing().Tag
	made := redealt{}
	r.inForce(c2, 2, aRedealing, gens[0].Generation, gens[0].KeyID, gens[0].Custody.Commitments.ID(), made)
	k.Changed()
	pass(t, k)
	was, read := len(destructions(t, c2)), k.read
	if len(destroyedSince(t, c2, 0)) != 0 || len(k.redealt) != 1 {
		t.Fatalf("with the share of the re-dealing not where it is kept: destroyed %v, in force for the keeper %v", destroyedSince(t, c2, 0), k.redealt)
	}

	r.tookUnder(c2, earliersChain, otherKey(t, 0), standing)
	maps.Copy(r.kept, made)
	put := k.Recorded()
	pass(t, k)
	if gone := destroyedSince(t, c2, was); len(gone) != 0 || k.Recorded() != put {
		t.Fatalf("on a log read short the keeper destroyed %v", gone)
	}
	if k.read != read+1 || len(k.took[standing]) != 2 {
		t.Fatalf("the keeper had read %d events and has read %d; under the key its log has %v", read, k.read, k.took[standing])
	}
	pass(t, k)
	if gone := destroyedSince(t, c2, was); len(gone) != 0 {
		t.Fatalf("decided again on the whole log, the keeper destroyed %v: nothing has replaced the share of the chain before", gone)
	}
	if key, ok := r.store(c2).Lookup(standing); !ok || !key.Held() {
		t.Fatal("the escrow key of the policy is gone")
	}
}

// The policy's count takes what the custodian's own log has a key open in a
// chain before the policy (KeeperConfig.Earlier), whatever its copy of that
// chain shows of the key's run. A key that nothing else says anything of
// would go as a key known to open no generation; the log has this custodian
// take with it a share of a generation of the chain before. While the
// policy keeps that generation the key stays; of a generation past the
// count it goes, on the standby's word, the generation named in its record.
func TestKeeper_TheCountTakesWhatTheLogHasAKeyOpenInAChainBefore(t *testing.T) {
	c := newChainCount(t)
	counting := func(i int) *Keeper {
		t.Helper()
		cfg := c.keeperConfig(i, c.clock)
		cfg.Redealt, cfg.Closed, cfg.Earlier = redealt{}, true, chainsNamed(earliersChain)
		k, err := NewKeeper(cfg)
		must(t, err)
		return k
	}
	c2, c3 := c.custodians[1], c.custodians[2]
	kept, past := otherKey(t, 2), otherKey(t, 1)
	c.tookUnder(c2, earliersChain, kept, c.store(c2).Standing().Tag)
	c.tookUnder(c3, earliersChain, past, c.store(c3).Standing().Tag)
	was2, was3 := len(destructions(t, c2)), len(destructions(t, c3))
	c.holder.set(func(h *holder) { h.fail = nil })
	pass(t, counting(2))
	pass(t, counting(3))

	// The standby holds generation 3 whole: generations 2 and 3 are kept.
	gone := destroyedSince(t, c2, was2)
	if _, went := gone[c.store(c2).Standing().Tag]; went || len(gone) != 2 {
		t.Fatalf("custodian two, whose escrow key of the policy opens generation 2 of the chain before: destroyed %v; the keys of the primary's generations 0 and 1 were to go, and no other", gone)
	}
	d, went := destroyedSince(t, c3, was3)[c.store(c3).Standing().Tag]
	if !went || !equalGenerations(d.Generations, 1) || len(d.KeyIDs) != 1 || string(d.KeyIDs[0]) != past || d.Standby == nil || d.Standby.Generation != c.gens[3].Generation {
		t.Fatalf("custodian three, whose escrow key of the policy opens generation 1 of the chain before: went %v, its record %+v", went, d)
	}
}
