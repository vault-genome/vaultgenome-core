// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// closedOf is custodian i's keeper of the primary's chain once this
// policy's failover is carried out: the chain is closed, and the keeper
// gives the sentinel no word, so none is asked of it. The custodian's log
// has the chain continued from the sentinel's newest generation, as a
// failover that restored it leaves it (continuedFrom), unless the test put
// the continuation there itself.
func (q *quorum) closedOf(i int, clock shared_time.Clock, kept RedealtShares) *Keeper {
	q.t.Helper()
	c := q.custodians[i-1]
	if !slices.Contains(c.audit.kinds(), audit_event.KindChainContinued) {
		pub, _ := q.pol.Sentinel()
		chain, _, err := sentinel.ReadChain(q.outbox, pub)
		must(q.t, err)
		if len(chain) > 0 {
			q.continuedFrom(c, chain[len(chain)-1])
		}
	}
	cfg := q.keeperConfig(i, clock)
	cfg.Redealt, cfg.Closed = kept, true
	k, err := NewKeeper(cfg)
	must(q.t, err)
	return k
}

// continuedFrom puts on a custodian's log its record that the chain was
// continued, by the standby's own sentinel, from that generation of the
// primary's: the generation the standby restored.
func (q *quorum) continuedFrom(c *custodian, restored sentinel.SealRecord) {
	q.t.Helper()
	raw, err := json.Marshal(continuedPayload{PolicySerial: q.pol.Serial, PolicySHA256: q.pol.Digest(), Sentinel: standbysChain,
		Generation: restored.Generation + 1, ParentGeneration: restored.Generation, ParentBundleSHA256: restored.BundleSHA256, RecordedAt: time.Now().UTC()})
	must(q.t, err)
	_, err = c.audit.Emit(audit_event.KindChainContinued, raw, "", "", "")
	must(q.t, err)
}

// The keeper of the primary's chain after this policy's failover (ADR
// 0042, decision 11): the chain is closed, and what the custodian holds of
// it it keeps by the rules it kept before — the key of a share a re-dealing
// replaced goes, and what the sentinel dealt to it is over, since nothing it
// deals is taken any more —, and nothing more: it takes no share of what the
// sentinel deals after the failover, finds none at fault, and says no word.
func TestKeeper_AClosedChainKeepsItsRulesAndNothingMore(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(t.Context())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	gen1 := r.next(r.ks, 2, "weights v2")
	// The sentinel is not given custodian two's word after generation 1: it
	// holds the word that offered the key generation 1 went to, and nothing
	// is sealed after it.
	r.words.answer(r.endpoint(2), nil)
	tend(t, r.ks...)
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	c2, open := r.custodians[1], r.ks[1]
	tag0, tag1 := gen0.Custody.Custodians[1].EscrowKey, gen1.Custody.Custodians[1].EscrowKey
	before := len(destructions(t, c2))

	// Generations 0 and 1 are in force by a re-dealing for custodian two.
	// The keeper of the open chain destroys the key of generation 0 — the
	// sentinel dealt generation 1 to a later key — and keeps the key of
	// generation 1: nothing it can see says the sentinel will deal no more
	// to it.
	in0 := r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	in1 := r.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), r.kept)
	open.Changed()
	tend(t, open)
	d := destructions(t, c2)
	if r.keyHeld(2, tag0) || !r.keyHeld(2, tag1) || len(d) != before+1 || d[len(d)-1].EscrowKey != tag0 || !strings.Contains(d[len(d)-1].Reason, "since generation 1") {
		t.Fatalf("on the open chain: the key of generation 0 held %v, of generation 1 held %v, %d destructions more", r.keyHeld(2, tag0), r.keyHeld(2, tag1), len(d)-before)
	}

	// The chain is closed: the key of generation 1 goes, on the re-dealing
	// and the closing, and no standby's word.
	held, faults := kindsOf(c2)[audit_event.KindKeyShareHeld], kindsOf(c2)[audit_event.KindCustodyFault]
	closed := r.closedOf(2, r.clock, r.kept)
	tend(t, closed)
	d = destructions(t, c2)
	got := d[len(d)-1]
	if r.keyHeld(2, tag1) || len(d) != before+2 || got.EscrowKey != tag1 || got.Standby != nil || len(got.Replaced) != 1 || got.Replaced[0].Sharing != in1.ID() ||
		!strings.Contains(got.Reason, "a re-dealing replaced") || !strings.Contains(got.Reason, "the chain of this sentinel is closed") {
		t.Fatalf("on the closed chain: the key of generation 1 held %v, its record %+v", r.keyHeld(2, tag1), got)
	}
	if closed.Word() != nil {
		t.Fatalf("the keeper of a closed chain said a word: %s", closed.Word())
	}
	// It still holds both generations, by the re-dealing: they are dealt when
	// its set is dealt anew.
	ids, err := closed.Held()
	must(t, err)
	if len(ids) != 2 || ids[0] != gen0.KeyID || ids[1] != gen1.KeyID {
		t.Fatalf("the closed keeper holds %v", ids)
	}
	if s, err := closed.ShareOf(gen1.KeyID, in1.ID()); err != nil || s.Index != 2 {
		t.Fatalf("its share of generation 1 in the new sharing: %+v, %v", s, err)
	}
	_ = in0

	// The sentinel seals generation 2 and deals custodian two a share to the
	// key it destroyed. Nothing of it is taken, and nothing is at fault.
	r.next([]*Keeper{r.ks[0], nil, r.ks[2]}, 3, "weights v3")
	tend(t, closed)
	if k := kindsOf(c2); k[audit_event.KindKeyShareHeld] != held || k[audit_event.KindCustodyFault] != faults || closed.Word() != nil {
		t.Fatalf("after the sentinel dealt generation 2: %d shares taken (%d before), %d faults (%d before), word %s",
			k[audit_event.KindKeyShareHeld], held, k[audit_event.KindCustodyFault], faults, closed.Word())
	}
	_ = results
}

// On the policy's count a closed chain keeps what it kept: the standby's
// word that it holds a generation whole has the key of one the policy no
// longer keeps destroyed, as before the failover.
func TestKeeper_AClosedChainDestroysOnThePolicysCount(t *testing.T) {
	r := newReplacing(t)
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	results := r.sentinel(t.Context())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	gen2 := r.next(r.ks, 3, "weights v3")
	tend(t, r.ks...)
	c2 := r.custodians[1]
	tag0 := gen0.Custody.Custodians[1].EscrowKey
	if !r.keyHeld(2, tag0) {
		t.Fatal("custodian two destroyed the key of generation 0 with no word of the standby's")
	}
	before := len(destructions(t, c2))

	// The key of generation 0 goes, and the escrow key of the policy, which
	// the sentinel dealt nothing to once it held the custodian's word: both on
	// the standby's word that it holds generation 2 whole.
	closed := r.closedOf(2, r.clock, r.kept)
	r.holder.set(func(h *holder) { h.fail = nil })
	tend(t, closed)
	standing := r.store(c2).Standing().Tag
	gone := map[string]bool{}
	for _, d := range destructions(t, c2)[before:] {
		if d.Standby == nil || d.Standby.Generation != gen2.Generation {
			t.Fatalf("a destruction on the closed chain rests on %+v", d.Standby)
		}
		gone[d.EscrowKey] = true
	}
	if r.keyHeld(2, tag0) || len(gone) != 2 || !gone[tag0] || !gone[standing] {
		t.Fatalf("the closed chain on the standby's word: the key of generation 0 held %v; destroyed %v", r.keyHeld(2, tag0), gone)
	}
	_ = results
}
