// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A standby that is the attacker's altogether — its sentinel's key and its
// chip — goes on from another generation than the one its custodians
// confirmed (ADR 0042, decision 11; question 21). Custodians one and three
// release generation 1 and give the standby's sentinel their words; the
// chain the attacker's sentinel seals names generation 0 as its parent,
// with those words beside its shares. Each word names generation 1 as the
// one restored, under its custodian's signature: a custodian that released
// nothing does not follow that chain, and says why. As first built a word
// named no restore, and the follower went by any words beside the shares.
func TestCustodians_AChainThatGoesOnFromAnotherGenerationThanTheWordsNameIsNotFollowed(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	q.spoiledCopy(2, 1)
	_, _, _ = q.failedOver(side, 1, 3)
	words := &keeperWords{keepers: map[string]*Keeper{}}
	for _, i := range []int{1, 3} {
		k := q.continuing(i, side)
		must(t, k.Tend(context.Background()))
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
	}
	// The attacker's sentinel: the standby sentinel's key and chip, an
	// outbox of its own, generation 0 as its parent, and no word held to a
	// restore; it waits for as many words as the threshold, as the
	// standby's own does.
	evil := *side
	evil.outbox = t.TempDir()
	restored := filepath.Join(q.restores, chain[1].KeyID)
	q.goesOn(&evil, restored, filepath.Join(q.outbox, sentinel.BundleName(0)), words, func(c *sentinel.CustodyConfig) {
		c.Continues, c.WordsBeforeFirstSeal = false, q.pol.Custody.Threshold
	})
	rec := evil.wait(t, 1)
	doc, err := sentinel.CheckShares(evil.outbox, rec)
	must(t, err)
	said := 0
	for _, sh := range doc.Shares {
		if len(sh.Word) > 0 {
			said++
		}
	}
	if rec.ParentBundleSHA256 != chain[0].BundleSHA256 || said < q.pol.Custody.Threshold {
		t.Fatalf("the drill: the attacker's chain goes on from %s with %d words beside its shares", rec.ParentBundleSHA256, said)
	}
	var none tee.Verifier
	f, rejected, err := FindFollowing(q.custodians[1].outbox, evil.outbox, q.pol, OwnSet(q.pol, q.verifiers), nil, none, evil.verifier)
	if err != nil || f != nil || rejected == nil || !strings.Contains(rejected.Reason, "naming generation 0 as the one restored") {
		t.Fatalf("a chain that goes on from generation 0 on the words of the restore of generation 1: %+v, %+v, %v", f, rejected, err)
	}
}
