// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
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

func (r redealt) open(redealing, keyID string) (keyshare.Share, keyshare.Commitments, error) {
	s, ok := r[[2]string{redealing, keyID}]
	if !ok {
		return keyshare.Share{}, nil, errors.New("no share of that key in that re-dealing")
	}
	return s.share, s.commitments, nil
}

// inForce puts on a custodian's log that a re-dealing put the new shares
// of a generation in force for the custodian in a place, and returns the
// new sharing: a sharing of some key, two of three.
func (q *quorum) inForce(c *custodian, index uint32, redealing string, generation uint64, keyID, replaced string, kept redealt) keyshare.Commitments {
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
		Generations: []replace.RedealtGeneration{{Generation: generation, KeyID: keyID, Sharing: replaced, NewSharing: cm.ID()}}, At: time.Now().UTC()})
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
	const redealing = "1111111111111111111111111111111111111111111111111111111111111111"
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
	started := func(open func(string, string) (keyshare.Share, keyshare.Commitments, error)) *Keeper {
		t.Helper()
		cfg := q.keeperConfig(2, clock)
		cfg.Redealt = open
		k, err := NewKeeper(cfg)
		must(t, err)
		q.words.(*keeperWords).answer(q.pol.Custody.Custodians[1].Endpoint, k)
		tend(t, k)
		return k
	}
	k := started(kept.open)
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
	// there is of another sharing.
	for name, open := range map[string]func(string, string) (keyshare.Share, keyshare.Commitments, error){
		"nothing is kept":        redealt{}.open,
		"no way to what is kept": nil,
		"another sharing is kept": func(string, string) (keyshare.Share, keyshare.Commitments, error) {
			return keyshare.Share{}, gen1.Custody.Commitments, nil
		},
	} {
		if held := heldGenerations(wordOf(t, started(open).Word())); !equalGenerations(held, 0) {
			t.Fatalf("%s: the word holds %v", name, held)
		}
	}
	_ = results
}
