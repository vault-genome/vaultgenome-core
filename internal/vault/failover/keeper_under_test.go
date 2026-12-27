// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// underConfig is custodian i's keeper of the policy's chain as a chain
// before the policy in force, of the serial given (KeeperConfig.Under):
// closed, with no way to a standby, and the custodian's store of what
// re-dealings made for it.
func (q *quorum) underConfig(i int, clock shared_time.Clock, under uint64, kept RedealtShares) KeeperConfig {
	q.t.Helper()
	cfg := q.keeperConfig(i, clock)
	cfg.Closed, cfg.Under, cfg.Redealt = true, under, kept
	cfg.Standby, cfg.StandbyVerifier = nil, nil
	return cfg
}

// underKeeper is custodian i's keeper of the policy's chain as a chain
// before the policy in force (underConfig), made on its log as it stands:
// a record it reads there that brings it down is the test's to say.
func (q *quorum) underKeeper(i int, clock shared_time.Clock, under uint64, kept RedealtShares) (k *Keeper) {
	q.t.Helper()
	defer func() {
		if p := recover(); p != nil {
			q.t.Fatalf("reading its log brought the keeper of a chain before the policy in force down: %v", p)
		}
	}()
	k, err := NewKeeper(q.underConfig(i, clock, under, kept))
	must(q.t, err)
	return k
}

// laterRecord puts on a custodian's log the record of a re-dealing under a
// policy of another serial than the rig's: that it put the new shares of
// the generations given in force for the machine in a place of the set it
// deals to — none, for the record that it stands there.
func (q *quorum) laterRecord(c *custodian, serial uint64, index uint32, to []statement.Seat, redealing string, gens []replace.RedealtGeneration) {
	q.t.Helper()
	payload, err := json.Marshal(replace.StoodPayload{PolicySerial: serial, PolicySHA256: strings.Repeat("9a", 32), Index: index, Redealing: redealing, Rank: 1,
		From: q.pol.Set(), To: to, InForce: strings.Repeat("cd", 32), Says: strings.Repeat("ef", 32), Acceptances: []statement.AcceptanceRef{},
		Generations: gens, At: time.Now().UTC()})
	must(q.t, err)
	_, err = c.audit.Emit(audit_event.KindCustodySetChanged, payload, "", "", "")
	must(q.t, err)
}

// madeIn keeps, where a custodian keeps what re-dealings made for it, its
// share of a new sharing of a genome key, made in a re-dealing for the
// machine in a place: a sharing of some key, two of three.
func madeIn(t *testing.T, kept redealt, redealing, keyID string, place uint32) keyshare.Commitments {
	t.Helper()
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	must(t, err)
	shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
	must(t, err)
	kept[[2]string{redealing, keyID}] = struct {
		share       keyshare.Share
		commitments keyshare.Commitments
	}{shares[place-1], cm}
	return cm
}

// A chain before the policy in force is tended under that policy (ADR
// 0042, decision 8, under the operator's next policy; KeeperConfig.Under).
// Its count is that policy's, by the keeper of that policy's chain: the
// keeper of the chain before counts nothing and asks no standby — where a
// keeper of the same chain under its own policy, its standby saying it
// holds generation 2 whole, destroys the key of generation 0. A re-dealing
// under a later policy deals the chain's generations anew: what its record
// on this custodian's log puts in force for this machine — named by its
// signing key in the place the record is of — is this custodian's share
// of those generations, and the key of the share it replaced goes as under
// the chain's own policy, the generation named. A record that names
// another machine there, or a place the set has none of, or is of a policy
// after the one in force, takes nothing; nor does the record that the
// re-dealing stands, which names no generation.
func TestKeeper_OfAChainBeforeTheCountIsThePolicyInForcesAndALaterReplacementReplacesItsShares(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	// While the chain is sealed the standby answers nothing: nothing goes on
	// the count before the test has it.
	q.holder.set(func(h *holder) { h.fail = context.DeadlineExceeded })
	q.sentinel(context.Background())
	gens := make([]sentinel.SealRecord, 3)
	for n := range gens {
		gens[n] = q.next(ks, n+1, "weights v"+string(rune('1'+n)))
		tend(t, ks...)
	}
	c1, c2 := q.custodians[0], q.custodians[1]
	tag := func(c *custodian, rec sentinel.SealRecord) string { return rec.Custody.Custodians[c.index-1].EscrowKey }
	for _, c := range []*custodian{c1, c2} {
		if tag(c, gens[0]) == tag(c, gens[1]) || tag(c, gens[1]) == tag(c, gens[2]) {
			t.Fatalf("%s's shares of the three generations went to the keys %s %s %s: the test wants one key each", c.kid, tag(c, gens[0]), tag(c, gens[1]), tag(c, gens[2]))
		}
	}
	held := func(c *custodian, rec sentinel.SealRecord) bool {
		key, ok := q.store(c).Lookup(tag(c, rec))
		return ok && key.Held()
	}
	for _, c := range []*custodian{c1, c2} {
		if !held(c, gens[0]) || !held(c, gens[1]) || !held(c, gens[2]) {
			t.Fatalf("%s holds %v %v %v before the test has the count go", c.kid, held(c, gens[0]), held(c, gens[1]), held(c, gens[2]))
		}
	}
	q.holder.set(func(h *holder) {
		h.fail = nil
		h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gens[2]), true }
	})

	// Under the chain's own policy, closed, custodian two's keeper destroys
	// the key of generation 0 on the standby's word: the policy keeps two.
	tend(t, q.closedOf(2, clock, nil))
	if held(c2, gens[0]) || !held(c2, gens[1]) || !held(c2, gens[2]) {
		t.Fatalf("custodian two under the chain's own policy: held %v %v %v", held(c2, gens[0]), held(c2, gens[1]), held(c2, gens[2]))
	}

	// As a chain before the policy in force, custodian one's keeper counts
	// nothing, and asks no standby.
	in := q.pol.Serial + 1
	kept := redealt{}
	before, asked := len(destructions(t, c1)), q.holder.asks()
	k := q.underKeeper(1, clock, in, kept)
	tend(t, k)
	if d := destructions(t, c1); len(d) != before || !held(c1, gens[0]) || !held(c1, gens[1]) || !held(c1, gens[2]) {
		t.Fatalf("a chain before the policy in force was counted: %d destructions more %+v", len(d)-before, d)
	}
	if n := q.holder.asks(); n != asked {
		t.Fatalf("the keeper of a chain before the policy in force asked a standby %d times", n-asked)
	}

	// Records of a re-dealing under the policy in force, and one after it.
	const redealing = aRedealing
	to := []statement.Seat{{Place: 1, ID: string(c1.kid)}, {Place: 2, ID: "reserve-1"}, {Place: 3, ID: string(q.custodians[2].kid)}}
	toOther := []statement.Seat{{Place: 1, ID: "reserve-1"}, {Place: 2, ID: string(c1.kid)}, {Place: 3, ID: string(q.custodians[2].kid)}}
	of := func(rec sentinel.SealRecord, cm keyshare.Commitments) []replace.RedealtGeneration {
		return []replace.RedealtGeneration{{Generation: rec.Generation, KeyID: rec.KeyID, Sharing: rec.Custody.Commitments.ID(), NewSharing: cm.ID()}}
	}
	cm0, cm1, cm2 := madeIn(t, kept, redealing, gens[0].KeyID, 1), madeIn(t, kept, redealing, gens[1].KeyID, 1), madeIn(t, kept, redealing, gens[2].KeyID, 1)
	q.laterRecord(c1, in, 1, to, redealing, []replace.RedealtGeneration{})
	q.laterRecord(c1, in, 1, toOther, redealing, of(gens[0], cm0))
	q.laterRecord(c1, in, 4, to, redealing, of(gens[0], cm0))
	q.laterRecord(c1, in+1, 1, to, redealing, of(gens[2], cm2))
	q.laterRecord(c1, in, 1, to, redealing, of(gens[1], cm1))
	k = q.underKeeper(1, clock, in, kept)
	tend(t, k)
	d := destructions(t, c1)
	if len(d) != before+1 || !held(c1, gens[0]) || held(c1, gens[1]) || !held(c1, gens[2]) {
		t.Fatalf("after the records of a later re-dealing: %d destructions more %+v; held %v %v %v", len(d)-before, d, held(c1, gens[0]), held(c1, gens[1]), held(c1, gens[2]))
	}
	got := d[len(d)-1]
	if got.EscrowKey != tag(c1, gens[1]) || got.PolicySerial != q.pol.Serial || !equalGenerations(got.Generations, 1) || got.Standby != nil ||
		len(got.Replaced) != 1 || got.Replaced[0] != (replacedGround{Generation: 1, KeyID: ids.KeyID(gens[1].KeyID), Redealing: redealing, Sharing: cm1.ID()}) {
		t.Fatalf("the record of generation 1's key: %+v", got)
	}
	// What it holds of generation 1 is the share the re-dealing made.
	if s, ok := k.holds(gens[1].KeyID); !ok || s != cm1.ID() {
		t.Fatalf("custodian one holds generation 1 by %q (%v), want the new sharing %s", s, ok, cm1.ID())
	}

	// The key of the newest generation, which no later dealing follows, goes
	// on the closing of the chain. This custodian's log has no record that
	// the chain was continued: no failover closed it — the operator's next
	// policy named another primary —, and all its sentinel dealt is over.
	q.laterRecord(c1, in, 1, to, redealing, of(gens[2], cm2))
	k = q.underKeeper(1, clock, in, kept)
	tend(t, k)
	d = destructions(t, c1)
	if got := d[len(d)-1]; len(d) != before+2 || held(c1, gens[2]) || got.EscrowKey != tag(c1, gens[2]) || !equalGenerations(got.Generations, 2) ||
		!strings.Contains(got.Reason, "the chain of this sentinel is closed") {
		t.Fatalf("the key of the newest generation of a chain before, replaced: %d destructions more, held %v, its record %+v", len(d)-before, held(c1, gens[2]), got)
	}
}

// The keeper of a chain before the policy in force is one only as the
// configuration says: of a chain it tends closed, under a policy before the
// one in force, given no standby, no chains before its own and no copy to
// keep.
func TestKeeper_OfAChainBeforeIsGivenOnlyWhatItUses(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	in := q.pol.Serial + 1
	copies, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	for name, change := range map[string]func(*KeeperConfig){
		"not closed":                   func(c *KeeperConfig) { c.Closed = false },
		"under its own policy":         func(c *KeeperConfig) { c.Under = q.pol.Serial },
		"under a policy before it":     func(c *KeeperConfig) { c.Under = q.pol.Serial - 1 },
		"a way to a standby":           func(c *KeeperConfig) { c.Standby = q.holder },
		"a verifier for a standby":     func(c *KeeperConfig) { c.StandbyVerifier = q.keeperConfig(1, clock).StandbyVerifier },
		"chains before its own":        func(c *KeeperConfig) { c.Before = func() map[string]map[ids.KeyID]uint64 { return nil } },
		"chains to count with its own": func(c *KeeperConfig) { c.Earlier = chainsNamed("sentinel-0000000000000000") },
		"a copy of the chain to keep":  func(c *KeeperConfig) { c.CopyTo = copies },
	} {
		cfg := q.underConfig(1, clock, in, nil)
		change(&cfg)
		if _, err := NewKeeper(cfg); err == nil {
			t.Fatalf("a keeper of a chain before the policy in force was made with %s", name)
		}
	}
	if _, err := NewKeeper(q.underConfig(1, clock, in, nil)); err != nil {
		t.Fatalf("the keeper of a chain before the policy in force: %v", err)
	}
}
