// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// listed is what ChainsBefore says of each chain, in a line: its name on a
// custodian's log, the serial of the policy it is tended under, and of a
// ring's the turn and the server.
func listed(chains []ChainBefore) []string {
	var out []string
	for _, b := range chains {
		line := fmt.Sprintf("%s under %d", b.Chain(), b.Policy.Serial)
		if b.Turn != nil {
			line += fmt.Sprintf(": turn %d, server %d", *b.Turn, b.Server)
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return out
}

// signedBy is p as that operator signs it.
func signedBy(t *testing.T, op *crypto.SigningKey, p Policy) Policy {
	t.Helper()
	p.Schema, p.Signature = "", nil
	signed, err := Sign(p, op)
	must(t, err)
	return signed
}

// anotherOf is another policy of p's serial: of another digest.
func anotherOf(p Policy) Policy {
	p.NotAfter = p.NotAfter.Add(time.Hour)
	return p
}

// The chains of a custodian's copy that were closed before the policy in force
// are, of a ring, those of the turns before the one the policy takes it up in,
// each under the last policy before it that the turn stood under, and with the
// server whose sentinel sealed it (ADR 0044, decision 2): the chain a move went
// to and that did not go on is one of them. The chain of the turn the ring is
// taken up in is the policy's own, and so is every one after it. A chain of
// another ring is none of this one's; and a chain no policy is kept with is
// held to nothing, and left out.
func TestChainCopy_ChainsBeforeTheTurnAPolicyTakesTheRingUpIn(t *testing.T) {
	opPub, op := operatorKey(t)
	first, servers := ringPolicy(t)
	first = signedBy(t, op, first)
	second := signedBy(t, op, goingOn(first, 1, 2))
	third := signedBy(t, op, goingOn(second, 3, 1))
	anotherRing := first
	anotherRing.Serial = 5
	anotherRing = signedBy(t, op, anotherRing)
	of := func(server uint32, serial, turn uint64) string {
		return fmt.Sprintf("%s-p%d-t%d", servers[server-1].id(), serial, turn)
	}
	c, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	for name, under := range map[string][]Policy{
		of(1, 7, 0): {first},
		of(2, 7, 1): {first, second},
		of(3, 7, 1): {first}, // a move went there, and it did not go on
		of(3, 7, 2): {second},
		of(2, 7, 2): nil,
		of(1, 7, 3): {second, third},
		of(2, 7, 4): {third},
		of(1, 5, 0): {anotherRing},
	} {
		_, err := c.Outbox(name)
		must(t, err)
		for _, p := range under {
			must(t, c.KeepPolicy(name, p))
		}
	}
	named := func(server uint32, turn uint64) string { return chainName(servers[server-1].id(), &turn) }
	for _, tc := range []struct {
		under Policy
		want  []string
	}{
		{first, nil},
		{second, []string{named(1, 0) + " under 7: turn 0, server 1"}},
		{third, []string{
			named(1, 0) + " under 7: turn 0, server 1",
			named(2, 1) + " under 8: turn 1, server 2",
			named(3, 1) + " under 7: turn 1, server 3",
			named(3, 2) + " under 8: turn 2, server 3",
		}},
	} {
		got, err := c.ChainsBefore(tc.under, opPub, "operator-1")
		must(t, err)
		slices.Sort(tc.want)
		if !slices.Equal(listed(got), tc.want) {
			t.Errorf("under policy serial %d: %q, want %q", tc.under.Serial, listed(got), tc.want)
		}
	}

	// One serial is one policy: a chain kept with another policy of the
	// serial the ring began under is of another ring.
	must(t, c.KeepPolicy(of(2, 7, 0), signedBy(t, op, anotherOf(first))))
	if _, err := c.ChainsBefore(third, opPub, "operator-1"); err == nil || !strings.Contains(err.Error(), "the chain "+of(2, 7, 0)+": policy serial 9 has the ring begin under policy serial 7 (") {
		t.Errorf("a chain kept with another policy of the serial the ring began under: %v", err)
	}
}

// Beside one standby they are the chains of the sentinels the policy names
// neither as the primary's nor as the standby's, each under the last policy
// before it that named the sentinel as the primary's; a ring's chain is none.
func TestChainCopy_ChainsBeforeAPolicyOfOneStandby(t *testing.T) {
	r, one := newRing(t), newQuorum(t).pol
	was := newRingServer(t, "the-primary-before", 0x78).key.Public()
	policy := func(serial uint64, edit func(*Policy)) Policy {
		p := one
		p.Serial = serial
		if edit != nil {
			edit(&p)
		}
		return signedBy(t, r.operator, p)
	}
	before := func(p *Policy) { p.SentinelPublicKey, p.SentinelAlg = was.Bytes, "" }
	fifth, sixth, now := policy(5, before), policy(6, before), policy(8, nil)
	_, earlier := fifth.Sentinel()
	_, primary := now.Sentinel()
	c, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	for _, kept := range []struct {
		name string
		p    Policy
	}{{earlier, fifth}, {earlier, sixth}, {primary, policy(7, nil)}, {primary, now}, {r.pol.RingChain(0).Name(r.servers[0].id()), r.pol}} {
		must(t, c.KeepPolicy(kept.name, kept.p))
	}
	got, err := c.ChainsBefore(now, r.operator.Public(), now.SigningKeyID)
	must(t, err)
	if want := []string{earlier + " under 6"}; !slices.Equal(listed(got), want) || got[0].Turn != nil || got[0].Server != 0 {
		t.Fatalf("the chains before: %q, want %q", listed(got), want)
	}
	// Nor is a chain of one standby one of a ring's.
	got, err = c.ChainsBefore(signedBy(t, r.operator, goingOn(r.pol, 1, 2)), r.operator.Public(), "operator-1")
	must(t, err)
	if want := []string{chainName(r.servers[0].id(), new(uint64)) + " under 7: turn 0, server 1"}; !slices.Equal(listed(got), want) {
		t.Fatalf("the chains before a policy of the ring's: %q, want %q", listed(got), want)
	}
}

// twoTurnsKept is the counting ring moved to fleet server 2, custodian one
// keeping copies of its own: of the chain of turn 0, with its two generations,
// and of the first generation of turn 1.
func twoTurnsKept(t *testing.T) (r *ring, kept *ChainCopy, turn0 []sentinel.SealRecord, turn1 sentinel.SealRecord) {
	t.Helper()
	kept, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	one := func(i int, cfg *KeeperConfig) {
		if i == 1 {
			cfg.CopyTo = kept
		}
	}
	r, boards, ks, gen0 := countingRing(t, one)
	gen1 := r.sealsNext(ks, 1, "weights v2")
	_, _, turn1, _ = r.movesToServerTwo(boards, gen1, one)
	return r, kept, []sentinel.SealRecord{gen0, gen1}, turn1
}

// What a machine takes of a ring's chains from who keeps a copy of them, it
// takes of the turns before the one its policy takes the ring up in, each file
// as it holds: a policy the turn stood under, of the ring this machine's policy
// is of; a record and a heartbeat under the key that policy names for the
// server of the turn, and of that turn — one server's sentinel seals under one
// key in every turn the server is the primary of. What it does not take is said
// once, and the rest is taken all the same.
func TestChainCopy_TakesTheTurnsBeforeAsTheyHold(t *testing.T) {
	r, dealers, turn0, turn1 := twoTurnsKept(t)
	second := signedBy(t, r.operator, goingOn(r.pol, 1, 2))
	name0, name1 := r.pol.RingChain(0).Name(r.servers[0].id()), r.pol.RingChain(1).Name(r.servers[1].id())
	if chains, err := dealers.Chains(); err != nil || !slices.Equal(chains, slices.Sorted(slices.Values([]string{name0, name1}))) {
		t.Fatalf("custodian one keeps the chains %v (%v), want %s and %s", chains, err, name0, name1)
	}
	// takes is a machine under p that takes, from a dealer that keeps those
	// copies, what TakeFrom takes.
	takes := func(p Policy, copies *ChainCopy) (*ChainCopy, bool, []string) {
		t.Helper()
		var dealer askedFor
		from := Custodian{SigningKeyID: "custodian-1", Endpoint: dealer.serve(t, copies).URL}
		c, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
		must(t, err)
		var said []string
		took, later, err := c.TakeFrom(t.Context(), HTTPCarrier{}, []Custodian{from}, ChainsTake{Policy: p, Operator: r.operator.Public(), OperatorKID: "operator-1",
			Wait: 10 * time.Second, Say: func(_, _, why string) { said = append(said, why) }})
		must(t, errors.Join(append(later, err)...))
		return c, took, said
	}

	// As the dealer keeps them, turn 0's: that of the turn the ring is in this
	// machine copies from the fleet itself.
	c, took, said := takes(second, dealers)
	if !took || len(said) != 0 {
		t.Fatalf("took %v, and said %q", took, said)
	}
	if chains, err := c.Chains(); err != nil || !slices.Equal(chains, []string{name0}) {
		t.Fatalf("it holds the chains %v (%v), want %s alone", chains, err, name0)
	}
	before, err := c.ChainsBefore(second, r.operator.Public(), "operator-1")
	must(t, err)
	if want := []string{chainName(r.servers[0].id(), new(uint64)) + " under 7: turn 0, server 1"}; !slices.Equal(listed(before), want) {
		t.Fatalf("the chains before policy serial %d: %q, want %q", second.Serial, listed(before), want)
	}
	dir, err := c.Outbox(name0)
	must(t, err)
	records, err := NewTurnRecords(dir, before[0].Policy, 0, 1, simulatedAnchor)
	must(t, err)
	for _, rec := range turn0 {
		if s, ok := records.Sealed(rec.KeyID); !ok || s.Commitments.ID() != rec.Custody.Commitments.ID() {
			t.Fatalf("the record of generation %d of turn 0, as taken: %+v, %v", rec.Generation, s, ok)
		}
	}
	if _, ok := records.Sealed(turn1.KeyID); ok {
		t.Fatal("the records of turn 0 name a generation of turn 1")
	}
	// The same files read as another turn's, or another server's, are none.
	for what, as := range map[string]struct {
		turn   uint64
		server uint32
	}{"turn 1": {1, 1}, "fleet server 3": {0, 3}} {
		wrong, err := NewTurnRecords(dir, r.pol, as.turn, as.server, simulatedAnchor)
		must(t, err)
		if _, ok := wrong.Sealed(turn0[0].KeyID); ok {
			t.Errorf("the chain of turn 0 on fleet server 1, read as that of %s, gives a record", what)
		}
	}
	if _, err := NewTurnRecords(dir, r.pol, 0, 9, simulatedAnchor); err == nil || !strings.Contains(err.Error(), "names no fleet server of index 9") {
		t.Errorf("the records of a server the fleet does not name: %v", err)
	}

	// Files of turn 0 given as those of turn 2, which the same server's
	// sentinel could have sealed in: neither is taken, and each is said.
	third := signedBy(t, r.operator, goingOn(second, 3, 1))
	given, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	name2 := r.pol.RingChain(2).Name(r.servers[0].id())
	must(t, given.KeepPolicy(name2, second))
	as2, err := given.Outbox(name2)
	must(t, err)
	src, err := dealers.Outbox(name0)
	must(t, err)
	record := sentinel.RecordName(turn0[0].Generation)
	copyFile(t, filepath.Join(src, record), filepath.Join(as2, record))
	copyFile(t, filepath.Join(src, sentinel.HeartbeatFile), filepath.Join(as2, sentinel.HeartbeatFile))
	c, took, said = takes(third, given)
	if want := []string{
		"failover: " + record + " given of the chain of " + name2 + " is no record of turn 2 under policy serial 8, of the ring that began under serial 7",
		"failover: the heartbeat given of the chain of " + name2 + " is none of turn 2 under policy serial 8, of the ring that began under serial 7",
	}; !took || !slices.Equal(said, want) {
		t.Fatalf("took %v, and said %q; want %q", took, said, want)
	}
	if files, err := c.Files(name2); err != nil || !slices.Equal(files, []string{policyName(8)}) {
		t.Fatalf("of the chain of turn 2 it holds %v (%v)", files, err)
	}

	// The policy of another ring of that serial, and one that the operator did not
	// sign: with it nothing is taken.
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	for what, tc := range map[string]struct {
		given Policy
		why   string
	}{
		"of another ring": {signedBy(t, r.operator, anotherOf(r.pol)), "policy serial 8 has the ring begin under policy serial 7 ("},
		"of a stranger's": {signedBy(t, stranger, r.pol), "signature does not verify under the operator key"},
	} {
		given, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
		must(t, err)
		must(t, given.KeepPolicy(name0, tc.given))
		c, took, said := takes(second, given)
		if took || len(said) != 1 || !strings.Contains(said[0], tc.why) {
			t.Fatalf("given a policy %s: took %v, and said %q", what, took, said)
		}
		if chains, err := c.Chains(); err != nil || len(chains) != 0 {
			t.Fatalf("given a policy %s it holds the chains %v (%v)", what, chains, err)
		}
	}
}
