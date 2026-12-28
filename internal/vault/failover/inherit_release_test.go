// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A failover under the operator's next policy after a replacement, of a
// generation the sentinel dealt under the policy before to that policy's
// own set (ADR 0042, decisions 4 and 8): custodian three is lost and
// replaced by the first machine of the reserve, and the replacement deals
// generations 0 and 1 anew and puts them in force; then the primary is lost
// to an intruder before the sentinel learned the set the replacement left —
// once it deals to that set it seals the state anew for it (ADR 0042,
// decision 8) —, and the operator signs the next policy — its custodians
// the set the replacement left, no reserve.
// The sentinel's dealing of generation 1 went in place three to custodian
// three, which the next policy does not name: nothing of that dealing is
// released under the next policy. What the replacement made of the
// generation is each custodian's under the next policy, which inherits
// the replacement: custodian two and the machine that came in release
// their shares of that sharing and of no other, and the standby assembles
// the key from the two, restores the generation and gates it, EXACT.
//
// What holds the release to that: a word beside a share that cannot be
// held to its custodian's chip now is no word on the generation, and
// nothing is released; a custodian under the next policy given nothing it
// inherits holds nothing the replacement made, and refuses the generation
// as a policy that names another machine by itself has it refused; a
// record whose dealing holds to another machine in a place — of the policy
// in force, or dealt to the set a re-dealing left — is refused, though the
// custodian holds what a re-dealing made of the generation; and, with a
// store of re-dealings that cannot say what it keeps, such a record is
// refused at once, as it always was, and the generation of the policy
// before gets no word.
func TestCustodians_UnderTheNextPolicyAGenerationOfThePolicyBeforeIsReleasedByWhatTheReplacementMade(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := x.next(ks, 2, "weights v2")
	tend(t, ks...)
	if gen1.Custody.InForce != "" {
		t.Fatalf("generation 1's record names the set by %q; the test is of the policy's own", gen1.Custody.InForce)
	}
	for i, m := range gen1.Custody.Custodians {
		if m.EscrowKey == escrow.KeyTag(x.custodians[i].escrow.PublicKey()) {
			t.Fatalf("generation 1, share %d went to the escrow key of the policy; the test is of shares dealt to the keys of words", i+1)
		}
	}
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	set := []*replacer{one, two, in1}
	for rounds := 0; !x.stands(two, r1, gen0.KeyID, gen1.KeyID); rounds++ {
		if rounds == 20 {
			t.Fatal("the replacement did not come to stand for custodian two in 20 rounds")
		}
		for _, m := range set {
			x.round(m, r1)
		}
	}
	// The operator's stop comes once the replacement stands for custodian two,
	// before its keeper has looked again: the key of its envelope of generation 1
	// stays where it is. What it releases of the generation is held to what it
	// holds, not to a key that went.
	two.c.stop = revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"}
	x.replaced(r1, []*replacer{one, in1}, gen0.KeyID, gen1.KeyID)
	tend(t, one.keeper, two.keeper, in1.keeper)
	if gone := destructions(t, two.c); len(gone) != 0 {
		t.Fatalf("custodian two destroyed %+v under the stop; the test is of a key that is there", gone)
	}
	two.c.stop = revocation.List{Serial: 3}
	made, err := two.keeper.Redealt(gen1.KeyID)
	must(t, err)
	if len(made.Of) != 1 || made.Of[0].ID() == gen1.Custody.Commitments.ID() {
		t.Fatalf("custodian two holds %d sharings of generation 1 that the replacement made", len(made.Of))
	}
	sharing := made.Of[0].ID()
	x.compromise(results, gen1)

	// The next policy: the set the replacement left, and no reserve.
	next := x.pol
	next.Schema, next.Signature, next.Serial = "", nil, x.pol.Serial+1
	custody := *x.pol.Custody
	comes := custody.Reserve[0]
	comes.Index = 3
	custody.Custodians, custody.Reserve = []Custodian{custody.Custodians[0], custody.Custodians[1], comes}, nil
	next.Custody = &custody
	next, err = Sign(next, x.operator)
	must(t, err)
	machines, err := next.MachineVerifiers(simulatedAnchor)
	must(t, err)
	verifiers, err := next.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	inherited := map[*replacer][]string{}
	for _, m := range set {
		inherited[m], err = InheritedRedealings(next, machines, m.store, string(m.c.kid), nil)
		must(t, err)
	}
	x.pol, x.verifiers, x.machines = next, verifiers, machines

	// The standby the next policy names hears its custodians.
	resolver, indices := custodianKeys{}, map[ids.KeyID]uint32{}
	for _, m := range set {
		place := uint32(0)
		for _, c := range next.Custody.Custodians {
			if c.SigningKeyID == string(m.c.kid) {
				place = c.Index
			}
		}
		resolver[m.c.kid], indices[m.c.kid] = m.c.vk, place
	}
	x.serve(resolver, &crosscloud.Custody{Threshold: next.Custody.Threshold, Custodians: indices})

	// Each custodian's keeper under the next policy, with what it inherits.
	// deafTo, when not zero, is the custodian whose chip's maker does not
	// answer the keeper's questions; blind has the keeper's store of
	// re-dealings unable to say what it keeps.
	var (
		deafTo uint32
		blind  bool
	)
	under := func(m *replacer, inherits []string) *Keeper {
		t.Helper()
		cfg := x.keeperConfigOf(m.c, x.clock)
		cfg.Machines, cfg.Redealt, cfg.Shown = x.machines, KeptShares(m.store), m.store.Lineage
		if blind {
			cfg.Redealt = unlisted{}
		}
		cfg.Shows = func() string { return "" }
		cfg.Inherited = inherits
		if deafTo != 0 {
			vs := CustodianVerifiers{}
			for i, v := range cfg.CustodianKeys.Verifiers {
				vs[i] = v
			}
			vs[deafTo] = unreachable{}
			cfg.CustodianKeys.Verifiers = vs
		}
		k, err := NewKeeper(cfg)
		must(t, err)
		return k
	}
	tr := NewWatcher(next, x.outbox, time.Now, nil).Observe()
	if tr == nil {
		t.Fatal("no trigger under the next policy")
	}

	// What custodian two vouches for: its share of the replacement's
	// sharing, and nothing of the sentinel's, though it holds the key of
	// its envelope still.
	ex, err := New(x.configOf(two.c, func(cfg *Config) { cfg.Held = under(two, inherited[two]) }))
	must(t, err)
	v, err := ex.vouchKey(context.Background(), *tr, ids.KeyID(gen1.KeyID))
	must(t, err)
	if len(v.shares) != 1 || v.shares[0].Share == nil || keyshare.Commitments(v.shares[0].Share.Commitments).ID() != sharing {
		t.Fatalf("custodian two vouches for generation 1 with %d shares; one, of the replacement's sharing %.12s, was to be", len(v.shares), sharing)
	}
	for _, m := range v.shares {
		clear(m.Plaintext)
	}
	if _, err := openShare(x.store(two.c), mustShares(t, x.outbox, gen1), two.keeper.Index()); err != nil {
		t.Fatalf("the key of custodian two's envelope of generation 1 went: the test is of one it holds still (%v)", err)
	}

	// A word whose report no verifier here reads — what it claims, it is
	// held to (finding N9) — says nothing of the generation: nothing is
	// released, and nothing is found.
	deafTo = 1
	deaf, err := New(x.configOf(two.c, func(cfg *Config) { cfg.Held = under(two, inherited[two]) }))
	must(t, err)
	deafTo = 0
	if _, err := deaf.vouchKey(context.Background(), *tr, ids.KeyID(gen1.KeyID)); err == nil || !errors.Is(err, tee.ErrUnreachable) || finding(err) ||
		!strings.Contains(err.Error(), "could not be held to custodian 1's chip") {
		t.Fatalf("a word whose chip's maker did not answer: %v (found: %v)", err, finding(err))
	}

	// Given nothing it inherits, it holds nothing the replacement made, and
	// refuses the generation: the record deals place three to another
	// machine than the next policy names there.
	bare, err := New(x.configOf(two.c, func(cfg *Config) { cfg.Held = under(two, nil) }))
	must(t, err)
	if _, err := bare.vouchKey(context.Background(), *tr, ids.KeyID(gen1.KeyID)); err == nil || !finding(err) ||
		!strings.Contains(err.Error(), "share 3 is dealt to "+gen1.Custody.Custodians[2].Custodian+", under policy serial "+fmt.Sprint(gen1.Custody.PolicySerial)+"; this policy names "+next.Custody.Custodians[2].SigningKeyID+" in that place") {
		t.Fatalf("generation 1 under the next policy, to a custodian given nothing it inherits: %v", err)
	}

	// A record whose dealing holds to another machine in place three: of the
	// policy in force, or dealt to the set the replacement left. Refused,
	// though custodian two holds what the replacement made.
	doc := mustShares(t, x.outbox, gen1)
	for what, edit := range map[string]func(*sentinel.Custody){
		"of the policy in force":                func(c *sentinel.Custody) { c.PolicySerial = next.Serial },
		"dealt to the set the replacement left": func(c *sentinel.Custody) { c.InForce = r1.ID() },
	} {
		rec := gen1
		c := *gen1.Custody
		edit(&c)
		rec.Custody = &c
		if out, err := ex.shares(rec, doc); err == nil || !errors.As(err, new(found)) || !strings.Contains(err.Error(), "share 3 is encapsulated") {
			for _, m := range out {
				clear(m.Plaintext)
			}
			t.Fatalf("a record %s whose dealing holds to another machine in place 3: %d shares, %v", what, len(out), err)
		}
	}
	// A record of the policy before is held to the next policy's set in
	// every place where it names the machine the next policy names there:
	// one whose dealing does not hold there is refused, as it always was,
	// though custodian two holds what the replacement made — so with the
	// share of custodian one's place to a key that is none of custodian
	// one's, with a threshold the next policy does not have, and with
	// another share standing in the place where the next policy names
	// another machine: held to no machine there, the share stands in its
	// place all the same.
	for what, c := range map[string]struct {
		edit func(*sentinel.Custody)
		says string
	}{
		"the share of custodian one's place to another key": {func(c *sentinel.Custody) {
			c.Custodians = slices.Clone(c.Custodians)
			c.Custodians[0].EscrowKey = "another key"
		}, "share 1 is encapsulated to the key another key"},
		"another threshold": {func(c *sentinel.Custody) { c.Threshold = 3 }, "dealt 3 of 3; the policy's custody is 2 of 3"},
		"another share standing in the place where the next policy names another machine": {func(c *sentinel.Custody) {
			c.Custodians = slices.Clone(c.Custodians)
			c.Custodians[2].Index = 4
		}, "share 4 stands in the place of the policy's custodian 3"},
	} {
		rec := gen1
		cu := *gen1.Custody
		c.edit(&cu)
		rec.Custody = &cu
		if out, err := ex.shares(rec, doc); err == nil || !errors.As(err, new(found)) || !strings.Contains(err.Error(), c.says) {
			for _, m := range out {
				clear(m.Plaintext)
			}
			t.Fatalf("a record of the policy before, %s: %d shares, %v", what, len(out), err)
		}
	}
	// With a store of re-dealings that cannot say what it keeps, a record of
	// the policy in force that holds to another machine in a place is
	// refused at once, as it always was: a finding, the store not read. The
	// generation of the policy before, which only what a re-dealing made
	// could release, gets no word.
	blind = true
	unread, err := New(x.configOf(two.c, func(cfg *Config) { cfg.Held = under(two, inherited[two]) }))
	must(t, err)
	blind = false
	rec := gen1
	c := *gen1.Custody
	c.PolicySerial = next.Serial
	rec.Custody = &c
	if out, err := unread.shares(rec, doc); err == nil || !errors.As(err, new(found)) || !strings.Contains(err.Error(), "share 3 is encapsulated") {
		for _, m := range out {
			clear(m.Plaintext)
		}
		t.Fatalf("a record of the policy in force that holds to another machine in place 3, to a custodian whose store of re-dealings cannot say what it keeps: %d shares, %v", len(out), err)
	}
	if out, err := unread.shares(gen1, doc); err == nil || errors.As(err, new(found)) || !strings.Contains(err.Error(), "the store is not read") {
		for _, m := range out {
			clear(m.Plaintext)
		}
		t.Fatalf("generation 1, to a custodian whose store of re-dealings cannot say what it keeps: %d shares, %v", len(out), err)
	}

	reports, errs := make([]Report, 2), make([]error, 2)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	for n, m := range []*replacer{two, in1} {
		ex, err := New(x.configOf(m.c, func(cfg *Config) { cfg.Held = under(m, inherited[m]) }))
		must(t, err)
		wg.Add(1)
		go func() {
			defer wg.Done()
			reports[n], errs[n] = ex.Run(ctx)
		}()
	}
	wg.Wait()
	x.restoredBy(reports, errs, gen1, sharing, two, in1)
	if got := x.restored(gen1.KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
}

// mustShares is the shares document of a generation in the outbox, held to
// its record.
func mustShares(t *testing.T, outbox string, rec sentinel.SealRecord) escrow.Shares {
	t.Helper()
	doc, err := sentinel.CheckShares(outbox, rec)
	must(t, err)
	return doc
}
