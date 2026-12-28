// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// spendsAsked is a custodian's store of re-dealings that says which it was
// asked to spend the keys of (SpendOver).
type spendsAsked struct {
	redealt
	asked []string
}

func (s *spendsAsked) SpendOver(redealing string, _ uint32, _ time.Time, _ replace.Journal) error {
	s.asked = append(s.asked, redealing)
	return nil
}

// A keeper has its store spend the keys offered in a re-dealing by the
// policy's count only once every generation of its chain dealt to the set
// that re-dealing dealt anew is past what it keeps (ADR 0042, decision 8,
// *Who comes in*): a dealer of it may come to hold such a generation late,
// and deal it there by the key offered it. Generation 0 is dealt to the
// policy's set, generation 1 to the set re-dealing R left.
func TestKeeper_TheKeysOfARedealingGoByTheCountOfTheSetItDealtAnew(t *testing.T) {
	q := newQuorum(t)
	k := q.keepers(shared_time.NewSystemClock())[0]
	store := &spendsAsked{redealt: redealt{}}
	k.cfg.Redealt = store
	k.sets = append(k.sets[:1:1], inForce{by: "r"})
	trusted := []sentinel.SealRecord{
		{Generation: 0, Custody: &sentinel.Custody{}},
		{Generation: 1, Custody: &sentinel.Custody{InForce: "r"}},
	}
	must(t, k.spendOver(trusted, 0))
	if len(store.asked) != 0 {
		t.Fatalf("asked to spend %v while generation 0 is kept", store.asked)
	}
	must(t, k.spendOver(trusted, 1))
	if !slices.Equal(store.asked, []string{"r"}) {
		t.Fatalf("asked to spend %v once generation 0 is past the count", store.asked)
	}
	// A pass asks it as well (Tend): nothing of the set before is in this
	// keeper's chain, which holds no record yet.
	store.asked = nil
	tend(t, k)
	if !slices.Equal(store.asked, []string{"r"}) {
		t.Fatalf("a pass asked to spend %v", store.asked)
	}
	// A set that was in force for no generation of its own: the re-dealing
	// that dealt it anew deals what it held — generation 0, dealt anew to
	// it by the re-dealing before —, and is over by the count once that is
	// past it.
	k.sets = append(k.sets[:1:1], inForce{by: "r"}, inForce{by: "s"})
	trusted = []sentinel.SealRecord{
		{Generation: 0, Custody: &sentinel.Custody{}},
		{Generation: 1, Custody: &sentinel.Custody{InForce: "s"}},
	}
	store.asked = nil
	must(t, k.spendOver(trusted, 0))
	if len(store.asked) != 0 {
		t.Fatalf("asked to spend %v while generation 0 is kept", store.asked)
	}
	must(t, k.spendOver(trusted, 1))
	if !slices.Equal(store.asked, []string{"r", "s"}) {
		t.Fatalf("asked to spend %v once generation 0 is past the count", store.asked)
	}
}

// A store spends the keys offered in a re-dealing only once no share it
// made there is kept (replace.Gone): the machine of the reserve that came
// in by a replacement holds a share of generation 0 there, and its keys
// stay; that share destroyed, the keys of generation 0 go with it
// (SpendGone) and those of the openings stay, and then they go too, each on
// its log first. Of a re-dealing it made no share in they go at once:
// whether one is over by the count is the keeper's to judge
// (Keeper.spendOver).
func TestKeptShares_SpendOverOnceEveryShareIsGone(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	var err error
	x.verifiers, err = x.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	x.machines, err = x.pol.MachineVerifiers(simulatedAnchor)
	must(t, err)
	x.lineages = lineagesAt(x.carrier)
	x.followingStandby()
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	tend(t, one.keeper, two.keeper, in1.keeper)
	o, err := in1.store.Of(r1)
	must(t, err)
	live := func() int {
		t.Helper()
		l, err := o.LiveOffers()
		must(t, err)
		return len(l)
	}
	offered := live()
	if offered == 0 {
		t.Fatal("the machine that came in holds no key it offered")
	}
	s := KeptShares(in1.store)
	at := time.Now()
	must(t, s.SpendOver(r1.ID(), 3, at, in1.keeper.cfg.Journal))
	if got := live(); got != offered {
		t.Fatalf("%d of %d keys stay while a share is kept", got, offered)
	}
	must(t, s.SpendGone(r1.ID(), 3, at, in1.keeper.cfg.Journal))
	if got := live(); got != offered {
		t.Fatalf("%d of %d keys stay while every share is kept", got, offered)
	}
	must(t, s.Destroy(r1.ID(), gen0.KeyID, at))
	if got := live(); got != offered {
		t.Fatalf("%d of %d keys stay as the share is destroyed: its keys go after it, outside the log", got, offered)
	}
	must(t, s.SpendGone(r1.ID(), 3, at, in1.keeper.cfg.Journal))
	left, err := o.LiveOffers()
	must(t, err)
	if len(left) == 0 || len(left) == offered || slices.ContainsFunc(left, func(l kept.LiveOffer) bool { return l.KeyID != "" }) {
		t.Fatalf("the share of generation 0 gone, the keys that stay: %+v of %d", left, offered)
	}
	must(t, s.SpendOver(r1.ID(), 3, at, in1.keeper.cfg.Journal))
	if got := live(); got != 0 {
		t.Fatalf("%d keys stay once every share is gone", got)
	}
	spent := 0
	for _, e := range in1.c.audit.Events() {
		var p replace.SpentPayload
		if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &p) == nil && p.Act == replace.ActSpent && p.Redealing == r1.ID() {
			spent++
		}
	}
	if spent != offered {
		t.Fatalf("%d destructions of %d keys on its log", spent, offered)
	}
	r2 := r1
	r2.Rank = 9
	o2, err := in1.store.Of(r2)
	must(t, err)
	if _, err := o2.Offer(1, "", kms.PolicyForThisProcess().Writes()); err != nil {
		t.Fatal(err)
	}
	must(t, s.SpendOver(r2.ID(), 3, at, in1.keeper.cfg.Journal))
	if l, err := o2.LiveOffers(); err != nil || len(l) != 0 {
		t.Fatalf("%d keys stay of a re-dealing it made no share in (%v)", len(l), err)
	}
}

// spendsGone is a custodian's store of re-dealings that says which it was
// asked to spend the keys of the generations gone of (SpendGone), and
// whether the custodian's log was open then.
type spendsGone struct {
	redealt
	open  *int
	gone  []string
	inLog bool
}

func (s *spendsGone) SpendGone(redealing string, _ uint32, _ time.Time, _ replace.Journal) error {
	s.gone = append(s.gone, redealing)
	s.inLog = s.inLog || *s.open > 0
	return nil
}

// The keys a custodian offered for a generation in a re-dealing go with its
// share of that generation there (finding A1-5, a key for each envelope;
// ADR 0042, "What it assumes"): once the policy's count destroys the share,
// the keeper has its store spend them — in the re-dealing it destroyed a
// share in, after the destruction is carried out, with its log closed:
// the store puts each on the log itself. Started again, it carries out the
// destruction on its log once more, and has them spent once more: what a
// restart fell between is finished.
func TestKeeper_TheKeysOfAGenerationGoWithItsShare(t *testing.T) {
	r := newReplacing(t)
	results := r.sentinel(context.Background())
	others := []*Keeper{r.ks[0], r.ks[1], nil}
	r.taken(3, r.ks[2])
	r.words.answer(r.endpoint(3), nil)
	var gens []sentinel.SealRecord
	for i, content := range []string{"weights v1", "weights v2", "weights v3"} {
		gens = append(gens, r.next(others, i+1, content))
		tend(t, others...)
	}
	c3 := r.custodians[2]
	for _, g := range gens {
		r.inForce(c3, 3, aRedealing, g.Generation, g.KeyID, g.Custody.Commitments.ID(), r.kept)
	}
	open := 0
	started := func() (*Keeper, *spendsGone) {
		t.Helper()
		store := &spendsGone{redealt: r.kept, open: &open}
		k := r.keeperOf(3, r.clock, store)
		journal := k.cfg.Journal
		k.cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
			open++
			defer func() { open-- }()
			return journal(act)
		}
		return k, store
	}
	k, store := started()
	tend(t, k)
	// The oldest goes; the policy keeps two.
	if r.kept.keeps(gens[0]) || !r.kept.keeps(gens[1]) || !r.kept.keeps(gens[2]) {
		t.Fatalf("shares kept: %v %v %v", r.kept.keeps(gens[0]), r.kept.keeps(gens[1]), r.kept.keeps(gens[2]))
	}
	if !slices.Equal(store.gone, []string{aRedealing}) || store.inLog {
		t.Fatalf("asked to spend the keys of the generations gone of %v, with its log open %v", store.gone, store.inLog)
	}
	// A pass that destroys nothing asks nothing.
	store.gone = nil
	tend(t, k)
	if len(store.gone) != 0 {
		t.Fatalf("a pass that destroyed nothing asked to spend %v", store.gone)
	}
	// Started again.
	k, store = started()
	tend(t, k)
	if !slices.Equal(store.gone, []string{aRedealing}) || store.inLog {
		t.Fatalf("started again: asked to spend %v, with its log open %v", store.gone, store.inLog)
	}
	_ = results
}
