// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// keptKindAcceptance is the kind of an acceptance in a parcel.
const keptKindAcceptance = kept.Acceptance

// What a replacement had not finished when the operator signed the next
// policy, the next policy finishes (ADR 0042, decision 8, under the
// operator's next policy).

// unfinished is a rig in which custodian three is lost after the sentinel
// dealt generations 0 and 1, and the first machine of the reserve replaces
// it, by rounds of the three as drive has them go, which stops them where
// the test wants them. It returns the three — one, two and the machine that
// came in —, the replacement, the generations, the keys the old shares
// gave, and the share of the custodian that was lost of each.
func unfinished(t *testing.T, drive func(x *replacingRig, one, two, in *replacer, r statement.Redealing, keyIDs []string)) (*replacingRig, []*replacer, statement.Redealing, []sentinel.SealRecord, map[string][]byte, map[string]keyshare.Share) {
	t.Helper()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	gens := []sentinel.SealRecord{x.next(ks, 1, "weights v1")}
	tend(t, ks...)
	gens = append(gens, x.next(ks, 2, "weights v2"))
	tend(t, ks...)
	keys, lost := map[string][]byte{}, map[string]keyshare.Share{}
	for _, g := range gens {
		a, cm, err := one.keeper.Share(g.KeyID)
		must(t, err)
		b, _, err := two.keeper.Share(g.KeyID)
		must(t, err)
		keys[g.KeyID], err = keyshare.Combine([]keyshare.Share{a, b}, cm)
		must(t, err)
		lost[g.KeyID], _, err = three.keeper.Share(g.KeyID)
		must(t, err)
	}
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	drive(x, one, two, in, r, []string{gens[0].KeyID, gens[1].KeyID})
	return x, []*replacer{one, two, in}, r, gens, keys, lost
}

// standsForTheNewcomer has the replacement stand for the machine that came
// in alone, its generations in force for it: the custodians that stay
// deal, and accept, before it takes a round, so that its acceptances are
// the last the three make — it is the first to have every member's.
func standsForTheNewcomer(t *testing.T) func(x *replacingRig, one, two, in *replacer, r statement.Redealing, keyIDs []string) {
	return func(x *replacingRig, one, two, in *replacer, r statement.Redealing, keyIDs []string) {
		t.Helper()
		x.round(one, r)
		x.round(two, r)
		for rounds := 0; rounds < 20; rounds++ {
			x.round(one, r)
			x.round(two, r)
			x.round(in, r)
			if x.stands(in, r, keyIDs...) {
				if x.stands(one, r) || x.stands(two, r) {
					t.Fatal("the replacement stands for a custodian that stayed as soon as it stands for the machine that came in")
				}
				return
			}
		}
		t.Fatal("the replacement did not stand for the machine that came in in 20 rounds")
	}
}

// withholding carries what the rig's hands carry, but of the parcel of the
// machine at one endpoint it gives none of the acceptances of the dealings
// of a generation: the replacement can stand on what it gives, and nothing
// of it come in force.
type withholding struct {
	hands
	t  *testing.T
	of string
}

func (w withholding) Contents(ctx context.Context, to Custodian, redealing string, n int) ([]byte, error) {
	raw, err := w.hands.Contents(ctx, to, redealing, n)
	if err != nil || to.Endpoint != w.of {
		return raw, err
	}
	var c replace.Contents
	must(w.t, json.Unmarshal(raw, &c))
	kept := c.Items[:0]
	for _, it := range c.Items {
		if it.Kind == keptKindAcceptance {
			given, err := w.hands.Statement(ctx, to, redealing, it.Digest, it.Bytes)
			must(w.t, err)
			var a struct {
				Generations []json.RawMessage `json:"generations"`
			}
			must(w.t, json.Unmarshal(given, &a))
			if len(a.Generations) > 0 {
				continue
			}
		}
		kept = append(kept, it)
	}
	c.Items = kept
	out, err := json.Marshal(c)
	must(w.t, err)
	return out, nil
}

// inForceForTheNewcomer has the replacement stand for the three, its
// generations in force for the machine that came in alone: once it stands
// for that machine, each custodian that stays takes a round in which that
// machine's acceptances of the dealings do not reach it.
func inForceForTheNewcomer(t *testing.T) func(x *replacingRig, one, two, in *replacer, r statement.Redealing, keyIDs []string) {
	first := standsForTheNewcomer(t)
	return func(x *replacingRig, one, two, in *replacer, r statement.Redealing, keyIDs []string) {
		t.Helper()
		first(x, one, two, in, r, keyIDs)
		w := withholding{hands: x.carrier, t: t, of: in.named.Endpoint}
		for _, m := range []*replacer{one, two} {
			m.out = w
			x.round(m, r)
			m.out = nil
		}
		for _, m := range []*replacer{one, two} {
			if !x.stands(m, r) || x.stands(m, r, keyIDs[0]) || x.stands(m, r, keyIDs[1]) {
				t.Fatalf("%s: the replacement stands %v, generation 0 in force %v, generation 1 in force %v; want it to stand, and neither in force", m.c.kid, x.stands(m, r), x.stands(m, r, keyIDs[0]), x.stands(m, r, keyIDs[1]))
			}
		}
	}
}

// nextPolicyOf is the operator's next policy, as it signs it: the set a
// replacement left, each machine in its place, and the rest of the reserve
// in its order. The rig carries it out from here on.
func (x *replacingRig) nextPolicyOf(set []statement.Seat) Policy {
	x.t.Helper()
	p := x.pol
	p.Schema, p.Signature, p.Serial = "", nil, x.pol.Serial+1
	p.Custody = custodyLeft(x.t, x.pol, set)
	next, err := Sign(p, x.operator)
	must(x.t, err)
	machines, err := next.MachineVerifiers(simulatedAnchor)
	must(x.t, err)
	verifiers, err := next.CustodianVerifiers(simulatedAnchor)
	must(x.t, err)
	x.pol, x.verifiers, x.machines = next, verifiers, machines
	return next
}

// custodyLeft is the custody of the policy after p whose custodians are the set
// a replacement under p left: each machine in its place, and the rest of p's
// reserve in its order.
func custodyLeft(t *testing.T, p Policy, set []statement.Seat) *Custody {
	t.Helper()
	c := *p.Custody
	named := map[string]bool{}
	c.Custodians = nil
	for _, seat := range set {
		m, ok := p.machine(seat.ID)
		if !ok {
			t.Fatalf("the policy names no machine %s", seat.ID)
		}
		m.Index = seat.Place
		c.Custodians = append(c.Custodians, m)
		named[seat.ID] = true
	}
	c.Reserve = slices.DeleteFunc(slices.Clone(c.Reserve), func(m Custodian) bool { return named[m.SigningKeyID] })
	return &c
}

// startedAgain is each machine started again under the policy the rig
// carries out now, on what it keeps: its keeper given nothing that policy
// inherits, and asking that at its passes (KeeperConfig.Inherits).
func (x *replacingRig) startedAgain(was []*replacer) []*replacer {
	x.t.Helper()
	out := make([]*replacer, len(was))
	for i, m := range was {
		out[i] = x.wire(m.c, 0, m)
	}
	return out
}

// ownSetUnder holds that the set in force for each machine is the policy's
// own: its word names no re-dealing, and the lineage it gives whoever asks
// has no step — what a machine was shown when it came into a set under a
// policy before is that policy's.
func ownSetUnder(t *testing.T, members []*replacer) {
	t.Helper()
	for _, m := range members {
		if w := wordOf(t, m.keeper.Word()); w.InForce != "" {
			t.Fatalf("%s's word under the next policy names its set by the re-dealing %.12s", m.c.kid, w.InForce)
		}
		raw, err := m.rs.Lineage()
		must(t, err)
		var l replace.Lineage
		must(t, json.Unmarshal(raw, &l))
		if len(l.Steps) != 0 {
			t.Fatalf("the lineage %s gives under the next policy has %d re-dealings", m.c.kid, len(l.Steps))
		}
	}
}

// finishedUnderTheNext carries the replacement through under the next
// policy, each machine started again under it, by rounds until it stands
// for each
// with every generation in force; and holds what that leaves: of each
// custodian that stayed, the key of the envelope of its old share of
// generation 0 is destroyed, on a record under the next policy that names
// the replacement; of each generation, the new shares of any two of the
// three give the key the old shares gave, and the share of the custodian
// that was lost goes with neither of the two that stayed.
func finishedUnderTheNext(t *testing.T, x *replacingRig, was []*replacer, r statement.Redealing, gens []sentinel.SealRecord, keys map[string][]byte, lost map[string]keyshare.Share) {
	t.Helper()
	next := x.pol
	members := x.startedAgain(was)
	keyIDs := []string{gens[0].KeyID, gens[1].KeyID}
	done := false
	for rounds := 0; rounds < 20 && !done; rounds++ {
		for _, m := range members {
			x.round(m, r)
		}
		done = true
		for _, m := range members {
			done = done && x.stands(m, r, keyIDs...)
		}
	}
	if !done {
		t.Fatal("under the next policy the replacement did not stand for the three, its generations in force, in 20 rounds")
	}
	for _, m := range members {
		x.round(m, r)
		tend(t, m.keeper)
	}
	ownSetUnder(t, members)
	for i, m := range members[:2] {
		tag := gens[0].Custody.Custodians[i].EscrowKey
		d := destructions(t, m.c)
		if key, ok := x.store(m.c).Lookup(tag); !ok || key.Held() || len(d) == 0 {
			t.Fatalf("%s: the key of the envelope of its old share of generation 0 is held still: %+v", m.c.kid, d)
		}
		last := d[len(d)-1]
		if last.EscrowKey != tag || last.PolicySerial != next.Serial || len(last.Replaced) == 0 || last.Replaced[0].Redealing != r.ID() {
			t.Fatalf("%s: the key of its old share of generation 0 destroyed on another ground: %+v", m.c.kid, last)
		}
	}
	for _, g := range gens {
		shares := map[*replacer]keyshare.Share{}
		var cm keyshare.Commitments
		for _, m := range members {
			made, err := m.keeper.Redealt(g.KeyID)
			must(t, err)
			if len(made.Shares) != 1 {
				t.Fatalf("%s holds %d shares of generation %d made by the replacement", m.c.kid, len(made.Shares), g.Generation)
			}
			shares[m], cm = made.Shares[0], made.Of[0]
		}
		for _, pair := range [][2]*replacer{{members[0], members[1]}, {members[0], members[2]}, {members[1], members[2]}} {
			key, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, cm)
			if err != nil || !bytes.Equal(key, keys[g.KeyID]) {
				t.Fatalf("generation %d: the new shares of %s and %s give another key than the old shares gave (%v)", g.Generation, pair[0].c.kid, pair[1].c.kid, err)
			}
		}
		for _, m := range members[:2] {
			if _, err := keyshare.Combine([]keyshare.Share{shares[m], lost[g.KeyID]}, cm); err == nil {
				t.Fatalf("generation %d: the share of the custodian that was lost goes with the new share of %s", g.Generation, m.c.kid)
			}
		}
	}
}

// The replacement stands for the three, and the new shares of generations
// 0 and 1 are in force for the machine that came in and for neither
// custodian that stayed, when the operator signs the next policy. The two
// go on with it under the next policy, as they took part in it under the
// policy before, and it is finished.
func TestReplacing_TheNextPolicyFinishesAReplacementInForceForOneMember(t *testing.T) {
	t.Parallel()
	x, was, r, gens, keys, lost := unfinished(t, inForceForTheNewcomer(t))
	x.nextPolicyOf(r.To)
	// The two that stayed hold the words of as many members as the
	// threshold that it stands — their own, and the machine's that came in —
	// and find it inherited; the machine that came in has taken no round
	// since it stood, holds its own word alone, and comes to find it so
	// under the next policy.
	for i, m := range was {
		inherited, err := InheritedRedealings(x.pol, x.machines, m.store, string(m.c.kid), nil)
		must(t, err)
		want := []string{r.ID()}
		if i == 2 {
			want = nil
		}
		if !slices.Equal(inherited, want) {
			t.Fatalf("%s finds %v inherited by the next policy, want %v; the replacement is %.12s", m.c.kid, inherited, want, r.ID())
		}
	}
	finishedUnderTheNext(t, x, was, r, gens, keys, lost)
}

// The replacement stands for the machine that came in alone when the
// operator signs the next policy: the next policy inherits nothing of it
// yet, from any machine — as many as the threshold have not said that it
// stands. Each machine goes on with it under the next policy all the same,
// as it took part in it under the policy before: it comes to stand for the
// three, the next policy inherits it from then on, and it is finished.
func TestReplacing_TheNextPolicyFinishesAReplacementThatStandsForOneMember(t *testing.T) {
	t.Parallel()
	x, was, r, gens, keys, lost := unfinished(t, standsForTheNewcomer(t))
	x.nextPolicyOf(r.To)
	for _, m := range was {
		inherited, err := InheritedRedealings(x.pol, x.machines, m.store, string(m.c.kid), nil)
		must(t, err)
		if len(inherited) != 0 {
			t.Fatalf("%s finds %v inherited by the next policy before the replacement stands for as many as the threshold", m.c.kid, inherited)
		}
	}
	finishedUnderTheNext(t, x, was, r, gens, keys, lost)
}

// Under the next policy a machine goes on with no re-dealing of a policy
// before that it took no part in: one that names the set the next policy
// names as the set it left, and deals anew a set this machine was never
// shown, is refused, and nothing is kept of it.
func TestReplacing_UnderTheNextPolicyNoReDealingOfThePolicyBeforeIsTakenUpAnew(t *testing.T) {
	t.Parallel()
	x, was, r, _, _, _ := unfinished(t, func(x *replacingRig, one, two, in *replacer, r statement.Redealing, keyIDs []string) {
		x.replaced(r, []*replacer{one, two, in}, keyIDs...)
	})
	before := x.pol
	// A replacement under the policy before to the same machine of the
	// reserve, in the same place, of a set that never was — the second
	// machine of the reserve in place three —: it leaves the set the next
	// policy names.
	from := slices.Clone(before.Set())
	from[2].ID = string(x.reserve[1].kid)
	fake, err := before.Replacement(from, 3, 1)
	must(t, err)
	if fake.ID() == r.ID() || !slices.Equal(fake.To, r.To) {
		t.Fatalf("the re-dealing made up for the test: %+v; the replacement: %+v", fake, r)
	}
	x.nextPolicyOf(r.To)
	members := x.startedAgain(was)
	for _, m := range members {
		_, err := m.rs.Round(context.Background(), fake, x.carrier, nil, nil)
		if !errors.Is(err, ErrNoMember) || !strings.Contains(err.Error(), "this machine took no part in it under that policy") {
			t.Fatalf("%s's round under the next policy in a re-dealing of the policy before it took no part in: %v", m.c.kid, err)
		}
		if kept, err := m.rs.keeps(fake); err != nil || kept {
			t.Fatalf("%s keeps the re-dealing it refused: %v %v", m.c.kid, kept, err)
		}
	}
}

// A second replacement, the first finished, and the second not when the
// operator signs the next policy: of the set the first left, custodian one
// is lost, and the second machine of the reserve comes into its place; the
// second replacement stands for that machine alone, its generations in
// force for it, when the next policy names the set the second leaves. Under
// the next policy the two that stay go on with it, and it is finished; and
// what each kept of the first replacement goes as it goes under the policy
// both were made under: its share of each generation in the sharing the
// first made, which the second replaces, is destroyed — or the share of
// custodian one, lost and of that sharing, would open each generation with
// it.
func TestReplacing_TheNextPolicyFinishesASecondReplacementAndWhatTheFirstMadeGoes(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	gens := []sentinel.SealRecord{x.next(ks, 1, "weights v1")}
	tend(t, ks...)
	gens = append(gens, x.next(ks, 2, "weights v2"))
	tend(t, ks...)
	keyIDs := []string{gens[0].KeyID, gens[1].KeyID}
	keys := map[string][]byte{}
	for _, g := range gens {
		a, cm, err := one.keeper.Share(g.KeyID)
		must(t, err)
		b, _, err := two.keeper.Share(g.KeyID)
		must(t, err)
		keys[g.KeyID], err = keyshare.Combine([]keyshare.Share{a, b}, cm)
		must(t, err)
	}

	// Custodian three is lost, and the first machine of the reserve takes
	// its place; the first replacement is carried through.
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, keyIDs...)
	lost := map[string]keyshare.Share{}
	for _, id := range keyIDs {
		sh, _, err := one.keeper.Share(id)
		must(t, err)
		lost[id] = sh
	}

	// Custodian one is lost, and the second machine of the reserve is to
	// take its place: the custodians that stay deal and accept, and the
	// machine that comes in — shown the set when it is asked — accepts last,
	// the first of the three to have every member's.
	delete(x.carrier, one.named.Endpoint)
	r2, err := x.pol.Replacement(r1.To, 1, 2)
	must(t, err)
	in2 := x.wire(x.reserve[1], 1, nil)
	x.round(two, r2)
	x.round(in2, r2)
	for i := 0; i < 3; i++ {
		x.round(two, r2)
		x.round(in1, r2)
	}
	for rounds := 0; rounds < 5 && !x.stands(in2, r2, keyIDs...); rounds++ {
		x.round(in2, r2)
	}
	if !x.stands(in2, r2, keyIDs...) || x.stands(two, r2) || x.stands(in1, r2) {
		t.Fatalf("the second replacement: stands for the machine that came in %v (its generations in force), for custodian two %v, for the first machine of the reserve %v; want the first alone",
			x.stands(in2, r2, keyIDs...), x.stands(two, r2), x.stands(in1, r2))
	}

	// The next policy names the set the second replacement leaves; the
	// three go on with it under that policy.
	x.nextPolicyOf(r2.To)
	members := x.startedAgain([]*replacer{in2, two, in1})
	for rounds := 0; ; rounds++ {
		if rounds == 20 {
			t.Fatal("under the next policy the second replacement did not stand for the three, its generations in force, in 20 rounds")
		}
		for _, m := range members {
			x.round(m, r2)
		}
		all := true
		for _, m := range members {
			all = all && x.stands(m, r2, keyIDs...)
		}
		if all {
			break
		}
	}
	for _, m := range members {
		x.round(m, r2)
		tend(t, m.keeper)
	}
	ownSetUnder(t, members)

	// What the two that stay kept of the first replacement is destroyed:
	// each share it made there, of the sharing the second replaces.
	for _, m := range members[1:] {
		before, err := m.store.Of(r1)
		must(t, err)
		old, err := before.Shares()
		must(t, err)
		if len(old) != len(gens) {
			t.Fatalf("%s keeps the record of %d shares of the first replacement", m.c.kid, len(old))
		}
		for _, sh := range old {
			if sh.DestroyedAt.IsZero() {
				t.Fatalf("%s keeps its share of %s in the first replacement under the next policy, after the second replaced it", m.c.kid, sh.KeyID)
			}
		}
	}
	// Any two of the three new shares give each key; the share of custodian
	// one, lost, goes with neither new share of the two that stayed.
	for _, g := range gens {
		shares := map[*replacer]keyshare.Share{}
		var cm keyshare.Commitments
		for _, m := range members {
			made, err := m.keeper.Redealt(g.KeyID)
			must(t, err)
			if len(made.Shares) != 1 {
				t.Fatalf("%s holds %d shares of generation %d made by the second replacement", m.c.kid, len(made.Shares), g.Generation)
			}
			shares[m], cm = made.Shares[0], made.Of[0]
		}
		for _, pair := range [][2]*replacer{{members[0], members[1]}, {members[0], members[2]}, {members[1], members[2]}} {
			key, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, cm)
			if err != nil || !bytes.Equal(key, keys[g.KeyID]) {
				t.Fatalf("generation %d: the new shares of %s and %s give another key than the sentinel sealed (%v)", g.Generation, pair[0].c.kid, pair[1].c.kid, err)
			}
		}
		for _, m := range members[1:] {
			if _, err := keyshare.Combine([]keyshare.Share{shares[m], lost[g.KeyID]}, cm); err == nil {
				t.Fatalf("generation %d: the share of custodian one, lost, goes with the new share of %s", g.Generation, m.c.kid)
			}
		}
	}
}
