// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// idsOf are the IDs of re-dealings, in their order.
func idsOf(rs []statement.Redealing) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.ID()
	}
	return out
}

// What a machine takes its rounds in, and what it opens. The replacement
// of a custodian is the one by the next machine of the reserve, of the set
// in force — whichever custodian that stays works it out. A custodian
// that stays has opened a replacement once its opening is kept; one it was
// only asked a key in it has not. A machine takes its rounds in the
// re-dealings it keeps of a set it knows, the newest of each line: once a
// replacement that deals anew the set the one before made stands for it,
// the one before is done; and of two re-dealings of one set, the one that
// stands is taken, not the other.
func TestReplacing_WhatAMachineTakesItsRoundsIn(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	taking := func(m *replacer) []string {
		t.Helper()
		got, err := m.rs.Taking()
		must(t, err)
		return idsOf(got)
	}
	opened := func(m *replacer, r statement.Redealing) bool {
		t.Helper()
		got, err := m.rs.Opened(r)
		must(t, err)
		return got
	}

	// Custodian three is lost: the replacement each custodian that stays
	// comes to is the one by the first machine of the reserve.
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	for _, m := range []*replacer{one, two} {
		if next, _, err := m.rs.Next(3, "custodian-3"); err != nil || next.ID() != r1.ID() {
			t.Fatalf("the replacement %s comes to of custodian three: %v", m.c.kid, err)
		}
	}
	if _, _, err := one.rs.Next(4, "custodian-3"); err == nil {
		t.Fatal("a replacement of a place the set has not")
	}
	if _, _, err := one.rs.Next(3, "custodian-2"); err == nil || !strings.Contains(err.Error(), "place 3 of the set in force for this machine is custodian-3's, not custodian-2's") {
		t.Fatalf("a replacement of a machine in a place that is another's: %v", err)
	}
	in1 := x.wire(x.reserve[0], 3, nil)
	if len(taking(one)) != 0 || opened(one, r1) || opened(in1, r1) {
		t.Fatal("before anything is kept of the replacement, a machine takes its rounds in it, or has opened it")
	}
	// Asking whether it opened one keeps nothing of it.
	if len(taking(one)) != 0 || len(taking(in1)) != 0 {
		t.Fatal("asked whether it opened a replacement it keeps nothing of, a machine came to keep it")
	}
	// Custodian one opens it with its first round: it asks the others for a
	// key, and opens. Custodian two was asked a key in it, and has opened
	// nothing; the machine that comes in opens nothing, being no dealer.
	x.round(one, r1)
	if !opened(one, r1) || opened(two, r1) || opened(in1, r1) {
		t.Fatalf("after custodian one's first round: opened by one %v, two %v, the machine that comes in %v", opened(one, r1), opened(two, r1), opened(in1, r1))
	}
	for _, m := range []*replacer{one, two, in1} {
		if got := taking(m); !slices.Equal(got, []string{r1.ID()}) {
			t.Fatalf("%s takes its rounds in %v", m.c.kid, got)
		}
	}
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	tend(t, one.keeper, two.keeper, in1.keeper)
	// The machine that came in keeps the dealings of both custodians, and
	// opened nothing.
	if opened(in1, r1) {
		t.Fatal("the machine that came in, keeping the others' dealings, is taken to have opened the replacement")
	}
	for _, m := range []*replacer{one, two, in1} {
		must(t, m.rs.Refresh())
		if got := taking(m); !slices.Equal(got, []string{r1.ID()}) {
			t.Fatalf("%s, once the replacement stands, takes its rounds in %v: it is the newest of its line", m.c.kid, got)
		}
	}
	// The next replacement is of the set the first one left, by the second
	// machine of the reserve.
	r2, err := x.pol.Replacement(r1.To, 1, 2)
	must(t, err)
	if next, _, err := two.rs.Next(1, "custodian-1"); err != nil || next.ID() != r2.ID() {
		t.Fatalf("the replacement custodian two comes to of custodian one, after the first replacement: %v", err)
	}
	// Custodian three, held lost still by whoever has not heard the set it
	// is in, was replaced already: there is no replacement of it.
	if _, _, err := two.rs.Next(3, "custodian-3"); err == nil || !strings.Contains(err.Error(), "the machine held lost was replaced already") {
		t.Fatalf("a replacement of the machine the first replacement replaced: %v", err)
	}

	// Of another re-dealing of the policy's set — to the next machine of the
	// reserve: of one set and one rank there is none other a machine keeps
	// —, custodian two was asked a key: it keeps it, and takes no rounds in
	// it: the first replacement stands for it.
	elsewhere, err := x.pol.Replacement(x.pol.Set(), 1, 2)
	must(t, err)
	asker, err := three.rs.c.member(elsewhere, nil)
	must(t, err)
	question, err := asker.Ask(2, "", bytes.Repeat([]byte{5}, statement.NumberSize))
	must(t, err)
	_, askedErr := two.rs.Asked(question)
	// That it stands by another re-dealing is no fault of custodian two's: the
	// question is refused, and its log is told nothing.
	two.rs.c.Unserved = func(what string, err error) { t.Errorf("custodian two's log is told of %s: %v", what, err) }
	w := httptest.NewRecorder()
	two.rs.ServeOffer(w, httptest.NewRequest(http.MethodPost, OfferPath, bytes.NewReader(question)))
	if !errors.Is(askedErr, replace.ErrOtherSide) || w.Code != http.StatusForbidden {
		t.Fatalf("custodian two, asked a key in a re-dealing beside the one that stands for it: %v, and HTTP %d", askedErr, w.Code)
	}
	kept, err := two.store.Redealings()
	must(t, err)
	if !slices.ContainsFunc(kept, func(r statement.Redealing) bool { return r.ID() == elsewhere.ID() }) {
		t.Fatalf("custodian two, asked a key in another re-dealing of the policy's set by a custodian that deals in it, keeps nothing of it (%v)", askedErr)
	}
	if got := taking(two); !slices.Equal(got, []string{r1.ID()}) {
		t.Fatalf("custodian two takes its rounds in %v with another re-dealing of the set kept", got)
	}

	// Custodian one is lost, and the second machine of the reserve comes in.
	// Asked a key in the second replacement before it was shown how the set
	// it deals anew came to be, it keeps nothing of it and takes no rounds;
	// once it has asked and been shown, the next question has it keep the
	// replacement, and take its rounds in it.
	delete(x.carrier, one.named.Endpoint)
	in2 := x.wire(x.reserve[1], 1, nil)
	asker, err = two.rs.c.member(r2, nil)
	must(t, err)
	question, err = asker.Ask(1, "", bytes.Repeat([]byte{6}, statement.NumberSize))
	must(t, err)
	if _, err := in2.rs.Asked(question); !errors.Is(err, ErrNotShown) {
		t.Fatalf("the machine that comes in, asked before it was shown its set: %v", err)
	}
	if got := taking(in2); len(got) != 0 {
		t.Fatalf("not shown its set, the machine that comes in takes its rounds in %v", got)
	}
	must(t, in2.rs.Learn(context.Background(), x.carrier, nil))
	question, err = asker.Ask(1, "", bytes.Repeat([]byte{7}, statement.NumberSize))
	must(t, err)
	if _, err := in2.rs.Asked(question); err != nil {
		t.Fatalf("the machine that comes in, shown its set, asked again: %v", err)
	}
	if got := taking(in2); !slices.Equal(got, []string{r2.ID()}) {
		t.Fatalf("shown its set, the machine that comes in takes its rounds in %v", got)
	}
	// What it was shown is how the set it comes into came to be, and none of
	// its own: its word names no re-dealing until one stands for it.
	tend(t, in2.keeper)
	must(t, in2.rs.Refresh())
	tend(t, in2.keeper)
	if w := wordOf(t, in2.keeper.Word()); w.InForce != "" {
		t.Fatalf("shown how its set came to be, the machine that comes in names the set by %.12s", w.InForce)
	}
	// Once the second replacement stands, the first is done.
	x.replaced(r2, []*replacer{two, in1, in2}, gen0.KeyID)
	tend(t, two.keeper, in1.keeper, in2.keeper)
	for _, m := range []*replacer{two, in1, in2} {
		must(t, m.rs.Refresh())
		if got := taking(m); !slices.Equal(got, []string{r2.ID()}) {
			t.Fatalf("%s, once the second replacement stands, takes its rounds in %v", m.c.kid, got)
		}
	}
	if _, err := two.rs.Opened(elsewhere); err != nil {
		t.Fatalf("whether custodian two opened a re-dealing it keeps: %v", err)
	}
	// Custodian one is replaced in it: no member of it.
	if _, err := one.rs.Opened(elsewhere); err == nil {
		t.Fatal("whether a machine opened a re-dealing it is no member of")
	}
	// Under the operator's next policy, the re-dealings of this one are none
	// a machine takes its rounds in.
	x.resign(func(p *Policy) { p.Serial++ })
	c := two.rs.c
	c.Policy = x.pol
	next, err := NewReplacements(c)
	must(t, err)
	if got, err := next.Taking(); err != nil || len(got) != 0 {
		t.Fatalf("under the next policy custodian two takes its rounds in %v (%v)", idsOf(got), err)
	}
	_ = results
}
