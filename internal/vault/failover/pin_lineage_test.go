// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// The policy holds a lineage a custodian gives the sentinel as whoever is
// given one holds it (Policy.Named), and gives the sentinel the set it shows
// in force — each machine as the policy names it in its place: its signing
// key, its escrow key in the policy, its endpoint, its pinned TEE and a
// verifier for it — and the re-dealings that came to stand, in their order.
// What does not decode, what is longer than a lineage may be or holds a
// longer list than one's — which is not decoded —, a re-dealing that one
// member of its new set alone says stands, and a lineage of a machine no
// verifier is given for, give none.
func TestPolicy_TheSentinelHoldsALineageToThePolicy(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)

	// Custodian three is lost, and the first machine of the reserve takes its
	// place.
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	whole, err := two.rs.Lineage()
	must(t, err)

	custody, err := x.pol.SentinelCustody(x.machines)
	must(t, err)
	in, err := custody.SetOf(whole)
	must(t, err)
	if !slices.Equal(in.Redealings, []string{r1.ID()}) || len(in.Custodians) != 3 {
		t.Fatalf("the lineage of one replacement gives the re-dealings %v and %d custodians", in.Redealings, len(in.Custodians))
	}
	for i, m := range []Custodian{x.pol.Custody.Custodians[0], x.pol.Custody.Custodians[1], x.pol.Custody.Reserve[0]} {
		standing, err := m.EscrowKey()
		must(t, err)
		got := in.Custodians[i]
		if got.Custodian != m.SigningKeyID || !got.Standing.Equal(standing) || got.Endpoint != m.Endpoint || got.Verifier == nil || !slices.Equal(got.Measurements, m.Measurements) || got.Key.Suite != m.SigningKey().Suite {
			t.Fatalf("place %d of the set the lineage shows: %+v, want the policy's %s", i+1, got, m.SigningKeyID)
		}
	}

	var l replace.Lineage
	must(t, json.Unmarshal(whole, &l))
	half := l
	half.Steps = slices.Clone(l.Steps)
	half.Steps[0].Stands = half.Steps[0].Stands[:1]
	halfRaw, err := json.Marshal(half)
	must(t, err)
	tooMany, err := json.Marshal(replace.Lineage{Schema: replace.LineageSchema, Steps: make([]replace.Step, replace.MaxSteps+1)})
	must(t, err)
	partial := maps.Clone(x.machines)
	delete(partial, x.pol.Custody.Reserve[0].SigningKeyID)
	blind, err := x.pol.SentinelCustody(partial)
	must(t, err)
	for name, c := range map[string]struct {
		of   func([]byte) (sentinel.InForce, error)
		raw  []byte
		want string
	}{
		"what does not decode":                {custody.SetOf, []byte("junk"), "a lineage that does not decode"},
		"more than a lineage is":              {custody.SetOf, slices.Concat(whole, make([]byte, sentinel.MaxLineageBytes)), "one is at most"},
		"more re-dealings than one holds":     {custody.SetOf, tooMany, "a lineage that does not decode: replace: a list holds more than its reader takes: more than 255"},
		"a re-dealing one member says stands": {custody.SetOf, halfRaw, "1 members of the new set record that the re-dealing stands for them"},
		"a machine no verifier is given for":  {blind.SetOf, whole, x.pol.Custody.Reserve[0].SigningKeyID},
	} {
		if got, err := c.of(c.raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %+v, %v, want %q", name, got, err, c.want)
		}
	}
	_ = results
}

// A sentinel that is started again reads the lineage its own last heartbeat
// names for the set it shows (sentinel.CustodyConfig.SetTaken), and asks no
// chip's maker. Nor does it when it is given a lineage (SetOf): a lineage
// is a record, and its statements are held to their makers' signatures and
// not to their reports again (ADR 0042, "What a later reader cannot check";
// finding A4-5). With the maker of every machine's chip silent the lineage
// given is held all the same, and read again it shows the set it showed
// when it was held: each machine as the policy names it in its place, and
// the re-dealings in their order. Its
// statements are held to nothing then, so one whose acceptances and records
// are gone shows that set too: it is the sentinel's own record of the
// lineage that says it held them. What shows no set by its re-dealings —
// what does not decode, what is longer than a lineage or holds more
// re-dealings than one may, a lineage under another policy, and one of a
// machine no verifier is given for — shows none read again either.
func TestPolicy_TheSentinelReadsAgainTheLineageItHeld(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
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
	whole, err := two.rs.Lineage()
	must(t, err)

	custody, err := x.pol.SentinelCustody(x.machines)
	must(t, err)
	held, err := custody.SetOf(whole)
	must(t, err)

	// No chip's maker answers.
	down := new(atomic.Bool)
	down.Store(true)
	deaf := MachineVerifiers{}
	for id, v := range x.machines {
		deaf[id] = unanswering{Verifier: v, down: down}
	}
	silent, err := x.pol.SentinelCustody(deaf)
	must(t, err)
	given, err := silent.SetOf(whole)
	if err != nil {
		t.Fatalf("a lineage given while no chip's maker answers: %v", err)
	}
	same := func(name string, in sentinel.InForce) {
		t.Helper()
		if !slices.Equal(in.Redealings, held.Redealings) || !slices.Equal(in.Redealings, []string{r1.ID()}) || len(in.Custodians) != len(held.Custodians) {
			t.Fatalf("%s: the re-dealings %v and %d custodians; held, it shows %v and %d", name, in.Redealings, len(in.Custodians), held.Redealings, len(held.Custodians))
		}
		for i, got := range in.Custodians {
			want := held.Custodians[i]
			if got.Custodian != want.Custodian || !got.Standing.Equal(want.Standing) || got.Endpoint != want.Endpoint || got.Verifier == nil ||
				!slices.Equal(got.Measurements, want.Measurements) || got.Key.Suite != want.Key.Suite || !bytes.Equal(got.Key.Bytes, want.Key.Bytes) {
				t.Fatalf("%s: place %d is %+v; held, the lineage shows %+v", name, i+1, got, want)
			}
		}
		if in.Custodians[2].Custodian != x.pol.Custody.Reserve[0].SigningKeyID {
			t.Fatalf("%s: place 3 is %s, and not the first machine of the reserve", name, in.Custodians[2].Custodian)
		}
	}
	same("given while no chip's maker answers", given)
	taken, err := silent.SetTaken(whole)
	must(t, err)
	same("read again while no chip's maker answers", taken)

	// Its statements are held to nothing when it is read again.
	var l replace.Lineage
	must(t, json.Unmarshal(whole, &l))
	bare := replace.Lineage{Schema: l.Schema, Steps: []replace.Step{{Redealing: l.Steps[0].Redealing}}}
	bareRaw, err := json.Marshal(bare)
	must(t, err)
	if in, err := custody.SetOf(bareRaw); err == nil {
		t.Fatalf("a lineage with no acceptance and no record was held: %+v", in)
	}
	taken, err = silent.SetTaken(bareRaw)
	must(t, err)
	same("read again with no statement in it", taken)

	// What shows no set by its re-dealings.
	tooMany, err := json.Marshal(replace.Lineage{Schema: replace.LineageSchema, Steps: make([]replace.Step, replace.MaxSteps+1)})
	must(t, err)
	partial := maps.Clone(deaf)
	delete(partial, x.pol.Custody.Reserve[0].SigningKeyID)
	blind, err := x.pol.SentinelCustody(partial)
	must(t, err)
	x.resign(func(p *Policy) { p.Serial++ })
	next, err := x.pol.SentinelCustody(deaf)
	must(t, err)
	for name, c := range map[string]struct {
		of   func([]byte) (sentinel.InForce, error)
		raw  []byte
		want string
	}{
		"what does not decode":               {silent.SetTaken, []byte("junk"), "a lineage that does not decode"},
		"more than a lineage is":             {silent.SetTaken, slices.Concat(whole, make([]byte, sentinel.MaxLineageBytes)), "one is at most"},
		"more re-dealings than one holds":    {silent.SetTaken, tooMany, "a lineage that does not decode: replace: a list holds more than its reader takes: more than 255"},
		"a lineage under another policy":     {next.SetTaken, whole, "re-dealing 1 of the lineage: replace: the re-dealing is under policy serial"},
		"a machine no verifier is given for": {blind.SetTaken, whole, x.pol.Custody.Reserve[0].SigningKeyID},
	} {
		if got, err := c.of(c.raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %+v, %v, want %q", name, got, err, c.want)
		}
	}
}
