// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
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
