// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// fakeHeld is what a test says a custodian holds between failovers.
type fakeHeld struct {
	readOn  error
	sets    map[string]heldSet // by the re-dealing that left each; "" the policy's
	inForce []Custodian        // the set in force for the machine now
	// inForceVerifiers verify the TEEs of the machines of inForce.
	inForceVerifiers CustodianVerifiers
	made             []keyshare.Share
	of               []keyshare.Commitments
	shut             error // why a share it holds by a re-dealing did not open
	redealt          error
	// read is how often the log was read on, and given how many events the
	// last time; unread says a set or a share was asked for before it was.
	read, given int
	unread      bool
}

type heldSet struct {
	custodians []Custodian
	verifiers  CustodianVerifiers
}

func (f *fakeHeld) ReadOn(events []audit_event.AuditEvent) error {
	f.read, f.given = f.read+1, len(events)
	return f.readOn
}

func (f *fakeHeld) SetIn(by string) ([]Custodian, CustodianVerifiers, bool) {
	f.unread = f.unread || f.read == 0
	s, ok := f.sets[by]
	return s.custodians, s.verifiers, ok
}

func (f *fakeHeld) InForce() ([]Custodian, CustodianVerifiers) {
	f.unread = f.unread || f.read == 0
	return f.inForce, f.inForceVerifiers
}

func (f *fakeHeld) Redealt(string) (Made, error) {
	f.unread = f.unread || f.read == 0
	return Made{Shares: f.made, Of: f.of, Unopened: f.shut}, f.redealt
}

// What a custodian releases of a generation under a policy that names a
// reserve: every share of it it holds — the sentinel's, in its own place in
// the set the record names, and what re-dealings made it —, held to the set
// the record names as its log says now. A machine of the reserve releases
// in the place it took. A record dealt to a set it does not know it holds
// in its own place in the set in force for it (finding N7): its place its
// own, it releases what was dealt it there, and its place another's, it
// refuses. A log it could not read on, shares it could not list, and a set
// in force for it that has another machine in its place are no word on the
// generation; holding none of it is one; and an envelope whose key went as
// a re-dealing's shares came in force is no fault.
func TestCustodians_WhatACustodianReleasesOfAGenerationAfterAReDealing(t *testing.T) {
	q := newQuorum(t)
	q.withReserve(1)
	chain := q.compromised()
	tr := NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	if tr == nil || tr.reportedLast().Generation != 1 {
		t.Fatalf("trigger %+v", tr)
	}
	rec, kid := chain[1], ids.KeyID(chain[1].KeyID)
	ctx := context.Background()
	silent := &fakeStandby{files: map[string][]byte{}}
	policy := heldSet{q.pol.Custody.Custodians, q.verifiers}
	spare := q.reserve[0]

	// The generation's key, from two of the sentinel's shares, and sharings
	// of it a re-dealing would make: each of three shares, at the places.
	doc, err := sentinel.CheckShares(q.outbox, rec)
	must(t, err)
	a, err := openShare(q.store(q.custodians[0]), doc, 1)
	must(t, err)
	b, err := openShare(q.store(q.custodians[1]), doc, 2)
	must(t, err)
	key, err := keyshare.Combine([]keyshare.Share{a, b}, rec.Custody.Commitments)
	must(t, err)
	anew := func() ([]keyshare.Share, keyshare.Commitments) {
		shares, cm, err := keyshare.Split(key, 2, 3, rand.Reader)
		must(t, err)
		return shares, cm
	}
	re, cm := anew()

	ex := func(c *custodian, held *fakeHeld, place uint32) *Executor {
		t.Helper()
		e, err := New(q.configOf(c, func(cfg *Config) { cfg.Standby, cfg.Held, cfg.Lineage, cfg.Place = silent, held, noRedealing, place }))
		must(t, err)
		return e
	}
	sharings := func(v vouched) []string {
		var out []string
		for _, m := range v.shares {
			out = append(out, keyshare.Commitments(m.Share.Commitments).ID())
		}
		return out
	}
	faults := func(c *custodian) int { return kindsOf(c)[audit_event.KindCustodyFault] }

	// A custodian of the policy in its place: the sentinel's share and the
	// re-dealing's, the older first, each at its place — what its log says
	// once it has read it on, as far as it went when the custodian asked.
	held := &fakeHeld{sets: map[string]heldSet{"": policy}, made: re[:1], of: []keyshare.Commitments{cm}}
	v, err := ex(q.custodians[0], held, 0).vouchKey(ctx, *tr, kid)
	must(t, err)
	if !slices.Equal(sharings(v), []string{rec.Custody.Commitments.ID(), cm.ID()}) || v.shares[0].Share.Index != 1 || v.shares[1].Share.Index != 1 || v.keyID != kid {
		t.Fatalf("the shares of custodian one: %v", sharings(v))
	}
	if held.read != 1 || held.unread || held.given != len(q.custodians[0].audit.Events()) {
		t.Fatalf("the log was read on %d time(s), %d events given, asked before: %v", held.read, held.given, held.unread)
	}

	// A machine of the reserve, in the place of custodian three: the record
	// deals that place to custodian three, and it holds what the re-dealing
	// made it.
	v, err = ex(spare, &fakeHeld{sets: map[string]heldSet{"": policy}, made: re[2:], of: []keyshare.Commitments{cm}}, 3).vouchKey(ctx, *tr, kid)
	must(t, err)
	if !slices.Equal(sharings(v), []string{cm.ID()}) || v.shares[0].Share.Index != 3 || faults(spare) != 0 {
		t.Fatalf("the shares of the machine in place three: %v, %d faults", sharings(v), faults(spare))
	}
	// Holding nothing of it, it says so: its word on the generation.
	if _, err := ex(spare, &fakeHeld{sets: map[string]heldSet{"": policy}}, 3).vouchKey(ctx, *tr, kid); !finding(err) ||
		!strings.Contains(err.Error(), "this custodian holds no share of generation 1: the record deals place 3 to \"custodian-3\", and no re-dealing has made it a share") {
		t.Errorf("a machine that holds none of the generation: %v", err)
	}

	// No more than a destination takes from one custodian: the newest.
	many, newest := []keyshare.Share{}, []keyshare.Commitments{}
	for range 4 {
		shares, cm := anew()
		many, newest = append(many, shares[0]), append(newest, cm)
	}
	v, err = ex(q.custodians[0], &fakeHeld{sets: map[string]heldSet{"": policy}, made: many, of: newest}, 0).vouchKey(ctx, *tr, kid)
	must(t, err)
	want := []string{newest[0].ID(), newest[1].ID(), newest[2].ID(), newest[3].ID()}
	if !slices.Equal(sharings(v), want) {
		t.Fatalf("five sharings held: %v released", sharings(v))
	}

	// A share it holds by a re-dealing that does not open now is no word:
	// the others go, and with none the custodian comes again.
	shut := errors.New("the chip would not unseal it")
	v, err = ex(q.custodians[0], &fakeHeld{sets: map[string]heldSet{"": policy}, made: re[:1], of: []keyshare.Commitments{cm}, shut: shut}, 0).vouchKey(ctx, *tr, kid)
	must(t, err)
	if !slices.Equal(sharings(v), []string{rec.Custody.Commitments.ID(), cm.ID()}) {
		t.Fatalf("with one share that does not open: %v released", sharings(v))
	}
	if _, err := ex(spare, &fakeHeld{sets: map[string]heldSet{"": policy}, shut: shut}, 3).vouchKey(ctx, *tr, kid); err == nil || finding(err) || !strings.Contains(err.Error(), "the chip would not unseal it") {
		t.Errorf("a machine whose one share does not open: %v (found: %v)", err, finding(err))
	}
	if n := faults(spare); n != 0 {
		t.Fatalf("the machine in place three recorded %d faults", n)
	}

	// A record dealt to a set the custodian does not know — the record's
	// set is the policy's, and this one knows only another — is held in its
	// own place in the set in force for it. Its place its own, it releases
	// the sentinel's share; the machine of the reserve in place one, which
	// the record deals to custodian one, refuses.
	unknown := heldSet{}
	knows := func(in heldSet) *fakeHeld {
		return &fakeHeld{sets: map[string]heldSet{"x": unknown}, inForce: in.custodians, inForceVerifiers: in.verifiers}
	}
	v, err = ex(q.custodians[0], knows(policy), 0).vouchKey(ctx, *tr, kid)
	must(t, err)
	if !slices.Equal(sharings(v), []string{rec.Custody.Commitments.ID()}) || v.shares[0].Share.Index != 1 {
		t.Fatalf("a record dealt to a set custodian one does not know, its place its own: %v released", sharings(v))
	}
	first := heldSet{custodians: slices.Clone(policy.custodians)}
	first.custodians[0] = q.pol.Custody.Reserve[0]
	first.custodians[0].Index = 1
	first.verifiers = q.machineVerifiers().In(first.custodians)
	if _, err := ex(spare, knows(first), 1).vouchKey(ctx, *tr, kid); !finding(err) || !strings.Contains(err.Error(), "which this machine does not know: share 1 is encapsulated to the key") {
		t.Errorf("a record dealt to a set the machine of the reserve does not know, its place another's: %v", err)
	}

	// What is no word on the generation: the custodian comes again.
	for name, tc := range map[string]struct {
		held *fakeHeld
		want string
	}{
		"a set in force with another machine in its place": {knows(first), "the set in force for it does not have it in its place 1"},
		"a log it could not read on":                       {&fakeHeld{readOn: errors.New("the log ends early")}, "what this custodian holds, as its log has it now: the log ends early"},
		"shares it could not list":                         {&fakeHeld{sets: map[string]heldSet{"": policy}, redealt: errors.New("the store says nothing")}, "the shares re-dealings made this custodian: the store says nothing"},
	} {
		if _, err := ex(q.custodians[0], tc.held, 0).vouchKey(ctx, *tr, kid); err == nil || finding(err) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (found: %v)", name, err, finding(err))
		}
	}
	if n := faults(q.custodians[0]); n != 0 {
		t.Fatalf("custodian one recorded %d faults", n)
	}

	// The record is held to the set the custodian's log names for it: one
	// with another machine in place three is not what the record dealt to.
	replacing := q.pol.Custody.Reserve[0]
	replacing.Index = 3
	moved := heldSet{custodians: slices.Clone(policy.custodians)}
	moved.custodians[2] = replacing
	moved.verifiers = q.machineVerifiers().In(moved.custodians)
	if _, err := ex(q.custodians[0], &fakeHeld{sets: map[string]heldSet{"": moved}}, 0).vouchKey(ctx, *tr, kid); !finding(err) || !strings.Contains(err.Error(), "share 3 is encapsulated to the key") {
		t.Errorf("a record that is not what the set it names is: %v", err)
	}

	// The key of custodian two's envelope went as a re-dealing's shares came
	// in force for it: no fault, and what it releases is what the re-dealing
	// made. With nothing re-dealt, the envelope it cannot open is a fault,
	// and its word.
	c2 := q.custodians[1]
	must(t, q.store(c2).Destroy(escrow.KeyTag(c2.escrow.PublicKey()), time.Now()))
	v, err = ex(c2, &fakeHeld{sets: map[string]heldSet{"": policy}, made: re[1:2], of: []keyshare.Commitments{cm}}, 0).vouchKey(ctx, *tr, kid)
	must(t, err)
	if !slices.Equal(sharings(v), []string{cm.ID()}) || v.shares[0].Share.Index != 2 || faults(c2) != 0 {
		t.Fatalf("custodian two's shares %v, %d faults", sharings(v), faults(c2))
	}
	if _, err := ex(c2, &fakeHeld{sets: map[string]heldSet{"": policy}, shut: shut}, 0).vouchKey(ctx, *tr, kid); err == nil || finding(err) || faults(c2) != 0 {
		t.Errorf("an envelope to a destroyed key and a share of a re-dealing that does not open: %v, %d faults", err, faults(c2))
	}
	if _, err := ex(c2, &fakeHeld{sets: map[string]heldSet{"": policy}}, 0).vouchKey(ctx, *tr, kid); !finding(err) || !strings.Contains(err.Error(), "is dealt to a key this custodian has destroyed") || faults(c2) != 1 {
		t.Errorf("an envelope to a destroyed key, nothing re-dealt: %v, %d faults", err, faults(c2))
	}
}

// noRedealing is the lineage a custodian gives whose set no re-dealing made.
func noRedealing() ([]byte, error) { return nil, nil }

// How a custodian is wired under a policy that names a reserve: with what
// it holds between failovers and the lineage it gives, and — a machine of
// the reserve — in the place it took, one of the policy's places. A
// custodian of the policy has its own place; a machine the policy names
// nowhere is neither.
func TestCustodians_TheWiringUnderAPolicyThatNamesAReserve(t *testing.T) {
	q := newQuorum(t)
	q.withReserve(1)
	held := &fakeHeld{}
	for name, tc := range map[string]struct {
		c     *custodian
		edit  func(*Config)
		want  string
		place uint32
	}{
		"a custodian with what it holds":            {q.custodians[1], func(c *Config) { c.Held, c.Lineage = held, noRedealing }, "", 2},
		"a custodian given its own place":           {q.custodians[1], func(c *Config) { c.Held, c.Lineage, c.Place = held, noRedealing, 2 }, "", 2},
		"a machine of the reserve in a place":       {q.reserve[0], func(c *Config) { c.Held, c.Lineage, c.Place = held, noRedealing, 3 }, "", 3},
		"a custodian with nothing of what it holds": {q.custodians[1], func(c *Config) { c.Lineage = noRedealing }, "names a reserve: a custodian holds a generation's record to the set it names", 0},
		"a machine of the reserve with nothing":     {q.reserve[0], func(c *Config) { c.Lineage, c.Place = noRedealing, 3 }, "names a reserve: a custodian holds a generation's record to the set it names", 0},
		"a custodian with no lineage":               {q.custodians[1], func(c *Config) { c.Held = held }, "names a reserve: a custodian shows the standby how its set in force came to be — its lineage is required", 0},
		"a machine of the reserve with no lineage":  {q.reserve[0], func(c *Config) { c.Held, c.Place = held, 3 }, "its lineage is required", 0},
		"a custodian given another place":           {q.custodians[1], func(c *Config) { c.Held, c.Lineage, c.Place = held, noRedealing, 3 }, "names custodian-2 as custodian 2, and it was given the place 3", 0},
		"a machine of the reserve in no place":      {q.reserve[0], func(c *Config) { c.Held, c.Lineage = held, noRedealing }, "names reserve-1 in its reserve: it releases in the place it takes, one of 3, and was given the place 0", 0},
		"a machine of the reserve past the places":  {q.reserve[0], func(c *Config) { c.Held, c.Lineage, c.Place = held, noRedealing, 4 }, "and was given the place 4", 0},
	} {
		e, err := New(q.configOf(tc.c, tc.edit))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want == "" && e.me.Index != tc.place:
			t.Errorf("%s: in place %d", name, e.me.Index)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v", name, err)
		}
	}
	// A machine the policy names nowhere is told so, whatever it is given.
	r := q.reserve[0]
	stranger := &custodian{kid: r.kid, signer: r.signer, vk: r.vk, chip: r.chip, audit: &memAudit{}, outbox: q.outbox, stop: r.stop, transport: r.transport}
	var err error
	stranger.escrow, err = escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	if _, err := New(q.configOf(stranger, func(c *Config) { c.Held, c.Place = held, 3 })); err == nil || !strings.Contains(err.Error(), "names 3 custodians, and this authority's escrow key") {
		t.Errorf("a machine the policy names nowhere: %v", err)
	}
}
