// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A stop is asked for after the last wait before what it stops (ADR 0042,
// decision 10): these tests have the stop come while a step waits, for a turn
// that is under way or for the custodian's log, which one act holds at a time.

type journalOf = func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error

// stopsMeanwhile is journal, in which the stop comes while its at-th use
// waits for the log. It counts the records that are made once it stands.
func stopsMeanwhile(journal journalOf, at int, stops func(), records *int) journalOf {
	used, stands := 0, false
	return func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		if used++; used == at {
			stops()
			stands = true
		}
		return journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			return act(events, func(kind audit_event.Kind, payload []byte) error {
				if stands {
					*records++
				}
				return emit(kind, payload)
			})
		})
	}
}

// uses is journal, with its uses counted: how often the log was opened.
func uses(journal journalOf, n *int) journalOf {
	return func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		*n++
		return journal(act)
	}
}

var errUnread = errors.New("the list does not verify")

// unreadFrom is list, which cannot be read from its at-th reading on.
func unreadFrom(at int, list StopList) StopList {
	read := 0
	return func() (revocation.List, error) {
		if read++; read >= at {
			return revocation.List{}, errUnread
		}
		return list()
	}
}

// keepsUnder has a keeper to which something is due make a pass under the
// stop, and one with a list that cannot be read, whichever time it reads it in
// the pass: it destroys nothing, and does not open its log for what it may not
// do.
func keepsUnder(t *testing.T, k *Keeper, c *custodian, stop revocation.List) {
	t.Helper()
	had := len(destructions(t, c))
	journal, list, before, opened := k.cfg.Journal, k.cfg.Stop, c.stop, 0
	defer func() { k.cfg.Journal, k.cfg.Stop, c.stop = journal, list, before }()
	c.stop = stop
	tend(t, k)
	why := k.waiting
	k.cfg.Journal = uses(journal, &opened)
	tend(t, k)
	if n := len(destructions(t, c)); n != had || opened != 0 || why == "" || k.waiting != why {
		t.Fatalf("under the stop: %d destructions, the log opened %d times, waiting because %q, then %q", n-had, opened, why, k.waiting)
	}
	for at, all := 1, false; !all; at++ {
		read := 0
		k.cfg.Stop, k.nextAsk = func() (revocation.List, error) {
			if read++; read == at {
				return revocation.List{}, errUnread
			}
			return list()
		}, time.Time{}
		err := k.Tend(context.Background())
		all = read < at
		if errors.Is(err, errUnread) == all || read == 0 || len(destructions(t, c)) != had || opened != 0 || k.waiting != why {
			t.Fatalf("with a list that cannot be read the %d. time of %d: %d destructions, the log opened %d times, waiting because %q: %v",
				at, read, len(destructions(t, c))-had, opened, k.waiting, err)
		}
	}
}

// What a machine gives of a re-dealing — its offer, what its parcel holds, a
// statement of it — waits for a turn that is under way, and the stop is asked
// once it has waited, and not before: it would be given under a stop that came
// in between.
func TestReplacing_WhatWaitsForATurnAsksForTheStopAfterIt(t *testing.T) {
	t.Parallel()
	x, r, one, two, in, _ := stoppedRig(t, nil)
	member, err := one.rs.c.member(r, nil)
	must(t, err)
	question, err := member.Ask(3, "", bytes.Repeat([]byte{7}, statement.NumberSize))
	must(t, err)
	x.round(one, r)
	x.round(two, r)
	x.round(one, r)
	var dealing string
	for digest := range parcelDigests(t, one, r) {
		dealing = digest
	}
	for name, ask := range map[string]struct {
		of *replacer
		do func(rs *Replacements) ([]byte, error)
	}{
		"an offer":                {in, func(rs *Replacements) ([]byte, error) { return rs.Asked(question) }},
		"what the parcel holds":   {one, func(rs *Replacements) ([]byte, error) { return rs.Contents(r.ID()) }},
		"a statement of a parcel": {one, func(rs *Replacements) ([]byte, error) { return rs.Statement(r.ID(), dealing) }},
	} {
		rs, asked := ask.of.rs, 0
		list := rs.c.Stop
		rs.c.Stop = func() (revocation.List, error) {
			if asked++; rs.mu.TryLock() {
				rs.mu.Unlock()
				t.Errorf("%s: the stop is asked for before the turn under way is over", name)
			}
			return list()
		}
		if raw, err := ask.do(rs); err != nil || len(raw) == 0 || asked == 0 {
			t.Errorf("%s with no stop: %d bytes, asked %d times: %v", name, len(raw), asked, err)
		}
		rs.c.Stop = list
	}
}

// A turn that has begun when the stop comes puts nothing on the record and
// deals nothing: each of its steps waits for the log, and asks for the stop
// with the log open. After the stop the re-dealing goes on where it stood,
// and the new set comes to stand.
func TestReplacing_AStopWhileATurnWaitsForTheLog(t *testing.T) {
	t.Parallel()
	for at := 1; at <= 2; at++ {
		x, r, one, two, in, keyIDs := stoppedRig(t, nil)
		x.round(one, r)
		x.round(two, r)
		records, journal := 0, one.rs.c.Journal
		one.rs.c.Journal = stopsMeanwhile(journal, at, func() { one.c.stop = theStop(7) }, &records)
		if _, err := one.rs.Round(context.Background(), r, x.carrier, keyIDs, nil); !errors.Is(err, ErrStopStands) {
			t.Fatalf("the stop comes at the %d. step of the turn, and the round ends with %v", at, err)
		}
		if records != 0 {
			t.Fatalf("the stop comes at the %d. step of the turn: %d records after it", at, records)
		}
		one.rs.c.Journal, one.c.stop = journal, revocation.List{Serial: 8}
		for range 4 {
			for _, m := range []*replacer{one, two, in} {
				x.round(m, r)
			}
		}
		x.replaced(r, []*replacer{one, two, in}, keyIDs...)
	}
}

// A keeper decides what to destroy, waits for its custodian's log, and asks
// for the stop once more before each of the destructions: one that comes in
// between keeps every key that has not gone, and so does a list that cannot be
// read then. The pass after the stop decides anew — it asks the standby at
// once, whatever the pace of its questions —, and they go.
func TestKeeper_AStopWhileItWaitsForTheLogKeepsTheKeys(t *testing.T) {
	q := newQuorum(t)
	k, c1 := q.keepers(shared_time.NewSystemClock())[0], q.custodians[0]
	only := []*Keeper{k, nil, nil}
	c1.stop = theStop(2)
	tend(t, k)
	q.sentinel(context.Background())
	for i, weights := range []string{"weights v1", "weights v2", "weights v3"} {
		q.next(only, i+1, weights)
		tend(t, k)
	}
	keepsUnder(t, k, c1, theStop(2))
	c1.stop = revocation.List{Serial: 3}
	journal, records := k.cfg.Journal, 0
	k.cfg.Stop = unreadFrom(2, k.cfg.Stop) // read when the pass decides, and not with the log open
	k.nextAsk = time.Time{}
	if err := k.Tend(context.Background()); !errors.Is(err, errUnread) || len(destructions(t, c1)) != 0 {
		t.Fatalf("the list cannot be read once the log is open: %d destructions: %v", len(destructions(t, c1)), err)
	}
	k.cfg.Stop, k.cfg.AskStandbyEvery = func() (revocation.List, error) { return c1.stop, nil }, time.Hour
	k.cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		c1.stop = theStop(4)
		return stopsMeanwhile(journal, 1, func() {}, &records)(act)
	}
	tend(t, k)
	if d := destructions(t, c1); records != 0 || len(d) != 0 || k.waiting == "" {
		t.Fatalf("the stop came while the keeper waited for its log: %d records, %d destructions, waiting because %q", records, len(d), k.waiting)
	}
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0, 1, 2) {
		t.Fatalf("the custodian holds %v", heldGenerations(w))
	}

	// One that comes after the first of two keeps the second.
	k.cfg.Journal, c1.stop = journal, revocation.List{Serial: 5}
	k.cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			return act(events, func(kind audit_event.Kind, payload []byte) error {
				defer func() { c1.stop = theStop(6) }()
				return emit(kind, payload)
			})
		})
	}
	must(t, k.Tend(context.Background()))
	if d := destructions(t, c1); len(d) != 1 {
		t.Fatalf("the stop came after the first destruction: %d destructions", len(d))
	}
	k.cfg.Journal, c1.stop = journal, revocation.List{Serial: 7}
	must(t, k.Tend(context.Background()))
	if d := destructions(t, c1); len(d) != 2 || k.waiting != "" {
		t.Fatalf("after the stop: %d destructions, waiting because %q", len(d), k.waiting)
	}
}

// The key of shares that a re-dealing replaced is kept as well by a stop that
// comes while its keeper waits for the log.
func TestKeeper_AStopWhileItWaitsKeepsTheKeyOfReplacedShares(t *testing.T) {
	r := newReplacing(t)
	r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]
	tag0, before := gen0.Custody.Custodians[1].EscrowKey, len(destructions(t, c2))
	r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	k.Changed()
	journal := k.cfg.Journal
	k.cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			if len(events) == k.read { // the keeper has read its log, and comes to record
				c2.stop = theStop(4)
			}
			return act(events, emit)
		})
	}
	tend(t, k)
	if n := len(destructions(t, c2)); c2.stop.Serial != 4 || !r.keyHeld(2, tag0) || n != before {
		t.Fatalf("the stop (serial %d) came while the keeper waited for its log: the key held %v, %d destructions more", c2.stop.Serial, r.keyHeld(2, tag0), n-before)
	}
	k.cfg.Journal, c2.stop = journal, revocation.List{Serial: 5}
	tend(t, k)
	if n := len(destructions(t, c2)); r.keyHeld(2, tag0) || n != before+1 {
		t.Fatalf("after the stop: the key held %v, %d destructions more", r.keyHeld(2, tag0), n-before)
	}

	// With nothing to destroy the list is not asked for, and one that cannot
	// be read keeps no keeper from its pass.
	k.cfg.Stop = unreadFrom(1, k.cfg.Stop)
	tend(t, k)
}

// spendsOn is a custodian's store of re-dealings that has the record of a
// key's destruction put on the log it is given, and destroys the key then;
// or cannot, where it fails. What is "over" and what is "gone" apart.
type spendsOn struct {
	redealt
	spent map[string][]string
	fails map[string]error
}

func (s *spendsOn) SpendOver(redealing string, _ uint32, _ time.Time, on replace.Journal) error {
	return s.spend("over", redealing, on)
}

func (s *spendsOn) SpendGone(redealing string, _ uint32, _ time.Time, on replace.Journal) error {
	return s.spend("gone", redealing, on)
}

func (s *spendsOn) spend(what, redealing string, on replace.Journal) error {
	if err := s.fails[what]; err != nil {
		return err
	}
	err := on(func(_ []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		return emit(audit_event.KindKeySharesRedealt, []byte(`{"act":"spent"}`))
	})
	if err != nil {
		return fmt.Errorf("the keys of %s: %w", redealing, err)
	}
	s.spent[what] = append(s.spent[what], redealing)
	return nil
}

// The keys a custodian offered in a re-dealing that is over, or for shares
// that are gone, stay as any other key does while the operator's stop stands,
// with a fleet and without one: where it stands already — and then the log is
// not opened —, where it comes while the keeper waits for the log, and where
// its list cannot be read, then or before. They go at a pass after it. A key
// whose destruction the log does not take stays too. What the store could not
// do is not taken for done, and ends the pass.
func TestKeeper_TheKeysOfARedealingStayUnderTheStop(t *testing.T) {
	q := newQuorum(t)
	k, c := q.keepers(shared_time.NewSystemClock())[0], q.custodians[0]
	store := &spendsOn{redealt{}, map[string][]string{}, map[string]error{}}
	k.cfg.Redealt = store
	k.sets = append(k.sets[:1:1], inForce{by: "over"})
	journal, list := k.cfg.Journal, k.cfg.Stop
	trusted := []sentinel.SealRecord{{Generation: 1, Custody: &sentinel.Custody{InForce: "over"}}}
	k.spendIn["gone"] = true
	spend := map[string]func() error{"gone": func() error { return k.spendGone(trusted) }, "over": func() error { return k.spendOver(trusted, 1) }}
	opened := 0
	k.cfg.Journal = uses(journal, &opened)
	// kept has both asked for, and holds what they say to want and the log to
	// have been opened by each so often.
	kept := func(where string, want error, opens int, before func()) {
		t.Helper()
		for what, do := range spend {
			opened = 0
			before()
			if err := do(); !errors.Is(err, want) || opened != opens || len(store.spent) != 0 || !k.spendIn["gone"] {
				t.Fatalf("%s: what is %s: spent %v, still to go %v, the log opened %d times: %v", where, what, store.spent, k.spendIn, opened, err)
			}
		}
		k.cfg.Stop, c.stop = list, revocation.List{Serial: c.stop.Serial + 1}
	}
	kept("under the stop", nil, 0, func() { c.stop = theStop(2) })
	kept("with a list that cannot be read", errUnread, 0, func() { k.cfg.Stop = unreadFrom(1, list) })
	kept("with a list that cannot be read once the log is open", errUnread, 1, func() { k.cfg.Stop = unreadFrom(2, list) })
	full := errors.New("the disk is full")
	store.fails = map[string]error{"over": full, "gone": full}
	kept("with a store that fails", full, 0, func() {})
	store.fails = nil
	k.cfg.Journal = uses(func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return journal(func(events []audit_event.AuditEvent, _ func(audit_event.Kind, []byte) error) error {
			return act(events, func(audit_event.Kind, []byte) error { return full })
		})
	}, &opened)
	kept("with a log that takes no record", full, 1, func() {})
	k.cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		c.stop = theStop(4)
		return uses(journal, &opened)(act)
	}
	kept("where the stop comes while the keeper waits for the log", nil, 1, func() { c.stop = revocation.List{Serial: 3} })
	k.cfg.Journal = journal

	// Under a fleet the list may revoke what the turn's primary attests. A
	// keeper that trusts no record of that one cannot tell, and keeps them,
	// whatever else the list says and whether or not it can be read.
	k.turn = &sentinel.RingChain{Turn: 3}
	k.cfg.Stop = unreadFrom(1, list)
	for _, stop := range []revocation.List{{Serial: 5}, theStop(6)} {
		c.stop = stop
		if err := k.spendGone(nil); err != nil || len(store.spent) != 0 || !k.spendIn["gone"] {
			t.Fatalf("with a fleet, and no record of its primary: spent %v, still to go %v: %v", store.spent, k.spendIn, err)
		}
		k.cfg.Stop = list
	}
	if why, err := k.destroysUnder(nil, nil)(); err != nil || !strings.Contains(why, "trusts no record of fleet server 0 in turn 3") {
		t.Errorf("it says why: %q, %v", why, err)
	}
	k.turn, c.stop = nil, revocation.List{Serial: 7}

	// What it says of either comes out of the pass.
	for _, what := range []string{"gone", "over"} {
		store.fails = map[string]error{what: full}
		if err := k.Tend(context.Background()); !errors.Is(err, full) {
			t.Errorf("a pass in which the store fails at what is %s: %v", what, err)
		}
		store.spent, k.spendIn["gone"] = map[string][]string{}, true
	}
	store.fails = nil
	for _, do := range spend {
		must(t, do())
	}
	if !reflect.DeepEqual(store.spent, map[string][]string{"over": {"over"}, "gone": {"gone"}}) || len(k.spendIn) != 0 {
		t.Fatalf("after the stop: spent %v, still to go %v", store.spent, k.spendIn)
	}
}
