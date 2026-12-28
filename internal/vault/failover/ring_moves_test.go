// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// firstTo is a custodian's board that chooses, at the trigger, the server
// the drill names; everything after — whether the turn comes together
// elsewhere, and the asking of a share back — is the board's own.
type firstTo struct {
	first uint32
	*Board
}

func (f firstTo) Choose(context.Context) (Chosen, error) { return Chosen{Server: f.first}, nil }

// stoppedInItsMove runs custodian 1's executor of cfg, which has its move go
// to server 3, until the custodian's share is there, and stops it: the move is
// left in its middle, its decision open.
func (d *boardsDrill) stoppedInItsMove(cfg Config) (*Executor, OpenDecision) {
	d.t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ex, err := New(cfg)
	must(d.t, err)
	stopped := make(chan error, 1)
	go func() {
		_, err := ex.Run(ctx)
		stopped <- err
	}()
	d.until("custodian 1's share to be on fleet server 3", func() bool { return d.held(3) == 1 })
	stop()
	if err := <-stopped; !errors.Is(err, context.Canceled) {
		d.t.Fatalf("the run that was stopped: %v", err)
	}
	pr, err := ReadProgress(d.pol, d.custodians[0].audit.Events())
	must(d.t, err)
	return ex, *pr.Open
}

// runsToItsEnd runs an executor of cfg, and gives what it reports once it
// ends by itself.
func (d *boardsDrill) runsToItsEnd(cfg Config) Report {
	d.t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ex, err := New(cfg)
	must(d.t, err)
	var rep Report
	ended := make(chan error, 1)
	go func() {
		var err error
		rep, err = ex.Run(ctx)
		ended <- err
	}()
	select {
	case err := <-ended:
		must(d.t, err)
	case <-time.After(20 * time.Second):
		d.t.Fatal("the custodian's run does not end")
	}
	return rep
}

// held is how many shares a fleet server of the drill holds.
func (d *boardsDrill) held(server int) int {
	n := 0
	view, _ := d.sites[server-1].taking.Load().CustodyView()
	for _, k := range view.Keys {
		n += len(k.Held)
	}
	return n
}

// decidedAs is a log with its last decision changed, as if it had been
// written so.
func decidedAs(t *testing.T, events []audit_event.AuditEvent, change func(*decidedPayload)) []audit_event.AuditEvent {
	t.Helper()
	out := append([]audit_event.AuditEvent(nil), events...)
	for i := len(out) - 1; i >= 0; i-- {
		if out[i].Kind == audit_event.KindFailoverDecided {
			var d decidedPayload
			must(t, json.Unmarshal(out[i].Payload, &d))
			change(&d)
			raw, err := json.Marshal(d)
			must(t, err)
			out[i].Payload = raw
			return out
		}
	}
	t.Fatal("the log holds no decision")
	return nil
}

// kinds are the kinds of a custodian's records of a move, in their order.
func kinds(events []audit_event.AuditEvent) []audit_event.Kind {
	var out []audit_event.Kind
	for _, e := range events {
		switch e.Kind {
		case audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindFailoverNotCompleted, audit_event.KindCrossCloudRestoreCompleted:
			out = append(out, e.Kind)
		}
	}
	return out
}

// changed is a log with the record that closes a decision changed, as if
// it had been written so.
func closedAs(t *testing.T, events []audit_event.AuditEvent, change func(*notCompletedPayload)) []audit_event.AuditEvent {
	t.Helper()
	out := append([]audit_event.AuditEvent(nil), events...)
	for i, e := range out {
		if e.Kind == audit_event.KindFailoverNotCompleted {
			var c notCompletedPayload
			must(t, json.Unmarshal(e.Payload, &c))
			change(&c)
			raw, err := json.Marshal(c)
			must(t, err)
			out[i].Payload = raw
			return out
		}
	}
	t.Fatal("the log closes no decision")
	return nil
}

// A custodian whose share went to one server finds the turn coming
// together on another, lower in index, that holds another custodian's
// share. It asks the first server to give its share up; on that server's
// statement that it did the decision is closed — the statement on the
// record — and taken anew to the other server, and the move is carried out
// there. The log it leaves is one the ring is read from; the same log with
// no such statement, or with one that does not say it, is not.
func TestRing_AShareReleasedTwice(t *testing.T) {
	d := boardsAtWork(t)
	ctx := context.Background()
	c := d.custodians[0]
	// What fleet server 3 says to custodian 1 before anything is asked of
	// it: no share given up.
	d.pass(time.Second)
	before, err := d.asksAs(1).Of(ctx, 3)
	must(t, err)
	d.intruded()
	d.pass(2 * time.Second)
	// An executor of custodian 1's that carries nothing out: its move is
	// looked at by itself at the end.
	spare, err := New(d.executorConfig(1))
	must(t, err)

	// Custodian 1's share goes to server 3, and custodian 2's to server 2.
	one := d.executorConfig(1)
	one.Chooser = firstTo{3, d.boards[1]}
	d.goes.Store(2)
	type ran struct {
		i   int
		rep Report
		err error
	}
	done := make(chan ran, 2)
	for i, cfg := range map[int]Config{1: one, 2: d.executorConfig(2)} {
		ex, err := New(cfg)
		must(t, err)
		go func() {
			rep, err := ex.Run(ctx)
			done <- ran{i, rep, err}
		}()
	}
	reports := map[int]Report{}
	for range 2 {
		got := <-done
		must(t, got.err)
		if got.rep.Status != StatusRestored {
			t.Fatalf("custodian %d's move: %+v", got.i, got.rep)
		}
		reports[got.i] = got.rep
	}

	// Custodian 1's record: decided to server 3 and released; closed on
	// server 3's statement; decided anew to server 2, released, restored.
	events := c.audit.Events()
	if want := []audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindFailoverNotCompleted,
		audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted}; !reflect.DeepEqual(kinds(events), want) {
		t.Fatalf("custodian 1's records of the move: %v", kinds(events))
	}
	var first, second decidedPayload
	var closing notCompletedPayload
	for _, e := range events {
		switch {
		case e.Kind == audit_event.KindFailoverDecided && first.DecisionID == "":
			must(t, json.Unmarshal(e.Payload, &first))
		case e.Kind == audit_event.KindFailoverDecided:
			must(t, json.Unmarshal(e.Payload, &second))
		case e.Kind == audit_event.KindFailoverNotCompleted:
			must(t, json.Unmarshal(e.Payload, &closing))
		}
	}
	if first.Server != 3 || first.MovedFrom != "" || closing.DecisionID != first.DecisionID || closing.Index != 1 || closing.GaveUp == nil || closing.GaveUp.Server != 3 ||
		!strings.Contains(closing.Reason, "the move of turn 0 comes together on fleet server 2: fleet server 3 gave the share up under decision "+string(first.DecisionID)+", and the decision is taken anew") ||
		!closing.ClosedAt.Before(first.DecidedAt.Add(d.life())) {
		t.Fatalf("the first decision %+v and its closing %+v", first, closing)
	}
	if second.Server != 2 || second.MovedFrom != first.DecisionID || second.DecisionID == first.DecisionID || second.Decision != DecisionFailover ||
		second.Trigger != TriggerCompromise || second.Trigger != first.Trigger || !second.TriggerAt.Equal(first.TriggerAt) || !reflect.DeepEqual(second.EvidenceSHA256, first.EvidenceSHA256) ||
		first.PrimaryMeasurementHex == "" || second.PrimaryMeasurementHex != first.PrimaryMeasurementHex || first.ReportedLast == nil || !reflect.DeepEqual(second.ReportedLast, first.ReportedLast) ||
		first.Sentinel == "" || second.Sentinel != first.Sentinel || second.Chosen == nil || second.Chosen.Server != 2 || second.Chosen.By != ChosenHolds || !reflect.DeepEqual(second.Chosen.Servers[1].Holds, []uint32{2}) ||
		!strings.Contains(second.Reason, "custodian 1's share of the move of turn 0 goes to fleet server 2, where the turn comes together; fleet server 3 gave the share up under decision "+string(first.DecisionID)) {
		t.Fatalf("the decision taken anew: %+v, chosen %+v", second, second.Chosen)
	}
	if rep := reports[1]; rep.Decision == nil || rep.Decision.DecisionID != second.DecisionID || rep.Custody == nil || len(rep.Custody.Released) != 1 {
		t.Errorf("custodian 1's report of the move: decision %+v, custody %+v", rep.Decision, rep.Custody)
	}
	// The statement on the record is fleet server 3's to custodian 1, and
	// says the share was given up.
	d.pass(time.Second)
	said, err := d.asksAs(1).Of(ctx, 3)
	must(t, err)
	if !said.GaveUp(1, 0, first.DecisionID) || len(said.Statement.Assembling) != 0 {
		t.Errorf("fleet server 3's statement after the move: gave up %+v, holds %+v", said.Statement.GaveUp, said.Statement.Assembling)
	}

	// The ring is read from that log: the decision taken anew is the open
	// one, with its restore confirmed.
	pr, err := ReadProgress(d.pol, events)
	must(t, err)
	if pr.Open == nil || pr.Open.DecisionID != second.DecisionID || pr.Open.Server != 2 || pr.Released == nil || pr.Open.Trigger != TriggerCompromise ||
		!reflect.DeepEqual(pr.Open.EvidenceSHA256, first.EvidenceSHA256) || pr.Open.PrimaryMeasurementHex != first.PrimaryMeasurementHex || !reflect.DeepEqual(pr.Open.ReportedLast, first.ReportedLast) ||
		pr.Open.Sentinel != first.Sentinel || !reflect.DeepEqual(pr.Open.cause(), &sentinel.MoveCause{Trigger: string(TriggerCompromise), Sentinel: first.Sentinel, EvidenceSHA256: hex.EncodeToString(first.EvidenceSHA256)}) {
		t.Fatalf("the ring by custodian 1's log: open %+v, released %+v", pr.Open, pr.Released)
	}
	// The open decision is read with the trigger its record names, whatever
	// that is.
	seven := uint64(7)
	pr, err = ReadProgress(d.pol, decidedAs(t, events, func(d *decidedPayload) {
		d.Trigger, d.EvidenceSHA256, d.PrimaryMeasurementHex, d.ReportedLast = TriggerHeartbeatTimeout, []byte("another record"), "abcd", &seven
	}))
	must(t, err)
	if o := pr.Open; o == nil || o.Trigger != TriggerHeartbeatTimeout || string(o.EvidenceSHA256) != "another record" || o.PrimaryMeasurementHex != "abcd" || o.ReportedLast == nil || *o.ReportedLast != 7 {
		t.Fatalf("the open decision read from a record of another trigger: %+v", pr.Open)
	}

	// What releases by that log and what decides by it are held to the
	// same reading: the gate of the custodian's releases, and its executor.
	m := d.servers[1].chip.Measurement()
	allow, err := kms.NewAllowListPolicy("allow-v1", map[tee.Provider][][]byte{tee.ProviderSimulated: {m[:]}})
	must(t, err)
	unstated := closedAs(t, events, func(c *notCompletedPayload) { c.GaveUp = nil })
	const none = "its closing carries no statement of that server that it gave the share up"
	// By the log as it is the gate releases under the decision taken anew,
	// and the executor finds its turn's move carried out; by the log with
	// no statement neither reads a ring at all.
	const moved = "turn 0 of policy serial 7 already carried out its move (decision custodian-1-d-dec-2)"
	for want, log := range map[string][]audit_event.AuditEvent{moved: events, none: unstated} {
		gate, err := NewRingGate(allow, d.pol, func() ([]audit_event.AuditEvent, error) { return log, nil })
		must(t, err)
		verdict, err := gate.AuthorizeKeyRelease(tee.ProviderSimulated, m[:], second.DecisionID, []ids.KeyID{"a-key"})
		if (want == moved) != (err == nil && verdict.Authorized) || (want == none && (err == nil || !strings.Contains(err.Error(), none))) {
			t.Errorf("the gate of custodian 1's releases, by its log (%s): %+v, %v", want, verdict, err)
		}
		cfg := d.executorConfig(1)
		cfg.Events = func() ([]audit_event.AuditEvent, error) { return log, nil }
		ex, err := New(cfg)
		if err == nil {
			_, _, err = ex.TakeUp(ctx, func() *Trigger { return nil })
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("custodian 1's executor, by its log: %v; want %q", err, want)
		}
	}

	// The same log with another closing of the first decision.
	other, err := d.asksAs(2).GiveUp(ctx, 3, 0, first.DecisionID)
	must(t, err)
	spoiled := append([]byte(nil), closing.GaveUp.Statement...)
	spoiled[len(spoiled)/2] ^= 0x01
	for name, tc := range map[string]struct {
		change func(*notCompletedPayload)
		want   string
	}{
		"no statement":                         {func(c *notCompletedPayload) { c.GaveUp = nil }, "its closing carries no statement of that server that it gave the share up"},
		"a statement that was changed":         {func(c *notCompletedPayload) { c.GaveUp.Statement = spoiled }, "is not one of fleet server 3"},
		"what is no statement":                 {func(c *notCompletedPayload) { c.GaveUp.Statement = []byte("it gave the share up") }, "is not one of fleet server 3"},
		"a statement said to be another's":     {func(c *notCompletedPayload) { c.GaveUp.Server = 2 }, "the share was released to fleet server 3"},
		"a statement from before it was asked": {func(c *notCompletedPayload) { c.GaveUp.Statement = before.Raw }, "does not say that fleet server 3 gave up custodian 1's share of turn 0 released under it"},
		"a statement to another custodian":     {func(c *notCompletedPayload) { c.GaveUp.Statement = other.Raw }, "and not to the custodian in place 1 of the set in force"},
		"a closing of another custodian's":     {func(c *notCompletedPayload) { c.Index = 2 }, "and not to the custodian in place 2 of the set in force"},
	} {
		if pr, err := ReadProgress(d.pol, closedAs(t, events, tc.change)); err == nil || !strings.Contains(err.Error(), tc.want) ||
			!strings.Contains(err.Error(), "records decision "+string(second.DecisionID)+" of turn 0 after another of that turn") || pr.Open != nil {
			t.Errorf("%s: %+v, %v; want %q", name, pr.Open, err, tc.want)
		}
	}
	// Server 2's own statement, under its own sentinel's key, is not fleet
	// server 3's.
	d.pass(time.Second)
	fromTwo, err := d.asksAs(1).Of(ctx, 2)
	must(t, err)
	if _, err := ReadProgress(d.pol, closedAs(t, events, func(c *notCompletedPayload) { c.GaveUp.Statement = fromTwo.Raw })); err == nil || !strings.Contains(err.Error(), "is not one of fleet server 3") {
		t.Errorf("another server's statement on the closing: %v", err)
	}
	// What fleet server 3's sentinel signed otherwise is no statement that
	// it gave this share up: under another policy, as another server, or of
	// another custodian's share, another turn's, another decision's.
	const notSaid = "does not say that fleet server 3 gave up custodian 1's share of turn 0 released under it"
	for name, tc := range map[string]struct {
		change func(*sentinel.Statement)
		want   string
	}{
		"under the serial after": {func(s *sentinel.Statement) { s.PolicySerial++ }, "is under policy serial 8, and not under this policy"},
		"under another policy":   {func(s *sentinel.Statement) { s.PolicySHA256 = strings.Repeat("0", 64) }, "is under policy serial 7, and not under this policy"},
		"as fleet server 2":      {func(s *sentinel.Statement) { s.Server = 2 }, "is of fleet server 2; the share was released to fleet server 3"},
		"of another custodian's share": {func(s *sentinel.Statement) {
			s.GaveUp = []sentinel.GaveUp{{Custodian: 2, Turn: 0, DecisionID: string(first.DecisionID)}}
		}, notSaid},
		"of another turn's": {func(s *sentinel.Statement) {
			s.GaveUp = []sentinel.GaveUp{{Custodian: 1, Turn: 1, DecisionID: string(first.DecisionID)}}
		}, notSaid},
		"of another decision's": {func(s *sentinel.Statement) {
			s.GaveUp = []sentinel.GaveUp{{Custodian: 1, Turn: 0, DecisionID: string(second.DecisionID)}}
		}, notSaid},
		"to another key in custodian 1's place": {func(s *sentinel.Statement) { s.Asker.Custodian = "custodian-2" }, "and not to the custodian in place 1 of the set in force"},
		"to custodian 1's key in another place": {func(s *sentinel.Statement) { s.Asker.Index = 2 }, "and not to the custodian in place 1 of the set in force"},
	} {
		forged := said.Statement
		tc.change(&forged)
		forged.Signature, forged.Attestation = nil, nil
		forged, err = sentinel.AttestStatement(forged, d.servers[2].chip, tee.ProviderSimulated)
		must(t, err)
		forged, err = sentinel.SignStatement(forged, d.servers[2].key)
		must(t, err)
		raw, err := sentinel.EncodeStatement(forged)
		must(t, err)
		if _, err := ReadProgress(d.pol, closedAs(t, events, func(c *notCompletedPayload) { c.GaveUp.Statement = raw })); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("a statement of the server %s: %v; want %q", name, err, tc.want)
		}
	}
	// One that says the server is the primary, with words that take it
	// past MaxStatementBytes, is read too: what a statement under this
	// policy can be, whatever else it says.
	primary := said.Statement
	turn := uint64(0)
	long := bytes.Repeat([]byte("w"), 40<<10)
	primary.Role, primary.Turn, primary.Words = sentinel.RolePrimary, &turn, [][]byte{long, long}
	primary.Signature, primary.Attestation = nil, nil
	primary, err = sentinel.AttestStatement(primary, d.servers[2].chip, tee.ProviderSimulated)
	must(t, err)
	primary, err = sentinel.SignStatement(primary, d.servers[2].key)
	must(t, err)
	raw, err := sentinel.EncodeStatement(primary)
	must(t, err)
	if len(raw) <= sentinel.MaxStatementBytes {
		t.Fatalf("the statement with two words of 40 KiB is %d bytes", len(raw))
	}
	if _, err := ReadProgress(d.pol, closedAs(t, events, func(c *notCompletedPayload) { c.GaveUp.Statement = raw })); err != nil {
		t.Errorf("a closing on a statement of %d bytes: %v", len(raw), err)
	}
	// A closing that names no custodian of the policy stands on no
	// statement said to it.
	if _, err := ReadProgress(d.pol, closedAs(t, events, func(c *notCompletedPayload) { c.Index = 9 })); err == nil || !strings.Contains(err.Error(), "and not to the custodian in place 9 of the set in force") {
		t.Errorf("a closing of no custodian of the policy: %v", err)
	}
	// Nothing more for the turn until the first decision's life has run
	// out: a decision taken then needs no statement of the server, however
	// the first was closed; one taken an instant before does.
	end := first.DecidedAt.Add(d.life())
	if _, err := ReadProgress(d.pol, decidedAs(t, unstated, func(p *decidedPayload) { p.DecidedAt = end })); err != nil {
		t.Errorf("a decision taken when the life of the one before ran out: %v", err)
	}
	if _, err := ReadProgress(d.pol, decidedAs(t, unstated, func(p *decidedPayload) { p.DecidedAt = end.Add(-time.Nanosecond) })); err == nil ||
		!strings.Contains(err.Error(), "after another of that turn, and before the life of that one ran out: decision "+string(first.DecisionID)+" was closed before its life of 15m0s ran out, with a share released under it to fleet server 3, and "+none) {
		t.Errorf("a decision taken an instant before the life of the one before ran out: %v", err)
	}
	// What binds the custodian still is read from its log: the log as it
	// stood when the first decision was closed.
	var closedAt int
	for i, e := range events {
		if e.Kind == audit_event.KindFailoverNotCompleted {
			closedAt = i + 1
		}
	}
	unreleasedYet := func(log []audit_event.AuditEvent) []audit_event.AuditEvent {
		var out []audit_event.AuditEvent
		for _, e := range log {
			if e.Kind != audit_event.KindKeyReleaseAuthorized {
				out = append(out, e)
			}
		}
		return out
	}
	for name, tc := range map[string]struct {
		log   []audit_event.AuditEvent
		binds bool
	}{
		"closed on the server's statement":       {events[:closedAt], false},
		"closed on no statement":                 {unstated[:closedAt], true},
		"closed on a statement that was changed": {closedAs(t, events[:closedAt], func(c *notCompletedPayload) { c.GaveUp.Statement = spoiled }), true},
		"closed at the end of its life":          {closedAs(t, unstated[:closedAt], func(c *notCompletedPayload) { c.ClosedAt = end }), false},
		"closed with no share released under it": {unreleasedYet(unstated[:closedAt]), false},
		"not closed":                             {events[:closedAt-1], false},
		"followed by the decision taken anew":    {events, false},
	} {
		pr, err := ReadProgress(d.pol, tc.log)
		must(t, err)
		if want := (&BoundDecision{DecisionID: first.DecisionID, PolicySerial: d.pol.Serial, Server: 3, Until: end}); tc.binds != (pr.Bound != nil) || (tc.binds && !reflect.DeepEqual(pr.Bound, want)) {
			t.Errorf("a first decision %s: what binds still is %+v", name, pr.Bound)
		}
	}
	// The rule is of every turn. The same records as records of turn 1 —
	// after a move of turn 0, to fleet server 2, that is done —: fleet
	// server 3's statement, which is of a share of turn 0, is no statement
	// of a share of turn 1, and the decision binds as one closed on none.
	third := d.custodians[2]
	d.decided(third, "the-move-of-turn-0", 0, 2)
	d.restoredThere(third, "the-move-of-turn-0", sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("ab", 32)})
	d.continued(third, "the-move-of-turn-0", 0, 2, sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("ab", 32)}, sentinel.SealRecord{Generation: 5, BundleSHA256: strings.Repeat("cd", 32)})
	inTurnOne := func(log []audit_event.AuditEvent) []audit_event.AuditEvent {
		out, one := third.audit.Events(), uint64(1)
		for _, e := range log {
			switch e.Kind {
			case audit_event.KindFailoverDecided:
				var p decidedPayload
				must(t, json.Unmarshal(e.Payload, &p))
				if p.Turn = &one; p.Server == 2 {
					p.Server = 1 // fleet server 2 is the primary of turn 1
				}
				raw, err := json.Marshal(p)
				must(t, err)
				e.Payload = raw
			case audit_event.KindFailoverNotCompleted:
				var p notCompletedPayload
				must(t, json.Unmarshal(e.Payload, &p))
				p.Turn = &one
				raw, err := json.Marshal(p)
				must(t, err)
				e.Payload = raw
			}
			out = append(out, e)
		}
		return out
	}
	if _, err := ReadProgress(d.pol, inTurnOne(events)); err == nil || !strings.Contains(err.Error(), "records decision "+string(second.DecisionID)+" of turn 1 after another of that turn") ||
		!strings.Contains(err.Error(), "does not say that fleet server 3 gave up custodian 1's share of turn 1 released under it") {
		t.Errorf("the same records as records of turn 1: %v", err)
	}
	if pr, err := ReadProgress(d.pol, inTurnOne(events[:closedAt])); err != nil || pr.Ring.Turn != 1 || pr.Ring.Primary != 2 || pr.Open != nil ||
		!reflect.DeepEqual(pr.Bound, &BoundDecision{DecisionID: first.DecisionID, PolicySerial: d.pol.Serial, Server: 3, Until: end}) {
		t.Errorf("the first decision, closed, as one of turn 1: ring %+v, open %+v, bound %+v, %v", pr.Ring, pr.Open, pr.Bound, err)
	}
	// What needs no statement: a first decision that ran out its life, and
	// one no share was released under.
	if _, err := ReadProgress(d.pol, closedAs(t, events, func(c *notCompletedPayload) { c.GaveUp, c.ClosedAt = nil, first.DecidedAt.Add(d.life()) })); err != nil {
		t.Errorf("a first decision closed at the end of its life: %v", err)
	}
	var unreleased []audit_event.AuditEvent
	skipped := false
	for _, e := range closedAs(t, events, func(c *notCompletedPayload) { c.GaveUp = nil }) {
		if e.Kind == audit_event.KindKeyReleaseAuthorized && !skipped {
			skipped = true
			continue
		}
		unreleased = append(unreleased, e)
	}
	if _, err := ReadProgress(d.pol, unreleased); err != nil {
		t.Errorf("a first decision no share was released under: %v", err)
	}

	// What a run reports after a move is of the decision taken anew: what
	// it released under the decision that was closed is given up, and is
	// its release no more. (Last: the move goes on custodian 1's record.)
	rep := Report{Custody: &CustodyReport{Released: []ids.KeyID{"a-key"}}, Release: &ReleaseReport{TokenID: "of-the-first"}, Genome: &GenomeReport{}}
	open := OpenDecision{DecisionID: "the-first", DecidedAt: d.clock.Now(), TriggerAt: first.TriggerAt, Server: 3,
		Trigger: TriggerHeartbeatTimeout, Sentinel: "the-sentinel-of-the-trigger", EvidenceSHA256: []byte("a record"), PrimaryMeasurementHex: "abcd", ReportedLast: &seven}
	next, err := spare.moveOn(&rep, open, Chosen{Server: 2, Record: &ChosenRecord{Server: 2, By: ChosenHolds}}, &GaveUpStatement{Server: 3, Statement: []byte("as it came")}, ringStop{})
	must(t, err)
	if rep.Release != nil || rep.Genome != nil || len(rep.Custody.Released) != 0 || rep.Decision == nil || rep.Decision.DecisionID != next.DecisionID || rep.Decision.Decision != DecisionFailover ||
		!strings.Contains(rep.Decision.Reason, "fleet server 3 gave the share up under decision the-first") {
		t.Errorf("the report after a move: release %+v, genome %+v, custody %+v, decision %+v", rep.Release, rep.Genome, rep.Custody, rep.Decision)
	}
	want := OpenDecision{DecisionID: next.DecisionID, DecidedAt: next.DecidedAt, TriggerAt: first.TriggerAt, AuditID: next.AuditID, Server: 2,
		Trigger: TriggerHeartbeatTimeout, Sentinel: "the-sentinel-of-the-trigger", EvidenceSHA256: []byte("a record"), PrimaryMeasurementHex: "abcd", ReportedLast: &seven}
	if !reflect.DeepEqual(next, want) || next.DecisionID == "" || next.AuditID == "" || next.DecidedAt.Before(open.DecidedAt) {
		t.Errorf("the decision taken anew: %+v", next)
	}
	after := c.audit.Events()
	var closed notCompletedPayload
	var anew decidedPayload
	must(t, json.Unmarshal(after[len(after)-2].Payload, &closed))
	must(t, json.Unmarshal(after[len(after)-1].Payload, &anew))
	if closed.DecisionID != "the-first" || closed.GaveUp == nil || closed.GaveUp.Server != 3 || string(closed.GaveUp.Statement) != "as it came" || closed.Turn == nil || *closed.Turn != 0 {
		t.Errorf("the closing a move records: %+v", closed)
	}
	if anew.DecisionID != next.DecisionID || anew.MovedFrom != "the-first" || anew.Server != 2 || anew.Trigger != TriggerHeartbeatTimeout || anew.Sentinel != "the-sentinel-of-the-trigger" || string(anew.EvidenceSHA256) != "a record" ||
		anew.PrimaryMeasurementHex != "abcd" || anew.ReportedLast == nil || *anew.ReportedLast != 7 || !anew.TriggerAt.Equal(first.TriggerAt) || anew.Chosen == nil || anew.Chosen.By != ChosenHolds ||
		anew.Turn == nil || *anew.Turn != 0 || anew.StandbyEndpoint == "" || anew.StandbyEndpoint != second.StandbyEndpoint || anew.StandbyKind != second.StandbyKind || !anew.DecidedAt.Equal(next.DecidedAt) ||
		anew.OpenUntil == nil || !anew.OpenUntil.Equal(anew.DecidedAt.Add(d.pol.Custody.DecisionLife())) {
		t.Errorf("the decision a move records: %+v", anew)
	}

	// The closing is held to the machine in its place in the set in force
	// then: with another machine in place 1, the statement said to
	// custodian 1 holds for the closing no more (gaveUp).
	elsewhere := slices.Clone(d.pol.Custody.Custodians)
	elsewhere[0].SigningKeyID = "reserve-1"
	if err := d.pol.gaveUp(first, closing, elsewhere); err == nil || !strings.Contains(err.Error(), "and not to the custodian in place 1 of the set in force") {
		t.Errorf("the closing held to another machine in place 1: %v", err)
	}
	if err := d.pol.gaveUp(first, closing, d.pol.Custody.Custodians); err != nil {
		t.Errorf("the closing held to custodian 1 in place 1: %v", err)
	}
	// The log's changes of the set are read, and one the policy does not
	// hold is an error, not a set taken.
	to := d.pol.Set()
	to[0].ID = "nobody"
	stood, err := json.Marshal(replace.StoodPayload{PolicySerial: d.pol.Serial, Index: 1, From: d.pol.Set(), To: to})
	must(t, err)
	unheld := append(slices.Clone(events), audit_event.AuditEvent{EventID: "a-set-nobody-holds", Kind: audit_event.KindCustodySetChanged, Payload: stood})
	if _, err := ReadProgress(d.pol, unheld); err == nil || !strings.Contains(err.Error(), "puts in force a set policy serial") {
		t.Errorf("a change of the set the policy does not hold: %v", err)
	}
}

// Where three shares give the key, two custodians whose shares went to one
// server and a third whose share went to another, lower in index, come
// together on the lower: the two ask their shares back one after another —
// a server gives up a share whatever else it holds, so long as it
// assembled no key with it —, each moves on the server's statement, and
// the key is given where all three shares are. A custodian that moved
// looks on from where its decision is now, and no more from where it was.
func TestRing_ThreeSharesComeTogetherOnTheLowestServer(t *testing.T) {
	d := boardsOf(t, newRingOfThree(t))
	ctx := context.Background()
	d.intruded()
	d.pass(2 * time.Second)
	type ran struct {
		i   int
		rep Report
		err error
	}
	done := make(chan ran, 3)
	start := func(i int, by Chooser) {
		cfg := d.executorConfig(i)
		cfg.Chooser = by
		ex, err := New(cfg)
		must(t, err)
		go func() {
			rep, err := ex.Run(ctx)
			done <- ran{i, rep, err}
		}()
	}
	records := func(i int) []audit_event.Kind { return kinds(d.custodians[i-1].audit.Events()) }
	moved := []audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindFailoverNotCompleted,
		audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized}

	// Custodian 3's share goes to server 2, and custodian 2's to server 3.
	start(3, firstTo{2, d.boards[3]})
	d.until("custodian 3's share to be on fleet server 2", func() bool { return d.held(2) == 1 })
	var twoLooked, twoAsked atomic.Int32
	stays := make(chan struct{})
	start(2, besides{firstTo: firstTo{3, d.boards[2]}, looked: &twoLooked, asked: &twoAsked,
		// Custodian 2 does not see fleet server 2 until the drill lets it.
		elsewhere: func(ctx context.Context) (Chosen, bool, error) {
			select {
			case <-stays:
				return d.boards[2].Elsewhere(ctx, 3)
			default:
				return Chosen{}, false, nil
			}
		}})
	d.until("custodian 2's share to be on fleet server 3", func() bool { return d.held(3) == 1 })

	// Custodian 1's share goes to server 3, beside custodian 2's; it sees
	// custodian 3's on server 2, and server 3 gives its share up.
	var fromThree, fromTwo atomic.Int32
	start(1, besides{firstTo: firstTo{3, d.boards[1]}, looked: new(atomic.Int32), asked: new(atomic.Int32), from: func(from uint32) {
		if from == 3 {
			fromThree.Add(1)
		} else {
			fromTwo.Add(1)
		}
	}})
	d.until("custodian 1 to move to fleet server 2", func() bool { return reflect.DeepEqual(records(1), moved) })
	d.until("fleet server 2 to hold two shares, and fleet server 3 one", func() bool { return d.held(2) == 2 && d.held(3) == 1 })
	// It looks on from server 2, where its decision is now.
	was, now := fromThree.Load(), fromTwo.Load()
	d.until("custodian 1 to look again, and once more", func() bool { return fromTwo.Load() >= now+2 })
	if n := fromThree.Load(); n != was {
		t.Errorf("after its move custodian 1 looked %d times more from fleet server 3, where its decision is no longer", n-was)
	}
	if got := records(2); !reflect.DeepEqual(got, moved[:2]) {
		t.Fatalf("custodian 2's records before it sees fleet server 2: %v", got)
	}

	// Custodian 2 sees it too: the last share comes, and the key is given.
	close(stays)
	for range 3 {
		got := <-done
		must(t, got.err)
		if got.rep.Status != StatusRestored || got.rep.Custody == nil || got.rep.Custody.Threshold != 3 {
			t.Fatalf("custodian %d's move: %+v", got.i, got.rep)
		}
	}
	restored := append(append([]audit_event.Kind(nil), moved...), audit_event.KindCrossCloudRestoreCompleted)
	for i, want := range map[int][]audit_event.Kind{1: restored, 2: restored,
		3: {audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted}} {
		events := d.custodians[i-1].audit.Events()
		if got := kinds(events); !reflect.DeepEqual(got, want) {
			t.Errorf("custodian %d's records of the move: %v", i, got)
		}
		pr, err := ReadProgress(d.pol, events)
		if err != nil || pr.Open == nil || pr.Open.Server != 2 || pr.Released == nil {
			t.Errorf("the ring by custodian %d's log: %+v, %v", i, pr.Open, err)
		}
	}
	// Fleet server 3 holds nothing of the turn, and says to each of the two
	// what it gave up at that custodian's asking.
	d.pass(time.Second)
	for i := 1; i <= 2; i++ {
		said, err := d.asksAs(i).Of(ctx, 3)
		must(t, err)
		if len(said.Statement.GaveUp) != 1 || said.Statement.GaveUp[0].Custodian != uint32(i) || len(said.Statement.Assembling) != 0 {
			t.Errorf("fleet server 3's statement to custodian %d: gave up %+v, holds %+v", i, said.Statement.GaveUp, said.Statement.Assembling)
		}
	}
}

// A custodian that is started under the operator's next policy in the middle
// of a move of its own leaves the decision behind, and its share where it is.
// The decision binds it under the next policy as well, until its life runs
// out, and the custodian says under which policy it was.
func TestRing_ADecisionLeftUnderThePolicyBeforeBinds(t *testing.T) {
	d := boardsAtWork(t)
	c := d.custodians[0]
	d.intruded()
	d.pass(2 * time.Second)
	cfg := d.executorConfig(1)
	cfg.Chooser = firstTo{3, d.boards[1]}
	_, open := d.stoppedInItsMove(cfg)
	until := open.DecidedAt.Add(d.life())

	d.signsNext(0, 1, nil)
	cfg = d.executorConfig(1)
	cfg.Chooser = firstTo{3, d.board(1, nil)}
	rep := d.runsToItsEnd(cfg)
	want := fmt.Sprintf("custodian 1's share released under decision %s of policy serial 7 may be held by fleet server 3 until %s — that decision was left behind before its life ran out, on no statement of the server that it gave the share up —: nothing more is released for the move of turn 0 before then",
		open.DecisionID, until.UTC().Format(time.RFC3339))
	if rep.Status != StatusDeclined || rep.Decision == nil || rep.Decision.DecisionID != "" || !rep.Decision.BoundUntil.Equal(until) || !strings.Contains(rep.Decision.Reason, want) {
		t.Fatalf("at an alarm while a decision left under the policy before binds: %+v, decision %+v", rep, rep.Decision)
	}

	// When its life has run out the custodian decides under the next policy,
	// and releases.
	before := kinds(c.audit.Events())
	d.pass(d.life())
	third, err := New(cfg)
	must(t, err)
	beside(t, func(ctx context.Context) { _, _ = third.Run(ctx) })
	d.until("custodian 1 to decide again and release", func() bool {
		return reflect.DeepEqual(kinds(c.audit.Events()), append(slices.Clone(before), audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized))
	})
	if pr, err := ReadProgress(d.pol, c.audit.Events()); err != nil || pr.Open == nil || pr.Open.Server != 3 || pr.Bound != nil {
		t.Fatalf("the ring after the life ran out: open %+v, bound %+v, %v", pr.Open, pr.Bound, err)
	}
}

// A decision that was closed before its life ran out, with a share
// released under it and on no statement of its server, binds the custodian
// until that life has run out: at an alarm it declines, on its record, and
// releases nothing; when the life has run out it decides again.
func TestRing_AClosedDecisionBindsUntilItsLifeRanOut(t *testing.T) {
	d := boardsAtWork(t)
	c := d.custodians[0]
	d.intruded()
	d.pass(2 * time.Second)
	cfg := d.executorConfig(1)
	cfg.Chooser = firstTo{3, d.boards[1]}

	// Custodian 1 decides, releases to server 3, and is stopped; its
	// decision is closed as one that came to nothing, on no statement.
	ex, open := d.stoppedInItsMove(cfg)
	must(t, ex.closeDecision(open, "closed by the drill", ""))
	until := open.DecidedAt.Add(d.life())

	// At the alarm, which stands, it declines.
	rep := d.runsToItsEnd(cfg)
	const bound = "custodian 1's share released under decision custodian-1-d-dec-1 may be held by fleet server 3 until "
	if rep.Status != StatusDeclined || rep.Decision == nil || rep.Decision.Decision != DecisionDeclined || rep.Decision.DecisionID != "" || !rep.Decision.BoundUntil.Equal(until) || rep.Decision.StopSerial != 0 ||
		!strings.Contains(rep.Decision.Reason, bound+until.UTC().Format(time.RFC3339)+" — that decision was closed before its life ran out, on no statement of the server that it gave the share up —: nothing more is released for the move of turn 0 before then") {
		t.Fatalf("at an alarm while a closed decision binds: %+v, decision %+v", rep, rep.Decision)
	}
	events := c.audit.Events()
	if got, want := kinds(events), []audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindFailoverNotCompleted, audit_event.KindFailoverDecided}; !reflect.DeepEqual(got, want) {
		t.Fatalf("custodian 1's records: %v", got)
	}
	var declined decidedPayload
	must(t, json.Unmarshal(events[len(events)-1].Payload, &declined))
	if declined.Decision != DecisionDeclined || declined.Server != 0 || declined.StandbyEndpoint != "" || declined.StandbyKind != "" || declined.Turn == nil || *declined.Turn != 0 {
		t.Errorf("the record of the decision declined: %+v", declined)
	}
	pr, err := ReadProgress(d.pol, events)
	if err != nil || pr.Open != nil || pr.Bound == nil || !pr.Bound.Until.Equal(until) {
		t.Fatalf("the ring by that log: open %+v, bound %+v, %v", pr.Open, pr.Bound, err)
	}

	// When the life has run out it decides again, and releases.
	d.pass(d.life())
	third, err := New(cfg)
	must(t, err)
	beside(t, func(ctx context.Context) { _, _ = third.Run(ctx) })
	released := append(kinds(events), audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized)
	d.until("custodian 1 to decide again and release", func() bool { return reflect.DeepEqual(kinds(c.audit.Events()), released) })
	if pr, err = ReadProgress(d.pol, c.audit.Events()); err != nil || pr.Open == nil || pr.Open.Server != 3 || pr.Bound != nil {
		t.Fatalf("the ring after the life ran out: open %+v, bound %+v, %v", pr.Open, pr.Bound, err)
	}
}

// A decision taken up from the custodian's log while the custodian sees no
// alarm does not move: as its share is released only on the alarm the
// custodian sees now, so it is asked back only on it.
func TestRing_NoMoveWithoutTheAlarm(t *testing.T) {
	d := boardsAtWork(t)
	c := d.custodians[0]
	d.intruded()
	d.pass(2 * time.Second)
	released := []audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized}

	// Custodian 1 decides, releases to server 3, and is stopped.
	first, stop := context.WithCancel(context.Background())
	cfg := d.executorConfig(1)
	cfg.Chooser = firstTo{3, d.boards[1]}
	ex, err := New(cfg)
	must(t, err)
	stopped := make(chan error, 1)
	go func() {
		_, err := ex.Run(first)
		stopped <- err
	}()
	d.until("custodian 1's share to be on fleet server 3", func() bool { return d.held(3) == 1 })
	stop()
	if err := <-stopped; !errors.Is(err, context.Canceled) {
		t.Fatalf("the run that was stopped: %v", err)
	}
	// Custodian 2's share goes to server 2.
	ctx, end := context.WithCancel(context.Background())
	defer end()
	d.goes.Store(2)
	two, err := New(d.executorConfig(2))
	must(t, err)
	beside(t, func(ctx context.Context) { _, _ = two.Run(ctx) })
	d.until("custodian 2's share to be on fleet server 2", func() bool { return d.held(2) == 1 })

	// Started again, custodian 1 sees no alarm: it looks nowhere, and asks
	// nothing back.
	var looked, asked atomic.Int32
	cfg = d.executorConfig(1)
	cfg.Chooser = besides{firstTo: firstTo{3, d.boards[1]}, looked: &looked, asked: &asked}
	again, err := New(cfg)
	must(t, err)
	type took struct {
		rep Report
		ok  bool
		err error
	}
	taken := make(chan took, 1)
	go func() {
		rep, ok, err := again.TakeUp(ctx, func() *Trigger { return nil })
		taken <- took{rep, ok, err}
	}()
	time.Sleep(sentinel.StatementEvery + 300*time.Millisecond)
	if looked.Load() != 0 || asked.Load() != 0 || !reflect.DeepEqual(kinds(c.audit.Events()), released) || d.held(3) != 1 {
		t.Fatalf("with no alarm custodian 1 looked elsewhere %d times and asked its share back %d times; its records: %v", looked.Load(), asked.Load(), kinds(c.audit.Events()))
	}
	d.pass(d.life())
	if got := <-taken; got.err != nil || !got.ok || got.rep.Status != StatusNotCompleted || looked.Load() != 0 {
		t.Fatalf("the decision taken up with no alarm: %+v, %v, %v", got.rep, got.ok, got.err)
	}
}

// A server that does not answer the asking of a share back holds the
// custodian to its decision, and to nothing else: the run ends when it is
// stopped, with what its look elsewhere found meanwhile left untaken.
func TestRing_AShareAskedBackOfAServerThatDoesNotAnswer(t *testing.T) {
	d := boardsAtWork(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	d.intruded()
	d.pass(2 * time.Second)
	var looked, asked atomic.Int32
	one := d.executorConfig(1)
	one.Chooser = besides{firstTo: firstTo{3, d.boards[1]}, looked: &looked, asked: &asked,
		giveUp: func(ctx context.Context, _ uint32, _ uint64) (AskedStatement, error) {
			<-ctx.Done()
			return AskedStatement{}, ctx.Err()
		}}
	d.goes.Store(2)
	ended := make(chan error, 1)
	for i, cfg := range map[int]Config{1: one, 2: d.executorConfig(2)} {
		ex, err := New(cfg)
		must(t, err)
		beside(t, func(context.Context) {
			_, err := ex.Run(ctx)
			if i == 1 {
				ended <- err
			}
		})
	}
	// The share is asked back, and no answer comes; the look elsewhere goes
	// on beside it, and finds the turn on server 2 again and again.
	d.until("custodian 1 to ask its share back", func() bool { return asked.Load() == 1 })
	since := looked.Load()
	d.until("custodian 1 to look three times more", func() bool { return looked.Load() >= since+3 })
	if asked.Load() != 1 {
		t.Fatalf("the share was asked back %d times while the first asking had no answer", asked.Load())
	}
	stop()
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the run that was stopped: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run does not end while what its look elsewhere found is untaken")
	}
}

// besides is firstTo with what a drill puts in place of the board's own
// look elsewhere and of its asking a share back; it counts both.
type besides struct {
	firstTo
	elsewhere func(context.Context) (Chosen, bool, error)
	giveUp    func(context.Context, uint32, uint64) (AskedStatement, error)
	from      func(uint32) // told the server each look is from
	times     *looks       // told when each look begins
	looked    *atomic.Int32
	asked     *atomic.Int32
}

// looks is when each look elsewhere of a custodian began.
type looks struct {
	mu sync.Mutex
	at []time.Time
}

func (l *looks) began() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at = append(l.at, time.Now())
}

// apart is the shortest time between one look and the next.
func (l *looks) apart() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	least := time.Duration(-1)
	for i := 1; i < len(l.at); i++ {
		if d := l.at[i].Sub(l.at[i-1]); least < 0 || d < least {
			least = d
		}
	}
	return least
}

func (b besides) Elsewhere(ctx context.Context, from uint32) (Chosen, bool, error) {
	b.looked.Add(1)
	if b.times != nil {
		b.times.began()
	}
	if b.from != nil {
		b.from(from)
	}
	if b.elsewhere != nil {
		return b.elsewhere(ctx)
	}
	return b.Board.Elsewhere(ctx, from)
}

func (b besides) GiveUp(ctx context.Context, server uint32, turn uint64, decision ids.DecisionID) (AskedStatement, error) {
	b.asked.Add(1)
	if b.giveUp != nil {
		return b.giveUp(ctx, server, turn)
	}
	return b.Board.GiveUp(ctx, server, turn, decision)
}

// Without the first server's statement that it gave the share up the
// custodian decides nothing more in the turn while its decision is open,
// and releases nothing more: the share stays where it went, and the
// decision runs out its life. A server the move of the turn cannot go to
// — the primary of the turn, one that is not lower in index, one the fleet
// does not have — is no reason to ask a share back at all. What keeps the
// decision where it went is said in the custodian's log once, however
// often it is looked at.
func TestRing_AShareThatIsNotGivenUpStays(t *testing.T) {
	says := func(server uint32) func(context.Context) (Chosen, bool, error) {
		return func(context.Context) (Chosen, bool, error) { return Chosen{Server: server}, true, nil }
	}
	for name, tc := range map[string]struct {
		elsewhere func(context.Context) (Chosen, bool, error)
		giveUp    func(*Board) func(context.Context, uint32, uint64) (AskedStatement, error)
		asks      bool
		said      string
	}{
		"the server's statement does not say it gave the share up": {
			giveUp: func(b *Board) func(context.Context, uint32, uint64) (AskedStatement, error) {
				// The share of another decision than the open one is asked back:
				// the server's statement, taken once, says nothing of the open one.
				var once sync.Once
				var said AskedStatement
				var err error
				return func(ctx context.Context, server uint32, turn uint64) (AskedStatement, error) {
					once.Do(func() { said, err = b.GiveUp(ctx, server, turn, "a-decision-of-no-share") })
					return said, err
				}
			},
			asks: true,
			said: "fleet server 3 does not give up custodian 1's share of turn 0 under decision custodian-1-d-dec-1, the turn coming together on fleet server 2: nothing more is released for the turn while this decision is open",
		},
		"the server cannot be asked": {
			giveUp: func(*Board) func(context.Context, uint32, uint64) (AskedStatement, error) {
				return func(context.Context, uint32, uint64) (AskedStatement, error) {
					return AskedStatement{}, errors.New("the line to the server is down")
				}
			},
			asks: true,
			said: "fleet server 3 was asked to give up custodian 1's share of turn 0 under decision custodian-1-d-dec-1, the turn coming together on fleet server 2: the line to the server is down",
		},
		"the turn is said to come together on its primary": {
			elsewhere: says(1), said: "the move of turn 0 goes to fleet server 1, the primary of that turn",
		},
		"the turn is said to come together where the decision went": {
			elsewhere: says(3), said: "the turn is said to come together on fleet server 3, which is not lower in index than fleet server 3, where this custodian's decision went",
		},
		"the turn is said to come together on a server the fleet does not have": {
			elsewhere: says(0), said: "policy serial 7 names no fleet server of index 0",
		},
		"the board cannot say": {
			elsewhere: func(context.Context) (Chosen, bool, error) {
				return Chosen{}, false, errors.New("the board is not kept")
			},
			said: "the board is not kept",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := boardsAtWork(t)
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			c := d.custodians[0]
			d.intruded()
			d.pass(2 * time.Second)
			one := d.executorConfig(1)
			var looked, asked atomic.Int32
			times := &looks{}
			board := besides{firstTo: firstTo{3, d.boards[1]}, elsewhere: tc.elsewhere, looked: &looked, asked: &asked, times: times}
			if tc.giveUp != nil {
				board.giveUp = tc.giveUp(d.boards[1])
			}
			one.Chooser = board
			d.goes.Store(2)
			done := make(chan Report, 2)
			for _, cfg := range []Config{one, d.executorConfig(2)} {
				ex, err := New(cfg)
				must(t, err)
				go func() {
					rep, _ := ex.Run(ctx)
					done <- rep
				}()
			}
			d.until("both shares to be where they went", func() bool { return d.held(3) == 1 && d.held(2) == 1 })

			// The custodian looks, and looks again: no more often than a server
			// answers one asker; and where the board's word is one to act on, it
			// asks its share back each time.
			d.until("the custodian to see why its decision stays", func() bool { return strings.Contains(c.log.String(), tc.said) })
			d.until("the custodian to look again, and again", func() bool { return looked.Load() >= 4 && (!tc.asks || asked.Load() >= 3) })
			if !tc.asks && asked.Load() != 0 {
				t.Fatalf("a share was asked back %d times on a word no move can go by", asked.Load())
			}
			if apart := times.apart(); apart < sentinel.StatementEvery {
				t.Errorf("the custodian looked elsewhere twice within %s", apart)
			}
			if n := strings.Count(c.log.String(), tc.said); n != 1 {
				t.Errorf("why the decision stays is in the custodian's log %d times:\n%s", n, c.log.String())
			}
			if got, want := kinds(c.audit.Events()), []audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized}; !reflect.DeepEqual(got, want) {
				t.Fatalf("custodian 1's records while its share is not given up: %v", got)
			}
			if d.held(3) != 1 || d.held(2) != 1 {
				t.Fatalf("the shares after the asking: fleet server 3 holds %d, fleet server 2 holds %d", d.held(3), d.held(2))
			}

			// The decisions run out their lives, and are closed as such: with no
			// statement of a server.
			d.pass(d.life())
			for range 2 {
				if rep := <-done; rep.Status != StatusNotCompleted {
					t.Fatalf("a move with one share on each of two servers: %+v", rep)
				}
			}
			events := c.audit.Events()
			if got, want := kinds(events), []audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindFailoverNotCompleted}; !reflect.DeepEqual(got, want) {
				t.Fatalf("custodian 1's records at the end of its decision's life: %v", got)
			}
			var closing notCompletedPayload
			must(t, json.Unmarshal(events[len(events)-1].Payload, &closing))
			if closing.GaveUp != nil || !strings.Contains(closing.Reason, "no confirmed restore on fleet server 3") {
				t.Errorf("the closing of a decision that ran out its life: %+v", closing)
			}
			if _, err := ReadProgress(d.pol, events); err != nil {
				t.Errorf("the ring by that log: %v", err)
			}
		})
	}
}

// The look elsewhere is beside the carrying out of the decision, which
// waits for no server but the one it went to: a look that gets no answer
// holds up neither the release nor the confirmed restore, and ends when
// the decision is carried out.
func TestRing_TheLookElsewhereHoldsNothingUp(t *testing.T) {
	d := boardsAtWork(t)
	ctx := context.Background()
	d.intruded()
	d.pass(2 * time.Second)
	one := d.executorConfig(1)
	var looked, asked atomic.Int32
	var ended atomic.Bool
	one.Chooser = besides{firstTo: firstTo{2, d.boards[1]}, looked: &looked, asked: &asked,
		elsewhere: func(ctx context.Context) (Chosen, bool, error) {
			<-ctx.Done() // no server answers, for as long as it is waited for
			ended.Store(true)
			return Chosen{}, false, ctx.Err()
		}}
	d.goes.Store(2)
	type ran struct {
		i   int
		rep Report
		err error
	}
	done := make(chan ran, 2)
	for i, cfg := range map[int]Config{1: one, 2: d.executorConfig(2)} {
		ex, err := New(cfg)
		must(t, err)
		go func() {
			rep, err := ex.Run(ctx)
			if i == 1 && !ended.Load() {
				err = errors.Join(err, errors.New("the run ended and its look elsewhere did not"))
			}
			done <- ran{i, rep, err}
		}()
	}
	for range 2 {
		select {
		case got := <-done:
			must(t, got.err)
			if got.rep.Status != StatusRestored {
				t.Fatalf("custodian %d's move: %+v", got.i, got.rep)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the move waits for a look elsewhere that gets no answer")
		}
	}
	if looked.Load() != 1 || asked.Load() != 0 {
		t.Errorf("the custodian looked elsewhere %d times and asked a share back %d times", looked.Load(), asked.Load())
	}
	if log := d.custodians[0].log.String(); strings.Contains(log, "could not be found out") {
		t.Errorf("a look that ended with the run is in the custodian's log:\n%s", log)
	}
}
