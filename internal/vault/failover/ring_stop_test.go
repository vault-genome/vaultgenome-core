// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// Under the operator's stop a custodian of a ring decides no move (ADR
// 0045, decision 3): a trigger it sees is recorded as not acted on, with
// the stop's serial — once for each kind of trigger under each serial in
// the turn —, and the turn is still to be moved. A list that revokes what
// the turn's primary attests stops it as one that stops everything does;
// one that revokes another measurement does not. After the lift the
// trigger is decided anew. A list that cannot be read decides nothing, and
// neither does a log.
func TestRingExecutor_DecidesNoMoveUnderTheOperatorsStop(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	ctx := context.Background()
	// The drill names no server: a trigger that comes as far as the choice
	// is declined for that, and for no stop.
	r.goes.Store(0)
	chosen := 0 // how often a server was chosen: never under a stop that stands already
	config := func() Config {
		cfg := r.executorConfig(1)
		board := cfg.Chooser
		cfg.Chooser = chooses{board, func() (Chosen, error) { chosen++; return board.Choose(ctx) }}
		return cfg
	}
	failover := func(kind TriggerKind, measurement []byte) Report {
		t.Helper()
		ex, err := New(config())
		must(t, err)
		rep, err := ex.Failover(ctx, Trigger{Kind: kind, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's word: " + string(kind)), PrimaryMeasurement: measurement})
		must(t, err)
		if rep.Decision == nil {
			t.Fatalf("a %s reported no decision: %+v", kind, rep)
		}
		return rep
	}
	decided := func() int { return kindsOf(c)[audit_event.KindFailoverDecided] }
	recorded := func() (decidedPayload, ids.AuditEventID) {
		t.Helper()
		evs := c.audit.Events()
		for i := len(evs) - 1; i >= 0; i-- {
			if evs[i].Kind == audit_event.KindFailoverDecided {
				var d decidedPayload
				must(t, json.Unmarshal(evs[i].Payload, &d))
				return d, evs[i].EventID
			}
		}
		t.Fatal("no decision on the custodian's log")
		return decidedPayload{}, ""
	}

	// The operator stops everything: the trigger is not acted on, on the
	// record, with the stop's serial; no server is named.
	c.stop = revocation.List{Serial: 2, StopAll: true, Reason: "incident review"}
	rep := failover(TriggerCompromise, nil)
	const notActed = "the operator's stop list serial 2 is in force (it stops everything: incident review): no move of turn 0 is decided while it is, and this trigger is not acted on"
	if rep.Status != StatusDeclined || rep.Decision.Reason != notActed || rep.Decision.StopSerial != 2 {
		t.Fatalf("a trigger under the stop: %+v, decision %+v", rep, rep.Decision)
	}
	d, first := recorded()
	if d.Decision != DecisionDeclined || d.Under != r.goesBy(c) || d.Server != 0 || d.StandbyEndpoint != "" || d.Turn == nil || *d.Turn != 0 || d.Trigger != TriggerCompromise || rep.Decision.AuditID != first || decided() != 1 {
		t.Fatalf("the record of a trigger not acted on: %+v (%s; reported %s; %d decisions)", d, first, rep.Decision.AuditID, decided())
	}
	// Seen again under the same serial, it is reported on that record, and
	// nothing is added to the log.
	if rep := failover(TriggerCompromise, nil); rep.Status != StatusDeclined || rep.Decision.AuditID != first || rep.Decision.Reason != notActed || rep.Decision.StopSerial != 2 || decided() != 1 {
		t.Fatalf("the same trigger again under the stop: %+v, %d decisions on the log", rep.Decision, decided())
	}
	// Another kind of trigger is recorded once of its own, and so is the
	// trigger under a later list that stops.
	if rep := failover(TriggerHeartbeatTimeout, nil); rep.Status != StatusDeclined || rep.Decision.AuditID == first || decided() != 2 {
		t.Fatalf("another kind of trigger under the stop: %+v, %d decisions", rep.Decision, decided())
	}
	c.stop = revocation.List{Serial: 3, StopAll: true}
	if rep := failover(TriggerCompromise, nil); rep.Status != StatusDeclined || !strings.Contains(rep.Decision.Reason, "the operator's stop list serial 3 is in force (it stops everything): no move of turn 0") || decided() != 3 {
		t.Fatalf("the trigger under a later stop: %+v, %d decisions", rep.Decision, decided())
	}
	if d, _ := recorded(); d.StopSerial != 3 {
		t.Fatalf("the trigger under a later stop is recorded under serial %d", d.StopSerial)
	}

	// A list that revokes what the turn's primary attests stops the ring as
	// one that stops everything does; one that revokes another measurement
	// does not.
	primary, other := r.servers[0].watch.Measurement(), r.servers[0].chip.Measurement()
	if primary.Equal(other) {
		t.Fatal("a server's sentinel and its own TEE attest one measurement")
	}
	c.stop = revocation.List{Serial: 4, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(primary)}}, Reason: "image withdrawn"}
	if rep := failover(TriggerCompromise, primary); rep.Status != StatusDeclined || !strings.Contains(rep.Decision.Reason, "serial 4 is in force (it revokes the measurement fleet server 1 attests, the primary of turn 0: image withdrawn)") || decided() != 4 {
		t.Fatalf("a trigger on a primary whose measurement the list revokes: %+v, %d decisions", rep.Decision, decided())
	}
	if chosen != 0 {
		t.Fatalf("under the stop a server was chosen %d times", chosen)
	}
	if rep := failover(TriggerHeartbeatTimeout, other); rep.Status != StatusDeclined || !strings.Contains(rep.Decision.Reason, "the drill names no server") || rep.Decision.StopSerial != 0 || !rep.Decision.BoundUntil.IsZero() || decided() != 5 {
		t.Fatalf("a trigger on a primary whose measurement the list does not revoke: %+v, %d decisions", rep.Decision, decided())
	}
	if d, _ := recorded(); d.StopSerial != 0 {
		t.Fatalf("a trigger the stop did not hold names stop serial %d", d.StopSerial)
	}

	// Lifted, the trigger is decided anew: here as far as the choice of the
	// server, which the drill leaves empty.
	c.stop = revocation.List{Serial: 5}
	if rep := failover(TriggerCompromise, nil); rep.Status != StatusDeclined || !strings.Contains(rep.Decision.Reason, "the drill names no server") || decided() != 6 {
		t.Fatalf("the trigger after the lift: %+v, %d decisions", rep.Decision, decided())
	}
	pr, err := ReadProgress(r.pol, c.audit.Events())
	must(t, err)
	if pr.Open != nil || pr.Ring.Turn != 0 || len(pr.Ring.Moves) != 0 {
		t.Fatalf("after the triggers under the stop: open %+v, ring %+v", pr.Open, pr.Ring)
	}

	// A list that cannot be read decides nothing, and records nothing.
	cfg := config()
	cfg.Stop = func() (revocation.List, error) {
		return revocation.List{}, errors.New("the list on the disk is older than one read before")
	}
	ex, err := New(cfg)
	must(t, err)
	if _, err := ex.Failover(ctx, Trigger{Kind: TriggerCompromise, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's word")}); err == nil ||
		!strings.Contains(err.Error(), "custodian 1: the operator's stop list: the list on the disk is older than one read before") || decided() != 6 || chosen != 2 {
		t.Fatalf("a trigger under a list that cannot be read: %v, %d decisions, %d choices", err, decided(), chosen)
	}

	// Nor does a log that cannot be read once the list is: it is not known then
	// whether this trigger is on it already.
	c.stop = revocation.List{Serial: 6, StopAll: true}
	cfg = config()
	unread, stop, log, listed := errors.New("the log on the disk does not read"), cfg.Stop, cfg.Events, false
	cfg.Stop = func() (revocation.List, error) {
		listed = true
		return stop()
	}
	cfg.Events = func() ([]audit_event.AuditEvent, error) {
		if listed {
			return nil, unread
		}
		return log()
	}
	ex, err = New(cfg)
	must(t, err)
	listed = false
	if _, err := ex.Failover(ctx, Trigger{Kind: TriggerCompromise, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's word")}); !errors.Is(err, unread) || decided() != 6 || chosen != 2 {
		t.Fatalf("a trigger with a log that cannot be read: %v, %d decisions, %d choices", err, decided(), chosen)
	}
}

// A decision that the log does not take the closing of stays open: none is
// taken in its place, and the run ends with what keeps it.
func TestRingExecutor_ADecisionWhoseClosingIsNotRecordedStaysOpen(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	open := OpenDecision{DecisionID: "a decision", Server: 3, DecidedAt: r.clock.Now(), Trigger: TriggerCompromise}
	stop := ringStop{stops: true, why: "it stops everything", list: revocation.List{Serial: 2, StopAll: true}}
	for name, ends := range map[string]func(e *Executor, rep *Report) error{
		"under the stop": func(e *Executor, rep *Report) (err error) {
			*rep, err = e.haltedMove(*rep, open, nil, stop)
			return err
		},
		"for another server": func(e *Executor, rep *Report) error {
			_, err := e.moveOn(rep, open, Chosen{Server: 4}, nil, ringStop{})
			return err
		},
		"as one that came to nothing": func(e *Executor, rep *Report) (err error) {
			*rep, err = e.leave(*rep, open, nil, "", errors.New("the drill"))
			return err
		},
	} {
		cfg := r.executorConfig(1)
		cfg.Audit = &refusingAudit{c.audit, audit_event.KindFailoverNotCompleted}
		e, err := New(cfg)
		must(t, err)
		var rep Report
		if err := ends(e, &rep); err == nil || !strings.Contains(err.Error(), "audit log refused the record") || rep.Status == StatusNotCompleted {
			t.Errorf("%s: %v, %+v", name, err, rep)
		}
		if n := kindsOf(c)[audit_event.KindFailoverDecided]; n != 0 {
			t.Errorf("%s: %d decisions are on the log", name, n)
		}
	}
}

// chooses is a custodian's board, but for how it chooses a server.
type chooses struct {
	Chooser
	choose func() (Chosen, error)
}

func (c chooses) Choose(context.Context) (Chosen, error) { return c.choose() }

// A custodian waits for the fleet's servers as it chooses one of them, and
// the operator's stop may come meanwhile. The trigger is recorded then as it
// is under a stop that stood before: not acted on, under that list, once, with
// no server and nothing of the choice — whatever the choice came to. A list
// that cannot be read by then decides nothing.
func TestRingExecutor_AStopWhileTheServerIsChosen(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	const notActed = "the operator's stop list serial 2 is in force (it stops everything: incident review): no move of turn 0 is decided while it is, and this trigger is not acted on"
	chosen, asked := Chosen{Server: 3, Record: &ChosenRecord{Server: 3, By: ChosenHolds}}, 0
	stops := func() { c.stop = revocation.List{Serial: 2, StopAll: true, Reason: "incident review"} }
	run := func(kind TriggerKind, choose func() (Chosen, error)) (Report, error) {
		t.Helper()
		c.stop = revocation.List{Serial: 1}
		cfg := r.executorConfig(1)
		cfg.Chooser = chooses{cfg.Chooser, func() (Chosen, error) { asked++; return choose() }}
		signed := cfg.Stop
		cfg.Stop = func() (revocation.List, error) {
			if c.stop.Reason == "away" {
				return revocation.List{}, errUnread
			}
			return signed()
		}
		ex, err := New(cfg)
		must(t, err)
		return ex.Failover(context.Background(), Trigger{Kind: kind, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's word"), PrimaryMeasurement: nil})
	}
	made := func() (evs []audit_event.AuditEvent) {
		for _, e := range c.audit.Events() {
			if e.Kind == audit_event.KindFailoverDecided {
				evs = append(evs, e)
			}
		}
		return evs
	}
	var first ids.AuditEventID
	for i, tc := range []struct {
		kind   TriggerKind
		choose func() (Chosen, error)
	}{
		{TriggerCompromise, func() (Chosen, error) { stops(); return chosen, nil }},
		{TriggerHeartbeatTimeout, func() (Chosen, error) { stops(); return chosen, errors.New("no server answers") }},
		{TriggerCompromise, func() (Chosen, error) { stops(); return chosen, nil }}, // it has its record under that list
	} {
		rep, err := run(tc.kind, tc.choose)
		must(t, err)
		if rep.Status != StatusDeclined || rep.Decision == nil || rep.Decision.Reason != notActed || rep.Decision.StopSerial != 2 || asked != i+1 {
			t.Fatalf("trigger %d, with a stop that came while the server was chosen: %+v, decision %+v; %d choices", i, rep, rep.Decision, asked)
		}
		evs := made()
		if want := min(i+1, 2); len(evs) != want {
			t.Fatalf("trigger %d: %d records, want %d", i, len(evs), want)
		}
		switch i {
		case 0:
			first = rep.Decision.AuditID
		case 2:
			if rep.Decision.AuditID != first {
				t.Errorf("the trigger is reported on record %s, and it has %s", rep.Decision.AuditID, first)
			}
			continue
		}
		var d decidedPayload
		must(t, json.Unmarshal(evs[i].Payload, &d))
		if d.Decision != DecisionDeclined || d.Trigger != tc.kind || d.Under != r.goesBy(c) || d.Server != 0 || d.StandbyEndpoint != "" || d.Chosen != nil || d.DecisionID != "" || d.OpenUntil != nil {
			t.Errorf("trigger %d is recorded as %+v", i, d)
		}
	}
	rep, err := run(TriggerCompromise, func() (Chosen, error) { c.stop.Reason = "away"; return chosen, nil })
	if !errors.Is(err, errUnread) || rep.Decision != nil || len(made()) != 2 {
		t.Fatalf("with a list that cannot be read once the server is chosen: %v, decision %+v, %d records", err, rep.Decision, len(made()))
	}
}

func TestRingExecutor_AStopWhileAShareIsAskedBack(t *testing.T) {
	// run has custodian 1's share asked back from fleet server 3, and list be
	// the one its host goes by from the moment the server has answered.
	run := func(t *testing.T, list func() (revocation.List, error)) (*boardsDrill, Report, error) {
		d := boardsAtWork(t)
		ctx, end := context.WithTimeout(context.Background(), 60*time.Second)
		d.intruded()
		d.pass(2 * time.Second)
		var answered atomic.Bool
		one := d.executorConfig(1)
		one.Stop = func() (revocation.List, error) {
			if answered.Load() {
				return list()
			}
			return revocation.List{Serial: 1}, nil
		}
		var looked, asked atomic.Int32
		one.Chooser = besides{firstTo: firstTo{3, d.boards[1]}, looked: &looked, asked: &asked,
			giveUp: func(ctx context.Context, server uint32, turn uint64) (AskedStatement, error) {
				said, err := d.boards[1].GiveUp(ctx, server, turn, "custodian-1-d-dec-1")
				answered.Store(true)
				return said, err
			}}
		d.goes.Store(2)
		two, err := New(d.executorConfig(2))
		must(t, err)
		other := make(chan struct{})
		go func() {
			defer close(other)
			_, _ = two.Run(ctx) // nobody completes the key with it on server 2
		}()
		defer func() { end(); <-other }()
		ex, err := New(one)
		must(t, err)
		rep, err := ex.Run(ctx)
		if asked.Load() != 1 {
			t.Fatalf("the share was asked back %d times: %+v, %v", asked.Load(), rep, err)
		}
		return d, rep, err
	}

	stop := revocation.List{Serial: 2, StopAll: true, Reason: "incident"}
	d, rep, err := run(t, func() (revocation.List, error) { return stop, nil })
	must(t, err)
	if rep.Status != StatusNotCompleted {
		t.Fatalf("with a stop that came while the share was asked back: %+v", rep)
	}
	c := d.custodians[0]
	if k := kindsOf(c); k[audit_event.KindFailoverDecided] != 1 || k[audit_event.KindFailoverNotCompleted] != 1 || k[audit_event.KindKeyReleaseAuthorized] != 1 {
		t.Fatalf("under the stop: %v", k)
	}
	servers, closings := decisionsOf(t, c)
	if len(servers) != 1 || servers[0] != 3 || len(closings) != 1 {
		t.Fatalf("under the stop: decided for %v, closed %+v", servers, closings)
	}
	if closed := closings[0]; closed.DecisionID != "custodian-1-d-dec-1" || closed.Under != stop.Under() || closed.GaveUp == nil || closed.GaveUp.Server != 3 ||
		!strings.Contains(closed.Reason, "serial 2 came in the middle of the move of turn 0 to fleet server 3 (it stops everything: incident)") || !strings.HasSuffix(closed.Reason, "; that server gave custodian 1's share up") {
		t.Fatalf("the decision is closed as %+v", closed)
	}
	pr, err := ReadProgress(d.pol, c.audit.Events())
	must(t, err)
	if pr.Open != nil || pr.Bound != nil || pr.Ring.Turn != 0 {
		t.Fatalf("after the stop: open %+v, bound %+v, ring %+v", pr.Open, pr.Bound, pr.Ring)
	}

	// Of a list that cannot be read by then nothing is known: the decision
	// stays as it is, and none is taken.
	d, rep, err = run(t, func() (revocation.List, error) { return revocation.List{}, errUnread })
	if k := kindsOf(d.custodians[0]); !errors.Is(err, errUnread) || k[audit_event.KindFailoverDecided] != 1 || k[audit_event.KindFailoverNotCompleted] != 0 {
		t.Fatalf("with a list that cannot be read once the share is given up: %s, %v; %v", rep.Status, err, k)
	}
}

// A stop in the middle of a move (ADR 0045, decision 7): the custodian
// releases nothing more under its decision and confirms no restore; the
// decision is closed as not completed, the stop's serial on the record, and
// the turn is not spent. So is a decision taken up from the log when the
// custodian is started again under the stop, and one whose life ran out
// while it did not carry it out. After the lift a decision closed on its
// life names no stop, and the trigger is decided anew.
func TestRingExecutor_TheStopInTheMiddleOfAMoveClosesItsDecision(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	ctx := context.Background()
	r.goes.Store(0)
	made := func() *Executor {
		t.Helper()
		ex, err := New(r.executorConfig(1))
		must(t, err)
		return ex
	}
	closed := func() (notCompletedPayload, int) {
		t.Helper()
		var last notCompletedPayload
		n := 0
		for _, ev := range c.audit.Events() {
			if ev.Kind == audit_event.KindFailoverNotCompleted {
				// Each record is read into a payload of its own: a field
				// a record leaves out is zero, not the one before it.
				var one notCompletedPayload
				must(t, json.Unmarshal(ev.Payload, &one))
				last, n = one, n+1
			}
		}
		return last, n
	}
	trigger := Trigger{Kind: TriggerCompromise, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's report")}

	// A decision of turn 0 is open on the log, its move going to fleet
	// server 3, and the operator stops everything.
	r.decided(c, "d-1", 0, 3)
	c.stop = revocation.List{Serial: 2, StopAll: true, Reason: "incident review"}
	rep, err := made().Failover(ctx, trigger)
	must(t, err)
	const why = "the operator's stop list serial 2 came in the middle of the move of turn 0 to fleet server 3 (it stops everything: incident review): no more is released under this decision and no restore is confirmed"
	if rep.Status != StatusNotCompleted || rep.Error != "failover: custodian 1: "+why {
		t.Fatalf("a decision the stop came in the middle of: %+v", rep)
	}
	got, n := closed()
	if n != 1 || got.DecisionID != "d-1" || got.Under != r.goesBy(c) || got.Turn == nil || *got.Turn != 0 || got.Reason != why {
		t.Fatalf("its record: %+v (%d closed)", got, n)
	}
	if k := kindsOf(c); k[audit_event.KindKeyReleaseAuthorized] != 0 || k[audit_event.KindCrossCloudRestoreCompleted] != 0 {
		t.Fatalf("released or confirmed under the stop: %v", k)
	}
	pr, err := ReadProgress(r.pol, c.audit.Events())
	must(t, err)
	if pr.Open != nil || pr.Bound != nil || pr.Ring.Turn != 0 || len(pr.Ring.Moves) != 0 {
		t.Fatalf("after the stop: open %+v, bound %+v, ring %+v", pr.Open, pr.Bound, pr.Ring)
	}
	// The trigger that stands is not acted on while the stop holds.
	rep, err = made().Failover(ctx, trigger)
	must(t, err)
	if rep.Status != StatusDeclined || rep.Decision == nil || !strings.Contains(rep.Decision.Reason, "serial 2 is in force (it stops everything: incident review)") {
		t.Fatalf("the trigger after the decision closed under the stop: %+v", rep.Decision)
	}
	notActed := rep.Decision.AuditID

	// A decision taken up from the log when the custodian is started again
	// under the stop is closed the same way, with no trigger seen.
	r.decided(c, "d-2", 0, 3)
	rep, ok, err := made().TakeUp(ctx, func() *Trigger { return nil })
	must(t, err)
	if !ok || rep.Status != StatusNotCompleted || !strings.Contains(rep.Error, "the operator's stop list serial 2 came in the middle of the move of turn 0 to fleet server 3") {
		t.Fatalf("a decision taken up under the stop: %v, %+v", ok, rep)
	}
	if got, n := closed(); n != 2 || got.DecisionID != "d-2" || got.StopSerial != 2 {
		t.Fatalf("the decision taken up under the stop: %+v (%d closed)", got, n)
	}

	// One whose life ran out while the custodian did not carry it out is
	// closed under the stop with its serial, and the trigger after it is
	// reported on the record it was not acted on under.
	r.decided(c, "d-3", 0, 3)
	r.pass(r.life())
	rep, err = made().Failover(ctx, trigger)
	must(t, err)
	if got, n := closed(); n != 3 || got.DecisionID != "d-3" || got.StopSerial != 2 || !strings.Contains(got.Reason, "its life ran out while this custodian was not carrying it out") {
		t.Fatalf("a decision whose life ran out under the stop: %+v (%d closed)", got, n)
	}
	if rep.Status != StatusDeclined || rep.Decision == nil || rep.Decision.AuditID != notActed {
		t.Fatalf("the trigger after it: %+v", rep.Decision)
	}

	// Lifted: a decision closed on its life names no stop, and the trigger
	// is decided anew.
	c.stop = revocation.List{Serial: 3}
	r.decided(c, "d-4", 0, 3)
	r.pass(r.life())
	rep, err = made().Failover(ctx, trigger)
	must(t, err)
	if got, n := closed(); n != 4 || got.DecisionID != "d-4" || got.StopSerial != 0 {
		t.Fatalf("a decision closed after the lift: %+v (%d closed)", got, n)
	}
	if rep.Status != StatusDeclined || rep.Decision == nil || !strings.Contains(rep.Decision.Reason, "the drill names no server") {
		t.Fatalf("the trigger after the lift: %+v", rep.Decision)
	}

	// A list that revokes what the turn's primary attests — and not
	// everything — comes in the middle of a move the same way: the
	// decision's record names what the primary attested, and the list is
	// held to that. A move that went on would wait for its server: the
	// wait is bounded, so that it fails and does not hang.
	primary := r.servers[0].watch.Measurement()
	c.stop = revocation.List{Serial: 4, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(primary)}}, Reason: "image withdrawn"}
	at, turn := r.clock.Now().UTC(), uint64(0)
	r.emit(c, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(),
		DecisionID: "d-5", DecidedAt: at, TriggerAt: at, Turn: &turn, Server: 3, PrimaryMeasurementHex: hex.EncodeToString(primary)})
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rep, ok, err = made().TakeUp(bounded, func() *Trigger { return nil })
	must(t, err)
	const revoked = "the operator's stop list serial 4 came in the middle of the move of turn 0 to fleet server 3 (it revokes the measurement fleet server 1 attests, the primary of turn 0: image withdrawn): no more is released under this decision and no restore is confirmed"
	if !ok || rep.Status != StatusNotCompleted || rep.Error != "failover: custodian 1: "+revoked {
		t.Fatalf("a decision the revocation of the primary came in the middle of: %v, %+v", ok, rep)
	}
	if got, n := closed(); n != 5 || got.DecisionID != "d-5" || got.StopSerial != 4 || got.Reason != revoked {
		t.Fatalf("its record: %+v (%d closed)", got, n)
	}
}

// A sentinel of a ring that halted by itself — its custodians not heard,
// or the ring moved on — speaks on, and is silent to the custodians' watch
// all the same (ADR 0045, decision 5): no grace, and the silence and the
// last sign of life are counted from its last heartbeat at work. Its
// operator's stop of its process is the one the watch stands down for.
func TestRingWatcher_CountsASentinelThatHaltedByItselfAsSilent(t *testing.T) {
	p, servers := ringPolicy(t)
	of1 := said{named: true, serial: 7, digest: hex.EncodeToString(p.Digest()), turn: turnOf(1)}
	second := servers[1]
	timeout := time.Duration(p.Triggers.HeartbeatTimeoutSeconds) * time.Second
	for name, halt := range map[string]sentinel.Halt{
		"its custodians not heard": {Reason: sentinel.HaltNotHeard},
		"the ring moved on":        {Reason: sentinel.HaltTurnMoved, Turn: turnOf(2), Server: 3},
	} {
		now := t0.Add(time.Hour)
		outbox := t.TempDir()
		w, err := NewRingWatcher(p, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
		must(t, err)
		second.heartbeat(t, outbox, 5, now, sentinel.StatusWatching, of1)
		if tr := w.Observe(); tr != nil || w.State != "watching" {
			t.Fatalf("%s: the last heartbeat at work: %+v, %q", name, tr, w.State)
		}
		quiet := now
		seq := uint64(5)
		for now = quiet.Add(5 * time.Second); now.Before(quiet.Add(timeout)); now = now.Add(5 * time.Second) {
			seq++
			second.halted(t, outbox, seq, now, halt, 0, of1)
			if tr := w.Observe(); tr != nil {
				t.Fatalf("%s: fired %s after the last heartbeat at work: %+v", name, now.Sub(quiet), tr)
			}
			if w.hb.Seq != seq || w.State != "the primary's sentinel halted ("+halt.Reason+"): its silence is counted from its last heartbeat that was not so" {
				t.Fatalf("%s: heartbeat %d: seq %d, %q", name, seq, w.hb.Seq, w.State)
			}
		}
		now = quiet.Add(timeout)
		tr := w.Observe()
		if tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != seq || !tr.AliveObservedAt.Equal(quiet) {
			t.Fatalf("%s: the silence of a sentinel that halted by itself: %+v", name, tr)
		}
	}

	{
		now := t0.Add(time.Hour)
		outbox := t.TempDir()
		w, err := NewRingWatcher(p, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
		must(t, err)
		second.heartbeat(t, outbox, 5, now, sentinel.StatusWatching, of1)
		if tr := w.Observe(); tr != nil {
			t.Fatalf("its process stopped: %+v", tr)
		}
		now = now.Add(time.Second)
		second.heartbeat(t, outbox, 6, now, sentinel.StatusStopped, of1)
		now = now.Add(2 * timeout)
		if tr := w.Observe(); tr != nil || w.hb.Seq != 6 || w.State != "the primary's sentinel was stopped by its operator: standing down" {
			t.Fatalf("its process stopped: %+v, %q", tr, w.State)
		}
	}

	// A halted heartbeat that is the first the watch takes — the custodian
	// started while the sentinel stood halted by itself — counts the silence
	// from then: the watch saw no heartbeat at work, and no sign of life.
	now := t0.Add(time.Hour)
	outbox := t.TempDir()
	w, err := NewRingWatcher(p, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
	must(t, err)
	first := now
	second.halted(t, outbox, 5, now, sentinel.Halt{Reason: sentinel.HaltNotHeard}, 0, of1)
	if tr := w.Observe(); tr != nil || w.hb == nil || w.hb.Seq != 5 {
		t.Fatalf("the first heartbeat the watch takes, halted: %+v", tr)
	}
	now = first.Add(timeout - time.Second)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("fired %s after the first heartbeat the watch took, halted: %+v", now.Sub(first), tr)
	}
	now = first.Add(timeout)
	if tr := w.Observe(); tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != 5 || !tr.AliveObservedAt.IsZero() {
		t.Fatalf("the silence from the first heartbeat the watch took, halted: %+v", tr)
	}

	// A sentinel that halted by itself and whose process its operator then
	// stops: the grace runs from the operator's stop, as the watch first saw
	// it, and not from the halt before it.
	pg := p
	pg.Triggers.StoppedGraceSeconds = 30
	grace := 30 * time.Second
	ofg := said{named: true, serial: 7, digest: hex.EncodeToString(pg.Digest()), turn: turnOf(1)}
	now = t0.Add(time.Hour)
	outbox = t.TempDir()
	w, err = NewRingWatcher(pg, Ring{Turn: 1, Primary: 2}, outbox, func() time.Time { return now }, simulatedAnchor)
	must(t, err)
	second.heartbeat(t, outbox, 5, now, sentinel.StatusWatching, ofg)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("at work, under a grace: %+v", tr)
	}
	now = now.Add(5 * time.Second)
	second.halted(t, outbox, 6, now, sentinel.Halt{Reason: sentinel.HaltNotHeard}, 0, ofg)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("halted by itself, under a grace: %+v", tr)
	}
	now = now.Add(5 * time.Second)
	stopped := now
	second.heartbeat(t, outbox, 7, now, sentinel.StatusStopped, ofg)
	if tr := w.Observe(); tr != nil || w.State != "the primary's sentinel was stopped by its operator: standing down for 30s more" {
		t.Fatalf("stopped by its operator after it halted by itself: %+v, %q", tr, w.State)
	}
	now = stopped.Add(grace - time.Second)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("the grace ran from the halt by the sentinel itself: %+v", tr)
	}
	now = stopped.Add(grace)
	if tr := w.Observe(); tr == nil || tr.Kind != TriggerStoppedOverdue || tr.Heartbeat.Seq != 7 {
		t.Fatalf("the grace from the operator's stop: %+v", tr)
	}
}

// A custodian stands down on a heartbeat the standby names only for its
// operator's stop of the sentinel's process (Executor.standsDown): a
// sentinel halted under the operator's stop list speaks on, and one that
// halted by itself stands nothing down (ADR 0045, decisions 3 and 5).
func TestRingExecutor_StandsDownOnlyForTheProcessItsOperatorStopped(t *testing.T) {
	r := newRing(t)
	ex, err := New(r.executorConfig(1))
	must(t, err)
	timeout := Trigger{Kind: TriggerHeartbeatTimeout}
	if err := ex.standsDown(timeout, sentinel.Heartbeat{Seq: 9, Status: sentinel.StatusStopped}); err == nil || !strings.Contains(err.Error(), "is that it was stopped by its operator") {
		t.Fatalf("a standby that names a heartbeat its process stopped: %v", err)
	}
	for name, h := range map[string]sentinel.Heartbeat{
		"at work":                               {Seq: 9, Status: sentinel.StatusWatching},
		"halted under the operator's stop list": {Seq: 9, Status: sentinel.StatusStopped, StopSerial: 2, Halt: &sentinel.Halt{Reason: sentinel.HaltOperator}},
		"halted, its custodians not heard":      {Seq: 9, Status: sentinel.StatusStopped, Halt: &sentinel.Halt{Reason: sentinel.HaltNotHeard}},
		"halted, the ring moved on":             {Seq: 9, Status: sentinel.StatusStopped, Halt: &sentinel.Halt{Reason: sentinel.HaltTurnMoved, Turn: turnOf(1), Server: 2}},
	} {
		if err := ex.standsDown(timeout, h); err != nil {
			t.Fatalf("a standby that names a heartbeat %s stood the custodian down: %v", name, err)
		}
	}
}

// halted writes into outbox heartbeat seq of the server's sentinel, of the
// turn under names, stopped by itself for halt under the operator's stop
// list of serial stop (ADR 0045, decisions 3, 5 and 6).
func (s ringServer) halted(t *testing.T, outbox string, seq uint64, at time.Time, halt sentinel.Halt, stop uint64, under said) {
	t.Helper()
	last := sentinel.Link{Generation: 4, BundleSHA256: strings.Repeat("1", 64), SealedAt: at.Add(-time.Second)}
	h := sentinel.Heartbeat{Sentinel: s.id(), Seq: seq, At: at, StartedAt: at.Add(-time.Minute), Status: sentinel.StatusStopped, Wires: 1, Last: &last,
		Custody: &sentinel.HeartbeatCustody{PolicySerial: under.serial, PolicySHA256: under.digest, Turn: under.turn, Holders: holders()},
		Nonce:   bytes.Repeat([]byte{byte(seq)}, sentinel.HeartbeatNonceBytes), StopSerial: stop, Halt: &halt}
	h, err := sentinel.AttestHeartbeat(h, s.watch, tee.ProviderSimulated)
	must(t, err)
	h, err = sentinel.SignHeartbeat(h, s.key)
	must(t, err)
	raw, err := json.Marshal(h)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(outbox, sentinel.HeartbeatFile), raw, 0o644))
}

// atTheRelease is a release policy under which the operator's stop comes
// at the moment a release is asked: it says so (stopped), and asks the
// policy under it.
type atTheRelease struct {
	kms.KeyReleasePolicy
	stopped *atomic.Bool
}

func (a atTheRelease) AuthorizeKeyRelease(kind tee.Provider, measurement []byte, decision ids.DecisionID, keyIDs []ids.KeyID) (kms.PolicyVerdict, error) {
	a.stopped.Store(true)
	return a.KeyReleasePolicy.AuthorizeKeyRelease(kind, measurement, decision, keyIDs)
}

// The operator's stop that comes between a custodian's look at the list
// and its release (ADR 0045, decision 7): the release is refused under the
// stop, the custodian reads the list again, and its decision is closed as
// one the stop came in the middle of — nothing of it is final, the turn is
// still to be moved, and the custodian's run goes on. Found by the ring of
// built programs, where the stop came between the two and the custodian's
// process ended.
func TestRingExecutor_TheStopThatComesAtTheReleaseClosesTheDecision(t *testing.T) {
	r := newRing(t)
	ctx := context.Background()
	c := r.custodians[0]
	ks, canary, results, _ := r.atWork()
	r.wordsTaken(1, 0, ks)
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of turn 0 ended %+v", res)
	}
	r.receives(3, 0, 1)
	r.goes.Store(3)

	// The coordinator releases under a list that stops everything; the
	// custodian's own look at the list sees it only once a release is asked.
	c.stop = revocation.List{Serial: 2, StopAll: true, Reason: "incident review"}
	var stopped atomic.Bool
	r.gateWrap = func(p kms.KeyReleasePolicy) kms.KeyReleasePolicy { return atTheRelease{p, &stopped} }
	cfg := r.executorConfig(1)
	r.gateWrap = nil
	look := cfg.Stop
	cfg.Stop = func() (revocation.List, error) {
		if !stopped.Load() {
			return revocation.List{}, nil
		}
		return look()
	}
	ex, err := New(cfg)
	must(t, err)
	rep, err := ex.Run(ctx)
	const why = "the operator's stop list serial 2 came in the middle of the move of turn 0 to fleet server 3 (it stops everything: incident review): no more is released under this decision and no restore is confirmed"
	if err != nil || rep.Status != StatusNotCompleted || rep.Error != "failover: custodian 1: "+why || !stopped.Load() {
		t.Fatalf("a decision whose release the stop came at: %+v, %v (a release asked: %t)", rep, err, stopped.Load())
	}
	var closed notCompletedPayload
	for _, ev := range c.audit.Events() {
		if ev.Kind == audit_event.KindFailoverNotCompleted {
			must(t, json.Unmarshal(ev.Payload, &closed))
		}
	}
	if closed.StopSerial != 2 || closed.Turn == nil || *closed.Turn != 0 || closed.Reason != why {
		t.Fatalf("its record: %+v", closed)
	}
	if k := kindsOf(c); k[audit_event.KindKeyReleaseAuthorized] != 0 || k[audit_event.KindCrossCloudRestoreCompleted] != 0 {
		t.Fatalf("released or confirmed under the stop: %v", k)
	}
	pr, err := ReadProgress(r.pol, c.audit.Events())
	must(t, err)
	if pr.Open != nil || pr.Ring.Turn != 0 || len(pr.Ring.Moves) != 0 {
		t.Fatalf("after the stop: open %+v, ring %+v", pr.Open, pr.Ring)
	}
}
