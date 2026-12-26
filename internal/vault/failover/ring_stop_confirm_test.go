// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// confirmedOn records on c's log a decision of turn 0 whose move goes to
// fleet server to, its record naming what the turn's primary attested,
// and c's confirmation of the restore there of gen.
func (r *ring) confirmedOn(c *custodian, id string, to uint32, primary []byte, gen sentinel.SealRecord) {
	r.t.Helper()
	at, turn := r.clock.Now().UTC(), uint64(0)
	until := at.Add(r.pol.Custody.DecisionLife())
	r.emit(c, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(),
		DecisionID: ids.DecisionID(id), DecidedAt: at, TriggerAt: at, Turn: &turn, Server: to, OpenUntil: &until, PrimaryMeasurementHex: hex.EncodeToString(primary)})
	r.restoredThere(c, id, gen)
}

// A stop that comes after the restore of a move is confirmed, before the
// server it went to goes on (ADR 0045, decision 7): the custodian closes
// the decision at once as not completed, the stop's serial on the record,
// and the turn is not spent — on a trigger, and taking the decision up from
// its log. A list that revokes what the decision's record names of the
// turn's primary closes it as a stop of everything does; with no stop, or
// a list that revokes another measurement, the move is its server's to go
// on with.
func TestRingExecutor_TheStopAfterTheConfirmClosesTheMove(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	ctx := context.Background()
	r.goes.Store(0)
	gen := sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}
	primary, other := r.servers[0].watch.Measurement(), r.servers[0].chip.Measurement()
	trigger := Trigger{Kind: TriggerCompromise, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's report"), PrimaryMeasurement: primary}
	made := func() *Executor {
		t.Helper()
		ex, err := New(r.executorConfig(1))
		must(t, err)
		return ex
	}
	// A custodian whose decision's restore it confirmed is made again as
	// one that goes on with the turn (Resume), as its host makes it.
	goesOn := func() *Executor {
		t.Helper()
		ex, _, err := Resume(r.executorConfig(1))
		must(t, err)
		return ex
	}
	closed := func() (notCompletedPayload, int) {
		t.Helper()
		var last notCompletedPayload
		n := 0
		for _, ev := range c.audit.Events() {
			if ev.Kind == audit_event.KindFailoverNotCompleted {
				var one notCompletedPayload
				must(t, json.Unmarshal(ev.Payload, &one))
				last, n = one, n+1
			}
		}
		return last, n
	}

	r.confirmedOn(c, "d-1", 3, primary, gen)
	for _, list := range []revocation.List{{}, {Serial: 2, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(other)}}}} {
		c.stop = list
		if _, err := goesOn().Failover(ctx, trigger); err == nil || !strings.Contains(err.Error(), "turn 0 of policy serial 7 already carried out its move (decision d-1)") {
			t.Fatalf("a confirmed move under list serial %d: %v", list.Serial, err)
		}
		if _, n := closed(); n != 0 {
			t.Fatalf("a confirmed move closed under list serial %d", list.Serial)
		}
	}

	// The operator stops everything: the decision is closed at once.
	c.stop = revocation.List{Serial: 3, StopAll: true, Reason: "incident review"}
	rep, err := goesOn().Failover(ctx, trigger)
	must(t, err)
	const why = "the operator's stop list serial 3 came after the restore of the move of turn 0 on fleet server 3 was confirmed, before that server went on (it stops everything: incident review): its sentinel is given no word, and the move is not done"
	if rep.Status != StatusNotCompleted || rep.Error != "failover: custodian 1: "+why {
		t.Fatalf("a confirmed move under the stop: %+v", rep)
	}
	if got, n := closed(); n != 1 || got.DecisionID != "d-1" || got.StopSerial != 3 || got.Reason != why || got.Turn == nil || *got.Turn != 0 {
		t.Fatalf("its record: %+v (%d closed)", got, n)
	}
	pr, err := ReadProgress(r.pol, c.audit.Events())
	must(t, err)
	if pr.Open != nil || pr.Ring.Turn != 0 || len(pr.Ring.Moves) != 0 {
		t.Fatalf("after the stop: open %+v, ring %+v", pr.Open, pr.Ring)
	}

	// Taken up from the log under a list that revokes what the decision's
	// record names of the turn's primary: closed the same way.
	r.confirmedOn(c, "d-2", 3, primary, gen)
	c.stop = revocation.List{Serial: 4, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(primary)}}, Reason: "image withdrawn"}
	rep, ok, err := goesOn().TakeUp(ctx, func() *Trigger { return nil })
	must(t, err)
	const revoked = "the operator's stop list serial 4 came after the restore of the move of turn 0 on fleet server 3 was confirmed, before that server went on (it revokes the measurement fleet server 1 attests, the primary of turn 0: image withdrawn): its sentinel is given no word, and the move is not done"
	if !ok || rep.Status != StatusNotCompleted || rep.Error != "failover: custodian 1: "+revoked || rep.Decision == nil || rep.Decision.DecisionID != "d-2" {
		t.Fatalf("a confirmed move taken up under the stop: %v, %+v", ok, rep)
	}
	if got, n := closed(); n != 2 || got.DecisionID != "d-2" || got.StopSerial != 4 || got.Reason != revoked {
		t.Fatalf("its record: %+v (%d closed)", got, n)
	}

	// One whose life ran out under the stop is not closed as stopped when
	// it is taken up: it is closed on its life, as a move its server did
	// not go on with, the stop's serial on the record.
	r.confirmedOn(c, "d-3", 3, primary, gen)
	r.pass(r.life())
	if _, ok, err := goesOn().TakeUp(ctx, func() *Trigger { return nil }); !ok || err == nil || !strings.Contains(err.Error(), "already carried out its move (decision d-3)") {
		t.Fatalf("a confirmed move whose life ran out, taken up under the stop: %v, %v", ok, err)
	}
	if _, n := closed(); n != 2 {
		t.Fatalf("a confirmed move whose life ran out was closed as stopped: %d closed", n)
	}
	rep, err = goesOn().Failover(ctx, trigger)
	must(t, err)
	if got, n := closed(); n != 3 || got.DecisionID != "d-3" || got.StopSerial != 4 || strings.Contains(got.Reason, "came after the restore") {
		t.Fatalf("a confirmed move whose life ran out under the stop: %+v (%d closed)", got, n)
	}
	if rep.Status != StatusDeclined || rep.Decision == nil || !strings.Contains(rep.Decision.Reason, "serial 4 is in force") {
		t.Fatalf("the trigger after it, under the stop: %+v", rep.Decision)
	}

	// Lifted: the turn is not spent, and the trigger is decided anew — here
	// as far as the choice of the server, which the drill leaves empty.
	c.stop = revocation.List{Serial: 5}
	rep, err = made().Failover(ctx, trigger)
	must(t, err)
	if rep.Status != StatusDeclined || rep.Decision == nil || !strings.Contains(rep.Decision.Reason, "the drill names no server") {
		t.Fatalf("the trigger after the lift: %+v", rep.Decision)
	}
}

// Under the operator's stop in force for the ring a custodian gives no
// word to the sentinel a move goes to (ADR 0045, decision 7): its keeper
// of the turn after a confirmed restore withdraws its word while the list
// stops everything, or revokes what the decision's record names of the
// turn's primary, and gives it again after the lift; a list that revokes
// another measurement leaves the word.
func TestRingKeeper_GivesNoWordToTheSentinelAMoveGoesToUnderTheStop(t *testing.T) {
	r := newRing(t)
	s2, c := r.servers[1], r.custodians[0]
	primary, other := r.servers[0].watch.Measurement(), r.servers[0].chip.Measurement()
	r.confirmedOn(c, "d-1", 2, primary, sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)})
	k := r.turnKeeper(1, 1, 2)
	s2.heartbeat(t, r.custodianOutbox(1, 2, 1), 1, time.Now().UTC(), sentinel.StatusWatching, r.under(1))
	word := func() []byte {
		t.Helper()
		tend(t, k)
		return k.Word()
	}
	given := func(what string) {
		t.Helper()
		raw := word()
		if raw == nil {
			t.Fatalf("%s: no word to the sentinel the move goes to", what)
		}
		if w := wordOf(t, raw); w.Turn == nil || *w.Turn != 1 || w.Primary != 2 || w.Restored == nil || w.Restored.Generation != 4 {
			t.Fatalf("%s: the word %+v", what, w)
		}
	}

	given("no stop")
	c.stop = revocation.List{Serial: 2, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(other)}}}
	given("a list that revokes another measurement")
	for _, stop := range []revocation.List{
		{Serial: 3, StopAll: true, Reason: "incident review"},
		{Serial: 4, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(primary)}}, Reason: "image withdrawn"},
	} {
		c.stop = stop
		if raw := word(); raw != nil {
			t.Fatalf("a word to the sentinel the move goes to under list serial %d: %+v", stop.Serial, wordOf(t, raw))
		}
	}
	c.stop = revocation.List{Serial: 5}
	given("after the lift")
}
