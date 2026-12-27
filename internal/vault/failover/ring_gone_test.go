// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A server of a fleet destroys what it restored once the decisions its key
// came under have ended and it did not go on (ADR 0045, decision 7).
//
// Custodians one and three decide three minutes apart, and their decisions
// end three minutes apart. Custodian one, its decision ended, decides anew
// while the restore stands there still, by custodian three's. On the same
// alarm that restore is the one its new decision confirms: once custodian
// three's decision ends as well, the server closes it, custodian one finds
// it gone, and carries its open decision out again. On a later alarm it is
// no restore of the new decision's, and custodian one waits it out. Either
// way the server restores anew of the shares the two release under their
// new decisions, both confirm that restore, and the server goes on from it:
// each custodian decided twice, and no third time.
func TestRing_ARestoreThatIsGoneIsDoneAnewUnderTheDecisionsOpenThen(t *testing.T) {
	for name, tc := range map[string]struct {
		later time.Duration // from the first alarm to the one custodian one decides anew on
		log   []audit_event.Kind
	}{
		"confirmed, and gone": {0, []audit_event.Kind{
			audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted, audit_event.KindFailoverNotCompleted,
			audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted,
			audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted}},
		"of an earlier alarm, and waited out": {15*time.Minute + time.Second, []audit_event.Kind{
			audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted, audit_event.KindFailoverNotCompleted,
			audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized,
			audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted}},
	} {
		t.Run(name, func(t *testing.T) { t.Parallel(); restoredAnew(t, tc.later, tc.log) })
	}
}

func restoredAnew(t *testing.T, later time.Duration, want []audit_event.Kind) {
	r := newRing(t)
	ctx := t.Context()
	_, canary, results, gen0 := r.atWork()
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of turn 0 ended %+v", res)
	}
	restores := r.receives(2, 0, 1)
	r.goes.Store(2)
	running, stop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { defer close(ran); r.sites[1].fleet.Run(running) }()
	t.Cleanup(func() { stop(); <-ran })

	w, err := NewRingWatcher(r.pol, Ring{Primary: 1}, r.outboxOf(1, 0), r.clock.Now, simulatedAnchor)
	must(t, err)
	alarm := w.Observe()
	if alarm == nil {
		t.Fatal("no alarm on the compromise of turn 0")
	}
	type end struct {
		rep Report
		err error
	}
	// A custodian's move, carried out while the test goes on.
	carried := func(do func() (Report, error)) <-chan end {
		out := make(chan end, 1)
		go func() { rep, err := do(); out <- end{rep, err} }()
		return out
	}
	decides := func(i int, after time.Duration) <-chan end {
		t.Helper()
		ex, err := New(r.executorConfig(i))
		must(t, err)
		on := *alarm
		compromise := *alarm.Compromise
		compromise.DetectedAt = alarm.At.Add(after)
		on.Compromise, on.At = &compromise, compromise.DetectedAt
		return carried(func() (Report, error) { return ex.Failover(ctx, on) })
	}
	confirms := func(i int, move <-chan end) Released {
		t.Helper()
		got := <-move
		must(t, got.err)
		if got.rep.Status != StatusRestored {
			t.Fatalf("custodian %d's move: %+v", i, got.rep)
		}
		rel, err := ReleasedBy(got.rep)
		must(t, err)
		return rel
	}
	// A custodian whose decision ran out with the server not gone on.
	ended := func(i int, rel Released) {
		t.Helper()
		ex, _, err := Resume(r.executorConfig(i))
		must(t, err)
		if _, _, _, err := ex.ContinueOnce(rel); !errors.Is(err, ErrDidNotGoOn) {
			t.Fatalf("custodian %d's decision ran out, the server not gone on: %v", i, err)
		}
	}
	gone := func(i int, rel Released) bool {
		t.Helper()
		is, err := r.custodians[i-1].transport.RestoreGone(ctx, r.pol.Fleet.Servers[1].Endpoint, rel.KeyID, rel.RestoredAt)
		must(t, err)
		return is
	}

	// The first decisions, three minutes apart: one restore for both.
	move := decides(1, 0)
	r.until("custodian one's release", func() bool { return r.did(1, audit_event.KindKeyReleaseAuthorized) })
	r.pass(3 * time.Minute)
	three := confirms(3, decides(3, 0))
	one := confirms(1, move)
	if !one.RestoredAt.Equal(three.RestoredAt) || one.KeyID != three.KeyID || string(one.KeyID) != gen0.KeyID || gone(1, one) {
		t.Fatalf("custodian one confirmed %+v, custodian three %+v; gone: %t", one, three, gone(1, one))
	}

	// Custodian one's ends, and it decides anew; custodian three's lives.
	r.pass(r.life() - 2*time.Minute)
	ended(1, one)
	move = decides(1, later)
	var old Released
	if later == 0 {
		old = confirms(1, move)
		if !old.RestoredAt.Equal(one.RestoredAt) || old.DecisionID == one.DecisionID || gone(1, old) {
			t.Fatalf("custodian one, its new decision on the same alarm, confirmed %+v; before %+v; gone: %t", old, one, gone(1, old))
		}
	} else {
		released := func() int { return kindsOf(r.custodians[0])[audit_event.KindKeyReleaseAuthorized] }
		r.until("custodian one's release under its new decision", func() bool { return released() == 2 })
		select {
		case got := <-move:
			t.Fatalf("custodian one's move, the restore of the alarm before still standing: %+v, %v", got.rep, got.err)
		case <-time.After(200 * time.Millisecond):
		}
	}

	// Custodian three's ends too: the server closes the restore, and what it
	// is given from then on it restores anew.
	r.pass(2*time.Minute + time.Second)
	restored := filepath.Join(restores, gen0.KeyID)
	r.until("the restore closed", func() bool { _, err := os.Stat(restored); return errors.Is(err, os.ErrNotExist) })
	if later == 0 {
		if !gone(1, old) {
			t.Fatal("the server closed the restore, and it is not told as gone")
		}
		ex, pr, err := Resume(r.executorConfig(1))
		must(t, err)
		if pr.Released == nil || *pr.Released != old {
			t.Fatalf("custodian one's log has the restore as %+v; it confirmed %+v", pr.Released, old)
		}
		move = carried(func() (Report, error) { return ex.CarryOutAgain(ctx, w.Observe) })
	}
	ended(3, three)
	again := map[int]Released{3: confirms(3, decides(3, later))}
	again[1] = confirms(1, move)
	if a, b := again[1], again[3]; !a.RestoredAt.Equal(b.RestoredAt) || !a.RestoredAt.After(one.RestoredAt) || a.BundleSHA256 != gen0.BundleSHA256 || gone(1, a) || gone(3, b) ||
		(later == 0 && a.DecisionID != old.DecisionID) || b.DecisionID == three.DecisionID {
		t.Fatalf("the restore done anew: custodian one confirmed %+v, custodian three %+v; before %+v and %+v", a, b, one, three)
	}
	for i, rel := range again {
		pr, err := ReadProgress(r.pol, r.custodians[i-1].audit.Events())
		must(t, err)
		if pr.Open == nil || pr.Open.DecisionID != rel.DecisionID || pr.Released == nil || *pr.Released != rel {
			t.Fatalf("custodian %d's log: open %+v, released %+v; it confirmed %+v", i, pr.Open, pr.Released, rel)
		}
	}

	// The server goes on from it, and the move is done.
	next, two := map[int]*Keeper{}, &keeperWords{keepers: map[string]*Keeper{}}
	for _, i := range []int{1, 3} {
		next[i] = r.turnKeeper(i, 1, 2)
		tend(t, next[i])
		two.answer(r.pol.Custody.Custodians[i-1].Endpoint, next[i])
	}
	r.primary(2, 1, restored, filepath.Join(r.outboxOf(1, 0), gen0.Bundle), two)
	r.heard(2, 1, next)
	r.wordsTaken(2, 1, next)
	first := r.sealed(2, 1, gen0.Generation+1)
	for i, rel := range again {
		ex, _, err := Resume(r.executorConfig(i))
		must(t, err)
		if cr, done, aside, err := ex.ContinueOnce(rel); err != nil || !done || aside != nil || cr.Generation != first.Generation {
			t.Fatalf("custodian %d records the move: %+v, done %t, set aside %+v, %v", i, cr, done, aside, err)
		}
		pr, err := ReadProgress(r.pol, r.custodians[i-1].audit.Events())
		must(t, err)
		if pr.Ring.Turn != 1 || pr.Ring.Primary != 2 || kindsOf(r.custodians[i-1])[audit_event.KindFailoverDecided] != 2 {
			t.Fatalf("custodian %d's log after the move: ring %+v, %v", i, pr.Ring, kindsOf(r.custodians[i-1]))
		}
	}
	if got := kinds(r.custodians[0].audit.Events()); !reflect.DeepEqual(got, want) {
		t.Fatalf("custodian one's log:\n%v\nwant\n%v", got, want)
	}
}

// A decision whose restore is gone ends as any open decision does: the
// operator's stop closes it, and so does the end of its life, its record
// saying that the restore it had confirmed was gone. With no decision open
// there is none to carry out again.
func TestRingExecutor_ADecisionWhoseRestoreIsGoneEnds(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	ctx := context.Background()
	gen := sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}
	primary := r.servers[0].watch.Measurement()
	unseen := func() *Trigger { return nil }

	ex, err := New(r.executorConfig(1))
	must(t, err)
	if rep, err := ex.CarryOutAgain(ctx, unseen); err == nil || rep.Status != StatusFailed || !strings.Contains(err.Error(), "no decision is open on this custodian's log") {
		t.Fatalf("with no decision open: %+v, %v", rep, err)
	}

	r.confirmedOn(c, "d-1", 3, primary, gen)
	c.stop = revocation.List{Serial: 2, StopAll: true, Reason: "incident review"}
	ex, _, err = Resume(r.executorConfig(1))
	must(t, err)
	rep, err := ex.CarryOutAgain(ctx, unseen)
	must(t, err)
	if rep.Status != StatusNotCompleted || !strings.Contains(rep.Error, "the operator's stop list serial 2 came after the restore of the move of turn 0 on fleet server 3 was confirmed") {
		t.Fatalf("under the operator's stop: %+v", rep)
	}

	c.stop = revocation.List{Serial: 3}
	r.confirmedOn(c, "d-2", 3, primary, gen)
	restoredAt := r.clock.Now().UTC()
	r.pass(r.life())
	ex, pr, err := Resume(r.executorConfig(1))
	must(t, err)
	rep, err = ex.CarryOutAgain(ctx, unseen)
	must(t, err)
	want := "the restore of generation 4 on fleet server 3, done at " + pr.Released.RestoredAt.Format(time.RFC3339) + " and confirmed, was gone before that server went on, and no other was confirmed within 15m0s of the decision: the move of turn 0 is not done"
	if rep.Status != StatusNotCompleted || !strings.Contains(rep.Error, want) || restoredAt.Before(pr.Released.RestoredAt) {
		t.Fatalf("at the end of its life: %+v", rep)
	}
	pr, err = ReadProgress(r.pol, c.audit.Events())
	must(t, err)
	if pr.Open != nil || pr.Released != nil || pr.Ring.Turn != 0 || kindsOf(c)[audit_event.KindFailoverNotCompleted] != 2 {
		t.Fatalf("after it: open %+v, released %+v, ring %+v", pr.Open, pr.Released, pr.Ring)
	}
}

// One decision of a ring confirms as many restores as its server did under
// it, one after another, and the last is the decision's; two records of one
// restore agree. A receipt of a restore done on another alarm is no word
// yet: it is Operational, where one of a policy of one standby is final.
func TestRing_TheRestoreConfirmedLastIsTheDecisions(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	was := sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64), KeyID: "gk-4"}
	now := sentinel.SealRecord{Generation: 5, BundleSHA256: strings.Repeat("5", 64), KeyID: "gk-5"}
	r.decided(c, "d-1", 0, 3)
	r.restoredThere(c, "d-1", was)
	r.pass(time.Minute)
	r.restoredThere(c, "d-1", now)
	pr, err := ReadProgress(r.pol, c.audit.Events())
	must(t, err)
	if pr.Open == nil || pr.Released == nil || pr.Released.Generation != 5 || pr.Released.BundleSHA256 != now.BundleSHA256 || pr.Released.DecisionID != "d-1" {
		t.Fatalf("a decision that confirmed two restores: open %+v, released %+v", pr.Open, pr.Released)
	}
	// The record of the last restore once more, and then of another bundle.
	events := c.audit.Events()
	last := events[len(events)-1]
	pr, err = ReadProgress(r.pol, append(events, last))
	must(t, err)
	if pr.Released == nil || pr.Released.Generation != 5 {
		t.Fatalf("one restore recorded twice: %+v", pr.Released)
	}
	last.Payload = []byte(strings.Replace(string(last.Payload), now.BundleSHA256, was.BundleSHA256, 1))
	if _, err = ReadProgress(r.pol, append(events, last)); err == nil || !strings.Contains(err.Error(), "which the log already holds as the restore of generation 5") {
		t.Fatalf("one restore recorded as of two bundles: %v", err)
	}

	ex, _, err := Resume(r.executorConfig(1))
	must(t, err)
	open := *pr.Open
	open.DecisionID, open.TriggerAt = "d-2", open.TriggerAt.Add(r.life()+time.Second)
	if err := ex.oneAlarm(open, events, "d-1"); !shared_errors.Is(err, shared_errors.CategoryOperational) || !strings.Contains(err.Error(), "the two are about two alarms") {
		t.Fatalf("two alarms of a turn of the ring: %v", err)
	}
	// The receipt of such a restore names this custodian's release under it.
	of := receipt.Release{Index: 1, DecisionID: "d-1", RequestID: "req-1", TokenID: "tok-1"}
	own := ex.ownRelease(open, events, []kms.AuthorizedRelease{{DecisionID: "d-1", RequestID: "req-1", TokenID: "tok-1"}}, "gk-5")
	if _, err := own(of); !shared_errors.Is(err, shared_errors.CategoryOperational) ||
		!strings.Contains(err.Error(), "what fleet server 3 restored on the first is no restore of this move: this custodian waits for the one done under the decisions open now") {
		t.Fatalf("the release a receipt of another alarm names: %v", err)
	}
	if err := ex.oneAlarm(open, events, ids.DecisionID("d-0")); err == nil || shared_errors.Is(err, shared_errors.CategoryOperational) {
		t.Fatalf("a decision that is not on the log: %v", err)
	}
}
