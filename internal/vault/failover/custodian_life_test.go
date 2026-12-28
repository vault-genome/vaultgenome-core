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
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// The life of a custodian's decision (ADR 0042, decision 5): what a
// custodian that is started again does with a decision that is open on its
// log, which of its releases a receipt may name, and what it does when the
// standby has let its share go.

// leftOpen has custodian i decide on the trigger and release its share,
// and stops it once the standby holds that share: its decision is open on
// its log. It returns the decision as the log records it.
func (q *quorum) leftOpen(i int, t Trigger) decidedPayload {
	q.t.Helper()
	ex, err := q.executor(i)
	must(q.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { _, err := ex.Failover(ctx, t); ended <- err }()
	// The release is on the custodian's record before its token leaves: the
	// share has arrived when the standby says it holds it.
	q.until("the custodian's share at the standby", func() bool {
		view, _ := q.receiver.CustodyView()
		for _, k := range view.Keys {
			for _, h := range k.Held {
				if h.Index == uint32(i) {
					return true
				}
			}
		}
		return false
	})
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		q.t.Fatalf("a run stopped after its release: %v", err)
	}
	var last decidedPayload
	for _, e := range q.custodians[i-1].audit.Events() {
		if e.Kind == audit_event.KindFailoverDecided {
			must(q.t, json.Unmarshal(e.Payload, &last))
		}
	}
	return last
}

// leftOpenAfter is leftOpen for a custodian that comes when the key is
// assembled already: it is stopped once its release is on its record and
// the standby has answered for it.
func (q *quorum) leftOpenAfter(i int, t Trigger) decidedPayload {
	q.t.Helper()
	q.noReceipt.Store(true)
	defer q.noReceipt.Store(false)
	ex, err := q.executor(i)
	must(q.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { _, err := ex.Failover(ctx, t); ended <- err }()
	// Its token has been taken when it asks for the receipt, which the
	// standby is kept from giving: that question is on its way by the
	// time its second look at the standby's word is.
	q.until("the custodian's release", func() bool { return q.did(i, audit_event.KindKeyReleaseAuthorized) })
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		q.t.Fatalf("a run stopped after its release: %v", err)
	}
	var last decidedPayload
	for _, e := range q.custodians[i-1].audit.Events() {
		if e.Kind == audit_event.KindFailoverDecided {
			must(q.t, json.Unmarshal(e.Payload, &last))
		}
	}
	return last
}

// restoreOf is custodian i's record of the confirmed restore.
func (q *quorum) restoreOf(i int) (out struct {
	DecisionID string           `json:"decision_id"`
	RequestID  string           `json:"request_id"`
	TokenID    string           `json:"token_id"`
	Custody    *receipt.Custody `json:"custody"`
	ShareUsed  *bool            `json:"share_used"`
}) {
	q.t.Helper()
	for _, e := range q.custodians[i-1].audit.Events() {
		if e.Kind == audit_event.KindCrossCloudRestoreCompleted {
			must(q.t, json.Unmarshal(e.Payload, &out))
			return out
		}
	}
	q.t.Fatalf("custodian %d recorded no restore", i)
	return out
}

// releasesOf is what custodian i's log records of its releases, the
// latest first.
func (q *quorum) releasesOf(i int) []kms.AuthorizedRelease {
	q.t.Helper()
	all, err := kms.AuthorizedReleases(q.custodians[i-1].audit.Events())
	must(q.t, err)
	return all
}

// A custodian that stopped between its decision and the standby's receipt
// is started again and takes the decision up from its log. The standby
// meanwhile assembled the key from the share it had released and another
// custodian's: the receipt is confirmed by the custodian's record of that
// release, with no trigger and no second release, and the policy is spent
// for it as for the other.
func TestCustodians_StartedAgainBeforeTheReceiptItConfirmsFromItsRecord(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	trigger := *NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	open := q.leftOpen(1, trigger)
	must(t, CheckNotSpent(q.pol, q.custodians[0].audit.Events()))

	reports, errs := q.run(3)
	if errs[0] != nil || reports[0].Status != StatusRestored {
		t.Fatalf("custodian three, with custodian one's share at the standby: %+v, %v", reports[0], errs[0])
	}

	ex, err := q.executor(1)
	must(t, err)
	looked := 0
	rep, ok, err := ex.TakeUp(context.Background(), func() *Trigger { looked++; return nil })
	if err != nil || !ok || rep.Status != StatusRestored || !rep.Custody.TakenUp || rep.Decision.DecisionID != open.DecisionID || !*rep.Custody.ShareUsed {
		t.Fatalf("a decision taken up with no trigger: %+v, ok %v, %v", rep, ok, err)
	}
	if looked == 0 {
		t.Fatal("the custodian did not look for a trigger")
	}
	if rep.Trigger != nil || rep.Timing != nil || len(rep.Custody.Released) != 0 {
		t.Fatalf("a run that saw no trigger and released nothing reports one: trigger %+v, timing %+v, released %v", rep.Trigger, rep.Timing, rep.Custody.Released)
	}
	rels := q.releasesOf(1)
	if len(rels) != 1 {
		t.Fatalf("custodian one released %d times; it released once, before it stopped", len(rels))
	}
	if rep.Release == nil || rep.Release.TokenID != rels[0].TokenID || rep.Release.AuditID != rels[0].AuditID || rep.Release.PolicyVersion == "" ||
		rep.Genome == nil || rep.Genome.KeyID != chain[1].KeyID || rep.Genome.TreeSHA256 == "" || rep.Restore == nil {
		t.Fatalf("the report of what was confirmed: release %+v, genome %+v", rep.Release, rep.Genome)
	}
	rec := q.restoreOf(1)
	if rec.DecisionID != string(open.DecisionID) || rec.TokenID != string(rels[0].TokenID) || !*rec.ShareUsed {
		t.Fatalf("the restore on custodian one's record: %+v", rec)
	}
	if err := CheckNotSpent(q.pol, q.custodians[0].audit.Events()); err == nil || !strings.Contains(err.Error(), "already carried out a failover") {
		t.Fatalf("a policy whose restore custodian one confirmed: %v", err)
	}

	// Run does the same by itself: custodian two, left with a decision
	// open and its share not needed any more, goes on with that decision
	// and confirms; it decides nothing anew.
	open2 := q.leftOpenAfter(2, trigger)
	ex2, err := q.executor(2)
	must(t, err)
	rep2, err := ex2.Run(context.Background())
	if err != nil || rep2.Status != StatusRestored || !rep2.Custody.TakenUp || rep2.Decision.DecisionID != open2.DecisionID || *rep2.Custody.ShareUsed {
		t.Fatalf("Run with a decision open on the log: %+v, %v", rep2, err)
	}
	if got := kindsOf(q.custodians[1])[audit_event.KindFailoverDecided]; got != 1 {
		t.Fatalf("custodian two decided %d times", got)
	}

	// With nothing open there is nothing to take up; the one release
	// authority has no such thing at all.
	if _, ok, err := ex.TakeUp(context.Background(), func() *Trigger { return nil }); ok || err != nil {
		t.Fatalf("taking up with the policy spent: ok %v, %v", ok, err)
	}
	fresh := newQuorum(t)
	fresh.compromised()
	ex3, err := fresh.executor(2)
	must(t, err)
	if _, ok, err := ex3.TakeUp(context.Background(), func() *Trigger { return nil }); ok || err != nil {
		t.Fatalf("taking up with nothing decided: ok %v, %v", ok, err)
	}
}

// Started again, a custodian releases its share anew only on a trigger it
// sees now. While it sees none it waits, and confirms nothing that is not
// there; when the trigger comes it releases under the decision it found —
// the same one — and the receipt that names its earlier release is its
// own: the standby had assembled the key before the second came.
func TestCustodians_StartedAgainItReleasesOnlyOnATriggerItSeesNow(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	trigger := *NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	open := q.leftOpen(1, trigger)
	first := q.releasesOf(1)[0]

	// Nobody else decides yet. The custodian is back and sees no trigger.
	ex, err := q.executor(1)
	must(t, err)
	var sees atomic.Bool
	type end struct {
		rep Report
		err error
	}
	ended := make(chan end, 1)
	go func() {
		rep, _, err := ex.TakeUp(context.Background(), func() *Trigger {
			if sees.Load() {
				return &trigger
			}
			return nil
		})
		ended <- end{rep, err}
	}()
	time.Sleep(200 * time.Millisecond)
	if n := len(q.releasesOf(1)); n != 1 {
		t.Fatalf("with no trigger in sight the custodian released %d times", n)
	}

	// Custodian three decides: the key is assembled from the share custodian
	// one released before it stopped. Then custodian one sees the trigger.
	reports, errs := q.run(3)
	if errs[0] != nil || reports[0].Status != StatusRestored {
		t.Fatalf("custodian three: %+v, %v", reports[0], errs[0])
	}
	select {
	case got := <-ended:
		// It confirmed by its record before it saw anything: that is right too.
		if got.err != nil || got.rep.Status != StatusRestored {
			t.Fatalf("custodian one: %+v, %v", got.rep, got.err)
		}
	case <-time.After(50 * time.Millisecond):
		sees.Store(true)
		got := <-ended
		if got.err != nil || got.rep.Status != StatusRestored || got.rep.Decision.DecisionID != open.DecisionID {
			t.Fatalf("custodian one with the trigger in sight: %+v, %v", got.rep, got.err)
		}
	}
	rec := q.restoreOf(1)
	if rec.DecisionID != string(open.DecisionID) || rec.TokenID != string(first.TokenID) || !*rec.ShareUsed {
		t.Fatalf("the restore on custodian one's record: %+v; the share came by its first release, %s", rec, first.TokenID)
	}
	if got := q.restored(chain[1].KeyID); got != "weights v2" {
		t.Fatalf("restored %q", got)
	}
}

// The receipt names the release the share came by. A custodian that is
// back, sees the trigger and releases again finds the key assembled from
// its earlier release: the newer release was checked and not needed, and
// the receipt is confirmed by the earlier one — under the decision that
// is open, with the token the share came by.
func TestCustodians_AReceiptMayNameAnEarlierReleaseUnderTheSameDecision(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.compromised()
	trigger := *NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	open := q.leftOpen(1, trigger)
	first := q.releasesOf(1)[0]
	reports, errs := q.run(3)
	if errs[0] != nil || reports[0].Status != StatusRestored {
		t.Fatalf("custodian three: %+v, %v", reports[0], errs[0])
	}
	// Receipts wait until custodian one has released again.
	q.noReceipt.Store(true)
	ex, err := q.executor(1)
	must(t, err)
	type end struct {
		rep Report
		err error
	}
	ended := make(chan end, 1)
	go func() { rep, err := ex.Failover(context.Background(), trigger); ended <- end{rep, err} }()
	q.until("custodian one's second release", func() bool { return len(q.releasesOf(1)) == 2 })
	q.noReceipt.Store(false)
	got := <-ended
	if got.err != nil || got.rep.Status != StatusRestored || !got.rep.Custody.TakenUp || got.rep.Decision.DecisionID != open.DecisionID || !*got.rep.Custody.ShareUsed {
		t.Fatalf("custodian one, released again: %+v, %v", got.rep, got.err)
	}
	second := q.releasesOf(1)[0]
	if second.TokenID == first.TokenID || second.DecisionID != first.DecisionID {
		t.Fatalf("the two releases: %+v and %+v", first, second)
	}
	rec := q.restoreOf(1)
	if rec.DecisionID != string(open.DecisionID) || rec.TokenID != string(first.TokenID) || rec.RequestID != string(first.RequestID) {
		t.Fatalf("the restore on record: %+v; the key was assembled from the first release, %s", rec, first.TokenID)
	}
	if got.rep.Release.TokenID != second.TokenID {
		t.Fatalf("the report's release %s; this run released %s", got.rep.Release.TokenID, second.TokenID)
	}
}

// A standby that has the key may take longer to restore than a decision
// lives. The custodians' decisions run out and are closed; the primary is
// still silent, so they decide again — and find the receipt of the key
// their earlier releases gave. Both decisions of each are about one
// alarm, the same word of the sentinel: the restore is this failover's,
// and is recorded under the decision that is open.
func TestCustodians_ARestoreThatOutlastsADecisionIsConfirmedUnderTheNext(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	q.noReceipt.Store(true)
	reports, errs := q.runThen(func() {
		// The standby restored: the tree and its receipt, which it keeps
		// on its disk before it would serve it.
		q.until("the standby's restore", func() bool {
			entries, err := os.ReadDir(q.restores)
			return err == nil && len(entries) == 2 && q.did(1, audit_event.KindKeyReleaseAuthorized) && q.did(3, audit_event.KindKeyReleaseAuthorized)
		})
		q.pass(q.life())
	}, 1, 3)
	var firstDecision [2]string
	for n, rep := range reports {
		if errs[n] != nil || rep.Status != StatusNotCompleted {
			t.Fatalf("custodian %d while the standby gives no receipt: %+v, %v", []int{1, 3}[n], rep, errs[n])
		}
		firstDecision[n] = string(rep.Decision.DecisionID)
	}
	// The standby had the key, and its restore goes on whatever the
	// custodians' decisions do.
	q.until("the standby's restored model", func() bool {
		_, err := os.Stat(filepath.Join(q.restores, chain[1].KeyID, "adapter", "adapter_model.safetensors"))
		return err == nil
	})
	if got := q.restored(chain[1].KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
	firstRelease := [2]kms.AuthorizedRelease{q.releasesOf(1)[0], q.releasesOf(3)[0]}

	q.noReceipt.Store(false)
	reports, errs = q.run(1, 3)
	for n, rep := range reports {
		i := []int{1, 3}[n]
		if errs[n] != nil || rep.Status != StatusRestored || rep.Custody.TakenUp || string(rep.Decision.DecisionID) == firstDecision[n] || !*rep.Custody.ShareUsed {
			t.Fatalf("custodian %d in the second pass: %+v, %v", i, rep, errs[n])
		}
		rec := q.restoreOf(i)
		if rec.DecisionID != string(rep.Decision.DecisionID) || rec.TokenID != string(firstRelease[n].TokenID) {
			t.Fatalf("custodian %d's record of the restore: %+v; decided again as %s, the share came by %s", i, rec, rep.Decision.DecisionID, firstRelease[n].TokenID)
		}
		kinds := kindsOf(q.custodians[i-1])
		if kinds[audit_event.KindFailoverDecided] != 2 || kinds[audit_event.KindFailoverNotCompleted] != 1 || kinds[audit_event.KindCrossCloudRestoreCompleted] != 1 {
			t.Fatalf("custodian %d's log: %v", i, kinds)
		}
		pr, err := ReadProgress(q.pol, q.custodians[i-1].audit.Events())
		if err != nil || !pr.Spent() || pr.DecisionID != rep.Decision.DecisionID || pr.Open != nil {
			t.Fatalf("custodian %d's progress: %+v, %v", i, pr, err)
		}
	}
}

// The other case: the custodians' decisions ran out, the standby restored
// all the same, and the sentinel spoke on — the primary was alive. A
// decision taken later, on a word the sentinel said more than a decision's
// life after the first, is about another alarm, and what the standby
// restored on the first is no restore of it. The custodian whose earlier
// release gave that key refuses the receipt, says why, and records no
// restore: moving to that standby takes the operator.
func TestCustodians_ARestoreFromAnEarlierAlarmIsNotThisFailovers(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	trigger := *NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	q.noReceipt.Store(true)
	_, errs := q.runThen(func() {
		// The standby restored: the tree and its receipt, which it keeps
		// on its disk before it would serve it.
		q.until("the standby's restore", func() bool {
			entries, err := os.ReadDir(q.restores)
			return err == nil && len(entries) == 2 && q.did(1, audit_event.KindKeyReleaseAuthorized) && q.did(3, audit_event.KindKeyReleaseAuthorized)
		})
		q.pass(q.life())
	}, 1, 3)
	must(t, errs[0])
	must(t, errs[1])
	q.noReceipt.Store(false)

	// The sentinel's word the next decision is taken on, by the sentinel's
	// own clock: within a decision's life of the first it is one alarm
	// still; a moment past it, another.
	for name, tc := range map[string]struct {
		custodian int
		later     time.Duration
		refused   bool
	}{
		"a word within a decision's life of the first": {1, q.life(), false},
		"a word past it": {3, q.life() + time.Second, true},
	} {
		later := trigger
		c := *trigger.Compromise
		c.DetectedAt = trigger.At.Add(tc.later)
		later.Compromise, later.At = &c, c.DetectedAt
		ex, err := q.executor(tc.custodian)
		must(t, err)
		rep, err := ex.Failover(context.Background(), later)
		restores := kindsOf(q.custodians[tc.custodian-1])[audit_event.KindCrossCloudRestoreCompleted]
		switch {
		case !tc.refused && (err != nil || rep.Status != StatusRestored || restores != 1):
			t.Errorf("%s: %+v, %v", name, rep, err)
		case tc.refused && (err == nil || rep.Status != StatusFailed || restores != 0 ||
			!strings.Contains(rep.Error, "the two are about two alarms") || !strings.Contains(rep.Error, "moving to it takes a new policy") || !strings.Contains(rep.Error, chain[1].KeyID)):
			t.Errorf("%s: %+v, %v", name, rep, err)
		}
		if tc.refused {
			must(t, CheckNotSpent(q.pol, q.custodians[tc.custodian-1].audit.Events()))
		}
	}
}

// forgetful is a standby whose unattested word says it holds no share of
// the key it is assembling: as one says that was started again. Once it
// remembers, its word is the standby's own.
type forgetful struct {
	StandbyReader
	asked     atomic.Int64
	remembers atomic.Bool
}

func (f *forgetful) FetchAssembling(ctx context.Context, endpoint string) (kms.Assembling, error) {
	f.asked.Add(1)
	at, err := f.StandbyReader.FetchAssembling(ctx, endpoint)
	if !f.remembers.Load() {
		at.Held = nil
	}
	return at, err
}

// A standby that was started again holds no share any more. A custodian
// whose decision is open sees, in the standby's unattested word, that its
// share is not there, and brings it again under the same decision — at a
// pace of its own, since anybody can say such a thing. A standby that
// holds the share is brought nothing.
func TestCustodians_AShareTheStandbyNoLongerHoldsIsBroughtAgain(t *testing.T) {
	// One custodian alone, for a while, in a drill of its own: its releases
	// as its log records them, how often it asked, the standby's view, and
	// the tokens that came to the standby whole: those it took and those it
	// refused.
	run := func(standby func(StandbyReader) StandbyReader, wait time.Duration) (rels []kms.AuthorizedRelease, asked int, held []crosscloud.HeldView, took, refused []string) {
		t.Helper()
		q := newQuorum(t, 1.5, -2)
		q.compromised()
		trigger := *NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
		var said *forgetful
		ex, err := q.executorWith(2, func(c *Config) {
			if standby != nil {
				c.Standby = standby(c.Standby)
				said, _ = c.Standby.(*forgetful)
			}
		})
		must(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		ended := make(chan error, 1)
		go func() { _, err := ex.Failover(ctx, trigger); ended <- err }()
		if said == nil {
			// A standby that says what it holds: the wait is watched from the
			// moment it holds the share, however long the release took.
			q.until("the custodian's share at the standby", func() bool {
				q.came.mu.Lock()
				defer q.came.mu.Unlock()
				return len(q.came.took) > 0
			})
		}
		time.Sleep(wait)
		if said != nil {
			// A custodian records a release before its token leaves, and a run
			// cut off between the two has one more on its log than the standby
			// has. The standby says what it holds as it is from now on; the run
			// ends once the standby holds the last release the custodian's log
			// records — a bring under way by then may still record one more,
			// which the end of the run cuts off.
			said.remembers.Store(true)
			q.until("the standby's holding the last release the custodian recorded", func() bool {
				rels := q.releasesOf(2)
				view, _ := q.receiver.CustodyView()
				return len(rels) > 0 && len(view.Keys) == 1 && len(view.Keys[0].Held) == 1 && view.Keys[0].Held[0].TokenID == string(rels[0].TokenID)
			})
		}
		cancel()
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Fatalf("a run stopped: %v", err)
		}
		if said != nil {
			asked = int(said.asked.Load())
		}
		took, refused = q.tokensCame()
		view, _ := q.receiver.CustodyView()
		if len(view.Keys) != 1 {
			t.Fatalf("the standby assembles %d keys, want 1: %+v", len(view.Keys), view)
		}
		return q.releasesOf(2), asked, view.Keys[0].Held, took, refused
	}

	// As it is, the standby holds the share: one release, however long it
	// is watched once the share came.
	if rels, _, held, took, refused := run(nil, 400*time.Millisecond); len(rels) != 1 || len(took) != 1 || len(held) != 1 || held[0].TokenID != cameAsReleased(t, rels, took, refused) {
		t.Fatalf("a share the standby holds was released %d times, and taken %d times; the standby holds %+v", len(rels), len(took), held)
	}
	// It says it holds none: the share comes again, and each time after
	// twice the wait — at once, then 20 ms on, 40, 80, 160, 320, 640 and
	// 1280: in two seconds no more than eight times, however fast the
	// machine, where a share brought at every look would come many more.
	rels, asked, held, took, refused := run(func(s StandbyReader) StandbyReader { return &forgetful{StandbyReader: s} }, 2*time.Second)
	if n := len(rels); n < 3 || n > 9 || asked < n-1 {
		t.Fatalf("a share the standby says it does not hold: %d releases in two seconds of 20 ms polls, asked %d times", n, asked)
	}
	for _, r := range rels {
		if r.DecisionID != rels[0].DecisionID {
			t.Fatalf("the share was brought again under another decision: %+v", rels)
		}
	}
	// The standby keeps one share of a custodian: the last that came, in
	// place of each before it. What came is what the custodian released,
	// in its order — the newest release on its record too, unless the run
	// was cut off after the record and before the token left.
	if last := cameAsReleased(t, rels, took, refused); len(held) != 1 || held[0].Index != 2 || held[0].TokenID != last {
		t.Fatalf("the standby holds %+v; the last that came is %s", held, last)
	}
}

// nameless is a standby whose unattested word names no key: as one says
// that was started again and has answered no handshake since.
type nameless struct {
	StandbyReader
	asked atomic.Int64
}

func (n *nameless) FetchAssembling(context.Context, string) (kms.Assembling, error) {
	n.asked.Add(1)
	return kms.Assembling{}, nil
}

// A standby that was started again in the middle of a restore has no key,
// no share and no name for what it is assembling: it names one at its next
// handshake, and until a custodian comes there is none. The custodians
// whose shares gave the key have all released, and none of them has a
// reason of its own to come. So a custodian whose decision is open, and
// that sees the standby name nothing, comes again and answers anew for
// whatever the standby then names — at a pace of its own, since anybody
// can say such a thing.
func TestCustodians_AStandbyThatNamesNothingIsComeToAgain(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.compromised()
	trigger := *NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	var said *nameless
	ex, err := q.executorWith(2, func(c *Config) {
		said = &nameless{StandbyReader: c.Standby}
		c.Standby = said
	})
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { _, err := ex.Failover(ctx, trigger); ended <- err }()
	time.Sleep(2 * time.Second)
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the run stopped: %v", err)
	}
	// At once, then 20 ms on, 40, 80, 160, 320, 640 and 1280: in two
	// seconds no more than eight times again, however fast the machine.
	rels := q.releasesOf(2)
	if n := len(rels); n < 3 || n > 9 || int(said.asked.Load()) < n-1 {
		t.Fatalf("a standby that names no key was brought this custodian's share %d times in two seconds of 20 ms polls, asked %d times", n, said.asked.Load())
	}
	for _, r := range rels {
		if r.DecisionID != rels[0].DecisionID {
			t.Fatalf("the share was brought again under another decision: %+v", rels)
		}
	}
	// The standby keeps the last share that came, in place of each before
	// it; what came is what the custodian released — the newest release on
	// its record too, unless the run was cut off after the record and
	// before the token left.
	took, refused := q.tokensCame()
	last := cameAsReleased(t, rels, took, refused)
	view, _ := q.receiver.CustodyView()
	if len(view.Keys) != 1 {
		t.Fatalf("the standby assembles %d keys, want 1: %+v", len(view.Keys), view)
	}
	if held := view.Keys[0].Held; len(held) != 1 || held[0].Index != 2 || held[0].TokenID != last {
		t.Fatalf("the standby holds %+v; the last that came is %s", held, last)
	}
}

// strewn is a standby one file of whose copy of the outbox comes spoiled
// the first few times it is asked for: the way to that copy is not
// attested, and what comes by it is not always what the standby holds.
type strewn struct {
	StandbyReader
	file string
	left atomic.Int64 // how many more times the file comes spoiled
}

func (f *strewn) FetchOutboxFile(ctx context.Context, endpoint, name string, limit int64) ([]byte, error) {
	if name == f.file && f.left.Add(-1) >= 0 {
		return []byte(`{"schema":"vault-genome/seal-record/v2","generation":1}`), nil
	}
	return f.StandbyReader.FetchOutboxFile(ctx, endpoint, name, limit)
}

// silentMaker verifies as the verifier it wraps does, and for the first
// few reports of one piece of Evidence says what a verifier says when the
// maker of the chip did not answer.
type silentMaker struct {
	tee.Verifier
	evidence []byte
	left     atomic.Int64
}

func (v *silentMaker) Verify(ev tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	if bytes.Equal(ev, v.evidence) && v.left.Add(-1) >= 0 {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "gcp-sev: fetch VCEK", fmt.Errorf("%w: AMD KDS returned HTTP 503", tee.ErrUnreachable))
	}
	return v.Verifier.Verify(ev, nonce)
}

// A generation a custodian could not hold to its checks is not one it has
// found wanting. Bytes that came by the way to the standby's copy of the
// outbox and are not the sentinel's say nothing of the generation; nor
// does a chip's maker that did not answer. The custodian has no word on
// the generation then: it releases nothing, refuses nothing, and comes
// again. When it can check, it vouches and releases, under the same
// decision.
func TestCustodians_AGenerationThatCouldNotBeCheckedIsComeBackTo(t *testing.T) {
	// The two custodians that are left fail over; custodian two is the one
	// that cannot check at first. Its record afterwards: three tries that
	// released nothing, each with why, then the release — one decision.
	failOver := func(t *testing.T, q *quorum, chain []sentinel.SealRecord, two func(*Config)) {
		t.Helper()
		ex2, err := q.executorWith(2, two)
		must(t, err)
		ex3, err := q.executor(3)
		must(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		type ended struct {
			rep Report
			err error
		}
		done := make(chan ended, 2)
		for _, ex := range []*Executor{ex2, ex3} {
			go func(ex *Executor) {
				rep, err := ex.Run(ctx)
				done <- ended{rep, err}
			}(ex)
		}
		for range 2 {
			select {
			case got := <-done:
				if got.err != nil || got.rep.Status != StatusRestored || got.rep.Genome.KeyID != chain[1].KeyID || !*got.rep.Custody.ShareUsed {
					t.Fatalf("report %+v custody %+v: %v", got.rep, got.rep.Custody, got.err)
				}
			case <-time.After(10 * time.Second):
				cancel()
				<-done
				<-done
				t.Fatalf("no restore in ten seconds: custodian two, which could not check the generation three times, did not come again; its record %v", kindsOf(q.custodians[1]))
			}
		}
		kinds := kindsOf(q.custodians[1])
		if kinds[audit_event.KindKeyReleaseDenied] != 3 || kinds[audit_event.KindKeyReleaseAuthorized] != 1 || kinds[audit_event.KindFailoverDecided] != 1 {
			t.Fatalf("custodian two's record: %v", kinds)
		}
		for _, ev := range q.custodians[1].audit.Events() {
			if ev.Kind == audit_event.KindKeyReleaseDenied && !strings.Contains(string(ev.Payload), "no share of key") {
				t.Fatalf("a try that released nothing does not say so: %s", ev.Payload)
			}
		}
		if got := q.restored(chain[1].KeyID); got != "weights v2" {
			t.Fatalf("the standby restored %q", got)
		}
	}

	t.Run("a record that came spoiled", func(t *testing.T) {
		q := newQuorum(t, 1.5, -2)
		results := q.sentinel(context.Background())
		q.waitChain(1)
		q.until("a heartbeat that names generation 0", func() bool {
			h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
			return err == nil && h.Last != nil && h.Last.Generation == 0
		})
		// Custodian two's copy is behind: it takes generation 1's record
		// from the standby.
		behind := t.TempDir()
		for _, name := range []string{sentinel.RecordName(0), sentinel.SharesName(0), sentinel.HeartbeatFile} {
			raw, err := os.ReadFile(filepath.Join(q.outbox, name))
			must(t, err)
			must(t, os.WriteFile(filepath.Join(behind, name), raw, 0o644))
		}
		q.custodians[1].outbox = behind
		writeModel(t, q.state, "weights v2", 1.5, -2)
		chain := q.waitChain(2)
		must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
		<-results
		failOver(t, q, chain, func(c *Config) {
			way := &strewn{StandbyReader: c.Standby, file: sentinel.RecordName(1)}
			way.left.Store(3)
			c.Standby = way
		})
	})

	t.Run("the maker of the primary's chip does not answer", func(t *testing.T) {
		q := newQuorum(t, 1.5, -2)
		var err error
		q.chip, err = tee.NewSimulated([]byte("primary-v1"), bytes.Repeat([]byte{6}, 32))
		must(t, err)
		q.resign(func(p *Policy) {
			p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(q.chip.Measurement())}, AttestorPublicKey: q.chip.PublicKey()}
		})
		chain := q.compromised()
		failOver(t, q, chain, func(c *Config) {
			maker := &silentMaker{Verifier: c.Primary, evidence: chain[1].Attestation.Evidence}
			maker.left.Store(3)
			c.Primary = maker
		})
	})
}
