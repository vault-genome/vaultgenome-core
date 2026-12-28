// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// faultsOn are the faults on a custodian's log, in its order.
func faultsOn(t *testing.T, c *custodian) []custodyFaultPayload {
	t.Helper()
	var out []custodyFaultPayload
	for _, e := range c.audit.Events() {
		if e.Kind == audit_event.KindCustodyFault {
			var p custodyFaultPayload
			must(t, json.Unmarshal(e.Payload, &p))
			out = append(out, p)
		}
	}
	return out
}

// What a custodian's keeper found of its share at a pass, the custodian
// finds again when it opens the envelope at a failover: it is one fault,
// and it is on its log once. The custodian says it in its log both times,
// refuses the generation, and the two others give the key.
func TestCustodians_AFaultItsKeeperFoundIsOnItsLogOnce(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	q.spoiledCopy(2, 1)
	c2 := q.custodians[1]

	// Its keeper's pass, before any decision: the share of generation 1
	// does not open, and that is on its log.
	tend(t, q.keeper(2, shared_time.NewSystemClock()))
	found := faultsOn(t, c2)
	if len(found) != 1 || found[0].Generation != 1 || string(found[0].KeyID) != chain[1].KeyID || !strings.Contains(found[0].Reason, "open share 2") {
		t.Fatalf("the faults on custodian two's log after its keeper's pass: %+v", found)
	}

	reports, errs := q.runThen(func() {
		q.until("the restore by the two whose shares check", func() bool {
			return q.did(1, audit_event.KindCrossCloudRestoreCompleted) && q.did(3, audit_event.KindCrossCloudRestoreCompleted) && q.counts(chain[1].KeyID, 2)
		})
		q.pass(q.life())
	}, 1, 2, 3)
	for _, n := range []int{0, 2} {
		must(t, errs[n])
		if reports[n].Status != StatusRestored || reports[n].Genome.KeyID != chain[1].KeyID {
			t.Fatalf("custodian %d: report %+v", n+1, reports[n])
		}
	}
	if errs[1] != nil || reports[1].Status != StatusNotCompleted || len(reports[1].Custody.Released) != 0 {
		t.Fatalf("the custodian whose share does not open: %+v, %v", reports[1], errs[1])
	}
	// It found the fault again, said so, and refused — and its log holds
	// the fault once, as its keeper recorded it.
	if log := c2.log.String(); !strings.Contains(log, "this custodian's share does not check") {
		t.Fatalf("custodian two does not say at the failover that its share does not check:\n%s", log)
	}
	if !q.did(2, audit_event.KindKeyReleaseDenied) {
		t.Fatalf("custodian two's log holds no release denied: %v", c2.audit.kinds())
	}
	after := faultsOn(t, c2)
	if len(after) != 1 || after[0] != found[0] {
		t.Fatalf("the faults on custodian two's log after the failover: %+v; before it: %+v", after, found)
	}
}

// And the other way about: what a custodian found when it opened its
// envelope at a failover — on its log with the reason whole —, its keeper
// finds again at its next pass, and it is one fault: on the log once, and
// in the custodian's word with a reason no longer than a word carries.
func TestCustodians_AFaultFoundAtAFailoverIsOnItsLogOnce(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	q.spoiledCopy(2, 1)
	c2 := q.custodians[1]
	ex, err := q.executor(2)
	must(t, err)
	tr := NewWatcher(q.pol, c2.outbox, time.Now, nil).Observe()
	if tr == nil {
		t.Fatal("no trigger")
	}
	if _, err := ex.vouchKey(context.Background(), *tr, ids.KeyID(chain[1].KeyID)); err == nil || !finding(err) {
		t.Fatalf("a share that does not open, at a failover: %v", err)
	}
	found := faultsOn(t, c2)
	if len(found) != 1 || found[0].Generation != 1 || len(found[0].Reason) <= sentinel.MaxWordFaultReason {
		t.Fatalf("the faults on custodian two's log after the failover found one, its reason whole: %+v", found)
	}
	// Its keeper's pass, started after that: the fault is the one on the
	// log.
	k := q.keeper(2, shared_time.NewSystemClock())
	tend(t, k)
	if after := faultsOn(t, c2); len(after) != 1 || after[0] != found[0] {
		t.Fatalf("the faults on custodian two's log after its keeper's pass: %+v; before it: %+v", after, found)
	}
	w := wordOf(t, k.Word())
	if len(w.Faults) != 1 || w.Faults[0].Generation != 1 || len(w.Faults[0].Reason) != sentinel.MaxWordFaultReason || !strings.HasPrefix(found[0].Reason, w.Faults[0].Reason) {
		t.Fatalf("custodian two's word after its keeper's pass: %+v", w.Faults)
	}
}

// A fault on a custodian's log that is not the one it finds — of another
// genome key, of another sentinel's dealing, or for another reason — is
// another fault: what it finds at the failover is recorded beside them.
func TestCustodians_AnotherFaultOnItsLogIsNotTheOneItFinds(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	q.spoiledCopy(2, 1)
	c2 := q.custodians[1]
	// What custodian two will find when it opens its envelope.
	rec, _, err := sentinel.ReadRecord(c2.outbox, 1, q.sentinelKey.Public())
	must(t, err)
	doc, err := sentinel.CheckShares(c2.outbox, rec)
	must(t, err)
	_, opening := openShare(q.store(c2), doc, 2)
	if opening == nil || !strings.Contains(opening.Error(), "open share 2") {
		t.Fatalf("custodian two's envelope of generation 1 opens, or does not for another reason: %v", opening)
	}
	_, sid := q.pol.Sentinel()
	finds := custodyFaultPayload{PolicySerial: q.pol.Serial, Sentinel: sid, Index: 2, Generation: 1, KeyID: ids.KeyID(rec.KeyID),
		Sharing: rec.Custody.Commitments.ID(), Reason: opening.Error()}
	others := map[string]custodyFaultPayload{
		"of another genome key":         finds,
		"of another sentinel's dealing": finds,
		"for another reason":            finds,
	}
	for name, p := range others {
		switch name {
		case "of another genome key":
			p.KeyID = ids.KeyID(chain[0].KeyID)
		case "of another sentinel's dealing":
			p.Sentinel = "sentinel-0000000000000000"
		case "for another reason":
			p.Reason = "share 2 of " + rec.KeyID + " does not check against the commitments"
		}
		p.FoundAt = time.Now().UTC()
		raw, err := json.Marshal(p)
		must(t, err)
		_, err = c2.audit.Emit(audit_event.KindCustodyFault, raw, "", "", "")
		must(t, err)
	}
	before := faultsOn(t, c2)

	_, errs := q.runThen(func() {
		q.until("the restore by the two whose shares check", func() bool {
			return q.did(1, audit_event.KindCrossCloudRestoreCompleted) && q.did(3, audit_event.KindCrossCloudRestoreCompleted) && q.counts(chain[1].KeyID, 2)
		})
		q.pass(q.life())
	}, 1, 2, 3)
	for n := range errs {
		must(t, errs[n])
	}
	after := faultsOn(t, c2)
	if len(before) != 3 || len(after) != 4 {
		t.Fatalf("custodian two's log held %d faults that are not the one it found, and holds %d after the failover; want 3 and 4:\n%+v", len(before), len(after), after)
	}
	if got := after[3]; got.Sentinel != finds.Sentinel || got.KeyID != finds.KeyID || got.Reason != finds.Reason || got.Generation != 1 || got.Index != 2 {
		t.Fatalf("the fault custodian two recorded at the failover: %+v; it found %+v", got, finds)
	}
}

// Two records are one fault as far as a word carries a reason: a keeper
// records a reason cut to that, and the custodian finds it whole.
func TestExecutor_AFaultIsTheSameAsFarAsAWordCarriesItsReason(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	c2 := q.custodians[1]
	ex, err := q.executor(2)
	must(t, err)
	onRecord := func(fault custodyFaultPayload) bool {
		t.Helper()
		on, err := ex.faultOnRecord(fault)
		must(t, err)
		return on
	}
	_, sid := q.pol.Sentinel()
	long := strings.Repeat("the envelope does not open under the key it names; ", 12)
	if len(long) <= sentinel.MaxWordFaultReason {
		t.Fatalf("the reason of this test is %d bytes, no longer than a word carries", len(long))
	}
	found := custodyFaultPayload{PolicySerial: q.pol.Serial, Sentinel: sid, Index: 2, Generation: 1, KeyID: ids.KeyID(chain[1].KeyID),
		Sharing: chain[1].Custody.Commitments.ID(), Reason: long, FoundAt: time.Now().UTC()}
	if onRecord(found) {
		t.Fatal("a fault is on a log that holds none")
	}
	kept := found
	kept.Reason = bounded(long)
	raw, err := json.Marshal(kept)
	must(t, err)
	_, err = c2.audit.Emit(audit_event.KindCustodyFault, raw, "", "", "")
	must(t, err)
	if !onRecord(found) {
		t.Fatal("the fault a keeper recorded, its reason cut to what a word carries, is not the fault found with the reason whole")
	}
	beyond := found
	beyond.Reason = long + "and something past what a word carries"
	if !onRecord(beyond) {
		t.Fatal("two reasons that are one as far as a word carries them are two faults")
	}
	within := found
	within.Reason = "x" + long
	if onRecord(within) {
		t.Fatal("a fault for another reason is taken for the one on the log")
	}
}
