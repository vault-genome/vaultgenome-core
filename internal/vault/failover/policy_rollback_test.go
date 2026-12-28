// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A newer policy serial retires the older ones, by whatever record on the
// host's log shows it ran under one (finding A6-8): what it decided —
// either decision —, a decision it closed, a share it held, a key it
// destroyed, a fault it found, the chain it took for the one that goes
// on, and its start under a policy. A host started again with an older
// signed policy file is refused, by the record that shows the newer,
// whether it is the one release authority or a custodian. The hearing's
// records name no policy the host ran under — one can carry the serial of
// an operator's list —, and a record of an older serial retires nothing.
func TestAHostThatRanUnderANewerPolicyRefusesAnOlderOne(t *testing.T) {
	_, op := operatorKey(t)
	pPub, _ := operatorKey(t)
	one, err := Sign(testPolicy(pPub), op)
	must(t, err)
	q := newQuorum(t)
	if one.Serial != 7 || q.pol.Serial != 7 || q.pol.Custody == nil {
		t.Fatalf("the policies: %d and %d", one.Serial, q.pol.Serial)
	}
	under := func(serial uint64) map[string]any { return map[string]any{"policy_serial": serial} }
	for _, p := range []Policy{one, q.pol} {
		for name, tc := range map[string]struct {
			event   audit_event.AuditEvent
			refused bool
		}{
			"a start under serial 9":                    {eventOf(t, 3, audit_event.KindPolicyInForce, under(9)), true},
			"a trigger declined under serial 9":         {eventOf(t, 3, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionDeclined, PolicySerial: 9}), true},
			"a decision closed under serial 9":          {eventOf(t, 3, audit_event.KindFailoverNotCompleted, under(9)), true},
			"a share held under serial 9":               {eventOf(t, 3, audit_event.KindKeyShareHeld, under(9)), true},
			"a key destroyed under serial 9":            {eventOf(t, 3, audit_event.KindKeyShareDestroyed, under(9)), true},
			"a fault found under serial 9":              {eventOf(t, 3, audit_event.KindCustodyFault, under(9)), true},
			"a chain taken under serial 9":              {eventOf(t, 3, audit_event.KindChainContinued, under(9)), true},
			"a custodian held lost under serial 9":      {eventOf(t, 3, audit_event.KindCustodianLost, under(9)), false},
			"a share held under serial 5":               {eventOf(t, 3, audit_event.KindKeyShareHeld, under(5)), false},
			"a start under serial 7, the policy itself": {eventOf(t, 3, audit_event.KindPolicyInForce, under(7)), false},
		} {
			log := []audit_event.AuditEvent{eventOf(t, 1, audit_event.KindKeyShareHeld, under(7)), tc.event}
			for check, err := range map[string]error{"CheckNotSpent": CheckNotSpent(p, log), "ReadProgress": func() error { _, err := ReadProgress(p, log); return err }()} {
				switch {
				case tc.refused && (err == nil || !strings.Contains(err.Error(), "policy serial 7 is older than serial 9 already applied in the audit log (audit event evt-3, "+string(tc.event.Kind)+"; rollback refused)")):
					t.Errorf("custodians %v, %s, %s: %v", p.Custody != nil, name, check, err)
				case !tc.refused && err != nil:
					t.Errorf("custodians %v, %s, %s refused: %v", p.Custody != nil, name, check, err)
				}
			}
		}
	}
}

// A host started under a policy records that it was, the first time its
// log names that policy so, and a start under an older one is refused by
// that record from then on — even when the host did nothing else under
// the newer one, as a quiet host does for weeks (finding A6-8). A start
// under the same policy again records nothing more; one under another policy
// of the same serial does, for the log has each by its digest. So for the one
// release authority and for a custodian.
func TestAStartUnderAPolicyIsOnTheRecord(t *testing.T) {
	_, op := operatorKey(t)
	pPub, _ := operatorKey(t)
	older, err := Sign(testPolicy(pPub), op)
	must(t, err)
	p := testPolicy(pPub)
	p.Serial = 9
	newer, err := Sign(p, op)
	must(t, err)
	key, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	log := &memAudit{}
	config := func(p Policy) Config {
		return Config{Policy: p, Outbox: t.TempDir(), Escrow: key, Coordinator: &kms.Coordinator{}, Audit: log, Events: log.read, IDs: &seqIDs{},
			Clock: shared_time.NewSystemClock(), Poll: time.Millisecond, ConfirmWait: time.Second}
	}
	starts := func(kinds []audit_event.Kind) (n int) {
		for _, k := range kinds {
			if k == audit_event.KindPolicyInForce {
				n++
			}
		}
		return n
	}
	for range 2 {
		if _, err := New(config(newer)); err != nil {
			t.Fatalf("the one authority under serial 9: %v", err)
		}
	}
	if got := log.kinds(); len(got) != 1 || starts(got) != 1 {
		t.Fatalf("two starts under one policy: %v", got)
	}
	if _, err := New(config(older)); err == nil || !strings.Contains(err.Error(), "policy serial 7 is older than serial 9 already applied in the audit log (audit event") {
		t.Fatalf("the one authority started again under serial 7: %v", err)
	}
	p.Reason = "signed anew under the serial of another"
	other, err := Sign(p, op)
	must(t, err)
	if _, err := New(config(other)); err != nil {
		t.Fatalf("the one authority under another policy of serial 9: %v", err)
	}
	if got := log.kinds(); len(got) != 2 || starts(got) != 2 {
		t.Fatalf("a start under each of two policies of one serial: %v", got)
	}

	q := newQuorum(t)
	if _, err := q.executor(1); err != nil {
		t.Fatalf("custodian one under serial 7: %v", err)
	}
	q.resign(func(p *Policy) { p.Serial = 9 })
	if _, err := q.executor(1); err != nil {
		t.Fatalf("custodian one under serial 9: %v", err)
	}
	if got := starts(q.custodians[0].audit.kinds()); got != 2 {
		t.Fatalf("custodian one's log holds %d starts under a policy; it was started under two", got)
	}
	q.resign(func(p *Policy) { p.Serial = 7 })
	if _, err := q.executor(1); err == nil || !strings.Contains(err.Error(), "policy serial 7 is older than serial 9 already applied in the audit log") {
		t.Fatalf("custodian one started again under serial 7: %v", err)
	}
}
