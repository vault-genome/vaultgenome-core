// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A log that cannot be read is no empty log: an executor is not built on
// one, nor taken up from one — its policy is not taken for one that carried
// out no failover —, and one whose log stops reading decides nothing on
// it: nothing is recorded, and the log's error is the answer.
func TestExecutor_ALogThatCannotBeReadIsNoEmptyLog(t *testing.T) {
	sPub, _ := operatorKey(t)
	_, op := operatorKey(t)
	signed, err := Sign(testPolicy(sPub), op)
	must(t, err)
	key, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	unread := errors.New("the log does not read")
	reads := false
	log := &memAudit{}
	cfg := Config{
		Policy: signed, Outbox: t.TempDir(), Escrow: key, Coordinator: &kms.Coordinator{}, Audit: log,
		Events: func() ([]audit_event.AuditEvent, error) {
			if !reads {
				return nil, unread
			}
			return log.read()
		},
		IDs: &seqIDs{}, Clock: shared_time.NewSystemClock(), Poll: time.Millisecond, ConfirmWait: time.Second,
	}
	if ex, err := New(cfg); ex != nil || !errors.Is(err, unread) {
		t.Fatalf("built on a log that does not read: executor %v, err %v", ex, err)
	}
	if ex, _, err := Resume(cfg); ex != nil || !errors.Is(err, unread) {
		t.Fatalf("taken up from a log that does not read: executor %v, err %v", ex, err)
	}
	reads = true
	ex, err := New(cfg)
	must(t, err)
	before := len(log.Events())
	reads = false
	if _, err := ex.Failover(context.Background(), Trigger{Kind: TriggerHeartbeatTimeout, At: time.Now(), ObservedAt: time.Now()}); !errors.Is(err, unread) {
		t.Fatalf("a failover on a log that does not read: %v", err)
	}
	if n := len(log.Events()); n != before {
		t.Fatalf("a failover on a log that does not read recorded %d events", n-before)
	}
}
