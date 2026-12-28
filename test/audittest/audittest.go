// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package audittest reads an audit log for the tests: a log a test cannot
// read fails the test. The product takes such a log's error for what it
// is (chain.Chain) — no reader of it takes a log it could not read for an
// empty one —, and a test that only looks at what a log holds says so in
// one call.
package audittest

import (
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
)

// Events is every event of log, in order; a log that cannot be read fails
// t.
func Events(t testing.TB, log interface {
	Events() ([]audit_event.AuditEvent, error)
}) []audit_event.AuditEvent {
	t.Helper()
	events, err := log.Events()
	if err != nil {
		t.Fatalf("the audit log could not be read: %v", err)
	}
	return events
}

// EventAt is the event of log at idx, and false when idx is out of range;
// a log that cannot be read fails t.
func EventAt(t testing.TB, log interface {
	EventAt(idx int) (audit_event.AuditEvent, bool, error)
}, idx int) (audit_event.AuditEvent, bool) {
	t.Helper()
	evt, ok, err := log.EventAt(idx)
	if err != nil {
		t.Fatalf("event %d of the audit log could not be read: %v", idx, err)
	}
	return evt, ok
}
