// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A later heartbeat of the sentinel's that the standby names, and that
// says the sentinel was stopped by its operator, stands the custodian down
// as its own watch would (finding A6-6): the sentinel's last word is that
// there is no failover. Under stopped_grace_seconds 0, for as long as the
// standby names it; under a grace, until the grace has passed since the
// custodian first learned of the stop, and then that word is the last —
// the stop is overdue. A custodian whose own trigger is the stop overdue
// has counted the grace already, and goes on at once. Standing down is no
// finding: the custodian has no word, and comes again. A later word that
// says a wire fired is the last word, as before.
func TestCustodians_ALaterWordThatSaysStoppedStandsTheCustodianDown(t *testing.T) {
	q := newQuorum(t)
	chain := q.compromised()
	tr := NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	if tr == nil {
		t.Fatal("no trigger")
	}
	// The custodian last saw the sentinel name generation 0, and fell
	// silent after it.
	silent := *tr
	silent.Kind, silent.Compromise = TriggerHeartbeatTimeout, nil
	silent.Heartbeat = &sentinel.Heartbeat{Seq: 1, Last: &sentinel.Link{Generation: 0, BundleSHA256: chain[0].BundleSHA256}}
	silent.At = chain[0].SealedAt
	// The standby's copy holds a later heartbeat, which says the sentinel
	// was stopped by its operator, and no report of a compromise.
	word := func(status string) {
		t.Helper()
		h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
		must(t, err)
		h.Status, h.Attestation, h.Signature = status, nil, nil
		h.Seq++
		h, err = sentinel.SignHeartbeat(h, q.sentinelKey)
		must(t, err)
		raw, err := json.Marshal(h)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(q.outbox, sentinel.HeartbeatFile), raw, 0o644))
	}
	report, err := os.ReadFile(filepath.Join(q.outbox, sentinel.CompromiseFile))
	must(t, err)
	if err := os.Remove(filepath.Join(q.outbox, sentinel.CompromiseFile)); err != nil {
		t.Fatal(err)
	}
	word(sentinel.StatusStopped)
	named, err := q.rest.Words(q.sentinelKey.Public())
	must(t, err)
	if len(named) != 1 || named[0].Name != sentinel.HeartbeatFile {
		t.Fatalf("the words the standby names: %+v", named)
	}
	ctx := context.Background()

	// Under a policy that honours a stop for as long as it stands.
	ex, err := q.executor(1)
	must(t, err)
	for range 2 {
		if _, _, err := ex.lastWord(ctx, silent, named); err == nil || !strings.Contains(err.Error(), "stopped by its operator") {
			t.Fatalf("a later word that says stopped, under no grace: %v", err)
		}
	}
	if _, err := ex.vouch(ctx, silent, kms.Named{KeyID: ids.KeyID(chain[1].KeyID), Words: named}); err == nil || finding(err) || !strings.Contains(err.Error(), "stopped by its operator") {
		t.Fatalf("a generation held while the custodian stands down: %v", err)
	}

	// Under a grace of a minute: no word within it, and the stop is the
	// last word after it.
	q.resign(func(p *Policy) { p.Triggers.StoppedGraceSeconds = 60 })
	ex, err = q.executor(1)
	must(t, err)
	if _, _, err := ex.lastWord(ctx, silent, named); err == nil || !strings.Contains(err.Error(), "standing down for") {
		t.Fatalf("within the grace: %v", err)
	}
	q.pass(61 * time.Second)
	last, at, err := ex.lastWord(ctx, silent, named)
	if err != nil || last.Generation != 1 || !at.After(chain[1].SealedAt) {
		t.Fatalf("after the grace: %+v at %s: %v", last, at, err)
	}
	// A later word that is not stopped ends the run of stops: a stop after
	// it is counted from when it is learned.
	word(sentinel.StatusWatching)
	named, err = q.rest.Words(q.sentinelKey.Public())
	must(t, err)
	if _, _, err := ex.lastWord(ctx, silent, named); err != nil {
		t.Fatalf("a later word that says watching: %v", err)
	}
	word(sentinel.StatusStopped)
	named, err = q.rest.Words(q.sentinelKey.Public())
	must(t, err)
	if _, _, err := ex.lastWord(ctx, silent, named); err == nil || !strings.Contains(err.Error(), "standing down for") {
		t.Fatalf("a stop after a word that was not one: %v", err)
	}
	// Beside a report of a compromise, which is the last word, a stop
	// stands nothing down.
	must(t, os.WriteFile(filepath.Join(q.outbox, sentinel.CompromiseFile), report, 0o644))
	both, err := q.rest.Words(q.sentinelKey.Public())
	must(t, err)
	if len(both) != 2 {
		t.Fatalf("the words the standby names: %+v", both)
	}
	if last, _, err := ex.lastWord(ctx, silent, both); err != nil || last.Generation != 1 {
		t.Fatalf("a stop beside a report of a compromise: %+v: %v", last, err)
	}
	must(t, os.Remove(filepath.Join(q.outbox, sentinel.CompromiseFile)))

	// A custodian whose own trigger is the stop overdue goes on at once.
	overdue := silent
	overdue.Kind = TriggerStoppedOverdue
	overdue.Heartbeat = &sentinel.Heartbeat{Seq: 1, Status: sentinel.StatusStopped, Last: &sentinel.Link{Generation: 0, BundleSHA256: chain[0].BundleSHA256}}
	ex, err = q.executor(1)
	must(t, err)
	if last, _, err := ex.lastWord(ctx, overdue, named); err != nil || last.Generation != 1 {
		t.Fatalf("its own trigger the stop overdue: %+v: %v", last, err)
	}

	// A later word that says a wire fired is the last word.
	word(sentinel.StatusCompromised)
	named, err = q.rest.Words(q.sentinelKey.Public())
	must(t, err)
	ex, err = q.executor(1)
	must(t, err)
	if last, _, err := ex.lastWord(ctx, silent, named); err != nil || last.Generation != 1 {
		t.Fatalf("a later word that says compromised: %+v: %v", last, err)
	}
}
