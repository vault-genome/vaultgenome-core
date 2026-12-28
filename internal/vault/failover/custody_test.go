// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel/sentineltest"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// toCustodians makes n custodians' escrow keys and returns the edit that
// sends a sentinel's keys to them in shares, threshold of n.
func toCustodians(t *testing.T, threshold, n int) func(*sentinel.Config) {
	t.Helper()
	pubs := make([]escrow.PublicKey, n)
	for i := range pubs {
		k, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		must(t, err)
		pubs[i] = k.PublicKey()
	}
	return func(c *sentinel.Config) {
		c.Escrow = escrow.PublicKey{}
		c.Custody = sentineltest.SilentCustody(t, threshold, pubs)
	}
}

// A release authority that is one authority holds no key of a generation
// dealt to custodians (ADR 0042): it sets the generation aside and says
// why, as it does a genome escrowed to another authority, and with
// nothing else to restore it declines on the record and no key moves.
func TestOneAuthorityReleasesNoKeyHeldInShares(t *testing.T) {
	d := newDrill(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	results := d.runSentinelAs(ctx, dirSource{d.state}, toCustodians(t, 2, 3))
	chain := d.waitChain(1)
	if chain[0].Custody == nil || chain[0].Schema != sentinel.SealSchemaV2 {
		t.Fatalf("record %+v", chain[0])
	}
	must(t, os.WriteFile(d.canary, []byte("touched"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	pol := d.policy()
	tr := NewWatcher(pol, d.outbox, time.Now, nil).Observe()
	if tr == nil || tr.Kind != TriggerCompromise {
		t.Fatalf("trigger %+v", tr)
	}

	choice, why, err := Choose(d.outbox, pol, *tr, escrowTag(d), nil)
	must(t, err)
	if !strings.Contains(why, "no genome in the verified chain was sealed by") || choice.Record.KeyID != "" {
		t.Fatalf("choice %+v: %q", choice.Record, why)
	}
	const reason = "the genome's key is held in shares by custodians: generation 0, 2 of 3"
	if len(choice.SetAside) != 1 || choice.SetAside[0].File != sentinel.RecordName(0) || !strings.Contains(choice.SetAside[0].Reason, reason) {
		t.Fatalf("set aside %+v", choice.SetAside)
	}

	ex, err := d.executor(pol)
	must(t, err)
	rep, err := ex.Failover(context.Background(), *tr)
	must(t, err)
	if rep.Status != StatusDeclined || rep.Genome != nil || rep.Decision.DecisionID != "" {
		t.Fatalf("report %+v", rep)
	}
	if len(rep.SetAside) != 1 || !strings.Contains(rep.SetAside[0].Reason, reason) {
		t.Fatalf("the report's set aside %+v", rep.SetAside)
	}
	if got := d.audit.actKinds(); len(got) != 1 || got[0] != audit_event.KindFailoverDecided {
		t.Fatalf("audit %v", got)
	}
	if entries, err := os.ReadDir(d.restores); err != nil || len(entries) != 0 {
		t.Fatalf("the standby restored %v (%v)", entries, err)
	}
}

// A chain that passed from this authority's escrow to custody: the
// generations dealt to custodians are set aside, each with its reason, and
// what this authority may still release is the newest generation whose
// key it holds — an older state, named as such in its report.
func TestOneAuthorityFallsBackToTheNewestKeyItHolds(t *testing.T) {
	d := newDrill(t)
	first, stopFirst := context.WithCancel(context.Background())
	results := d.runSentinel(first)
	d.waitChain(1)
	stopFirst()
	if res := <-results; res.Outcome != sentinel.OutcomeStopped {
		t.Fatalf("the first sentinel %+v", res)
	}

	// The operator moves the chain to custodians; the state moves on.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	results = d.runSentinelAs(ctx, dirSource{d.state}, toCustodians(t, 2, 3))
	writeModel(t, d.state, "weights v2", 1.5, -2)
	chain := d.waitChain(2)
	if chain[0].Custody != nil || chain[1].Custody == nil || chain[1].ParentBundleSHA256 != chain[0].BundleSHA256 {
		t.Fatalf("chain %+v", chain)
	}
	must(t, os.WriteFile(d.canary, []byte("touched"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	pol := d.policy()
	tr := NewWatcher(pol, d.outbox, time.Now, nil).Observe()
	if tr == nil || tr.Kind != TriggerCompromise {
		t.Fatalf("trigger %+v", tr)
	}

	choice, why, err := Choose(d.outbox, pol, *tr, escrowTag(d), nil)
	must(t, err)
	if why != "" || choice.Record.Generation != 0 || choice.Record.KeyID != chain[0].KeyID {
		t.Fatalf("choice %+v: %q", choice.Record, why)
	}
	if len(choice.SetAside) != 1 || choice.SetAside[0].File != sentinel.RecordName(1) ||
		!strings.Contains(choice.SetAside[0].Reason, "held in shares by custodians: generation 1, 2 of 3") {
		t.Fatalf("set aside %+v", choice.SetAside)
	}
	if choice.ChainEnd == nil || *choice.ChainEnd != 1 {
		t.Fatalf("chain end %v", choice.ChainEnd)
	}
}
