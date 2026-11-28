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
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// stale is the verifier of the primary's chip as a failover long after a
// generation was sealed may find it: the maker answers for none of the
// reports of then — the certificate of the chip's key has run out, or the
// TCB the verifier accepts was raised since —, and what a report claims is
// read as the verifier it wraps reads it (tee.Claimer).
type stale struct{ tee.Verifier }

func (stale) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, errors.New("the certificate of the chip's key has run out")
}

func (s stale) Claimed(ev tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	return tee.ClaimerOf(s.Verifier).Claimed(ev, nonce)
}

// The record of a generation a custodian took its share by is held, at a
// failover, to the custodian's own log (finding N10; ADR 0042, "What a later
// reader cannot check"). Custodians 1 and 3 take their shares of
// generations 0 and 1 between failovers, each holding the records' reports
// to the primary's chip as it reads them; custodian 2 takes none. The
// primary is compromised, and by then the maker of its chip answers for
// none of the reports of before. Custodian 1 vouches for generation 1: its
// log names the record it took its share by, and the record is held to that
// log and to what its report claims. Custodian 2, which took nothing, holds
// the record to its report as the failover finds it, and refuses it — the
// limit. Under a policy that no longer pins the measurement the report
// claims, custodian 1 refuses it too: what the report claims is held to the
// pin of the policy it vouches under. And the log names that record, in
// those bytes: the same generation in any other byte, or a log record made
// before records were named, names none.
func TestCustodians_TheRecordATakenShareCameByIsHeldToTheLog(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	var err error
	q.chip, err = tee.NewSimulated([]byte("primary-v1"), bytes.Repeat([]byte{6}, 32))
	must(t, err)
	pin := func(m tee.Measurement) {
		q.resign(func(p *Policy) {
			p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(m)}, AttestorPublicKey: q.chip.PublicKey()}
		})
	}
	pin(q.chip.Measurement())
	ks := q.keepers(shared_time.NewSystemClock())
	ks[1] = nil // custodian 2 takes no share between failovers
	tend(t, ks[0], ks[2])
	results := q.sentinel(context.Background())
	q.next(ks, 1, "weights v1")
	tend(t, ks[0], ks[2])
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks[0], ks[2])
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised || res.Last == nil || res.Last.Generation != gen1.Generation {
		t.Fatalf("sentinel %+v", res)
	}
	verifier := tee.NewSimulatedVerifier(q.chip.PublicKey(), q.chip.Measurement())
	tr := NewWatcher(q.pol, q.outbox, time.Now, verifier).Observe()
	if tr == nil || len(tr.PrimaryMeasurement) == 0 {
		t.Fatalf("trigger %+v", tr)
	}
	kid := ids.KeyID(gen1.KeyID)
	if !tookByLog(q.custodians[0].audit.Events(), gen1) || !ks[0].TookBy(gen1) {
		t.Fatal("custodian 1's log does not name the record it took its share of generation 1 by")
	}
	// Started again, its keeper reads that from its log.
	again := q.keeper(1, shared_time.NewSystemClock())
	tend(t, again)
	if !again.TookBy(gen1) {
		t.Fatal("custodian 1's keeper, started again, does not read from its log the record it took its share of generation 1 by")
	}
	if tookByLog(q.custodians[1].audit.Events(), gen1) {
		t.Fatal("custodian 2's log names a record it took nothing by")
	}
	then := func(c *Config) { c.Primary = stale{verifier} }

	one, err := q.executorWith(1, then)
	must(t, err)
	if _, err := one.vouchKey(context.Background(), *tr, kid); err != nil {
		t.Fatalf("custodian 1, of the record it took its share by, the chip's maker answering for none of the reports of then: %v", err)
	}
	two, err := q.executorWith(2, then)
	must(t, err)
	if _, err := two.vouchKey(context.Background(), *tr, kid); err == nil || !strings.Contains(err.Error(), "the certificate of the chip's key has run out") || !finding(err) {
		t.Fatalf("custodian 2, of a record it took nothing by: %v", err)
	}

	pin(bytes.Repeat([]byte{0x5a}, len(q.chip.Measurement())))
	one, err = q.executorWith(1, then)
	must(t, err)
	if _, err := one.vouchKey(context.Background(), *tr, kid); err == nil || !strings.Contains(err.Error(), "which the policy does not pin as the primary") || !finding(err) {
		t.Fatalf("custodian 1, of the record it took its share by, under a policy that pins another measurement: %v", err)
	}

	events := q.custodians[0].audit.Events()
	other := func(edit func(r *sentinel.SealRecord)) sentinel.SealRecord {
		r := gen1
		a := *gen1.Attestation
		a.Evidence = bytes.Clone(a.Evidence)
		r.Attestation, r.Signature = &a, bytes.Clone(gen1.Signature)
		edit(&r)
		return r
	}
	for name, r := range map[string]sentinel.SealRecord{
		"sealed a moment later":       other(func(r *sentinel.SealRecord) { r.SealedAt = r.SealedAt.Add(time.Millisecond) }),
		"another byte of the report":  other(func(r *sentinel.SealRecord) { r.Attestation.Evidence[0] ^= 1 }),
		"another byte of a signature": other(func(r *sentinel.SealRecord) { r.Signature[0] ^= 1 }),
	} {
		if tookByLog(events, r) || ks[0].TookBy(r) {
			t.Errorf("the record of generation 1 %s is named by custodian 1's log", name)
		}
	}
	var held shareHeldPayload
	for _, e := range events {
		if e.Kind == audit_event.KindKeyShareHeld && json.Unmarshal(e.Payload, &held) == nil && string(held.KeyID) == gen1.KeyID {
			break
		}
	}
	before := held
	before.RecordSHA256 = ""
	raw, err := json.Marshal(before)
	must(t, err)
	if tookByLog([]audit_event.AuditEvent{{Kind: audit_event.KindKeyShareHeld, Payload: raw}}, gen1) {
		t.Error("a record of the log made before records were named names one")
	}
}

// A keeper names on its log the record a share was taken by only where its
// chain held the record's report to a chip as it read it: under a policy
// that does not pin the primary's chip it names none — nobody held that
// report to anything —, and a failover under a later policy that pins the
// chip holds such a record to its report as it finds it.
func TestKeeper_NamesARecordOnlyWhereItsChainHeldItsReportToAChip(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	ks := q.keepers(shared_time.NewSystemClock())
	tend(t, ks...)
	_ = q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	held := 0
	for _, e := range q.custodians[0].audit.Events() {
		var p shareHeldPayload
		if e.Kind != audit_event.KindKeyShareHeld || json.Unmarshal(e.Payload, &p) != nil {
			continue
		}
		held++
		if p.RecordSHA256 != "" {
			t.Errorf("a record of generation %d named under a policy that holds no report to a chip: %s", p.Generation, p.RecordSHA256)
		}
	}
	if held == 0 {
		t.Fatal("custodian 1 took no share")
	}
	if ks[0].TookBy(gen0) || tookByLog(q.custodians[0].audit.Events(), gen0) {
		t.Fatal("a record whose report nobody held to a chip is named as taken")
	}
}
