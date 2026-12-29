// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not bind root")
	}
}

func wantErr(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v, want %q", what, err, want)
	}
}

// What a keeper is not started on.
func TestKeeper_WhatItIsNotStartedOn(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	good := func() KeeperConfig { return q.keeperConfig(2, clock) }
	k, err := NewKeeper(good())
	must(t, err)
	if k.Index() != 2 || k.Word() != nil {
		t.Fatalf("a new keeper: index %d, word %s", k.Index(), k.Word())
	}

	stranger, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	strangerHost := &custodian{index: 2, kid: "custodian-2", escrow: stranger, chip: q.custodians[1].chip}
	otherKey, _ := operatorKey(t)
	oneAuthority := testPolicy(q.sentinelKey.Public())
	pinned := q.pol
	pinned.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: q.pol.Standby.Measurements, AttestorPublicKey: bytes.Repeat([]byte{1}, 32)}
	for name, tc := range map[string]struct {
		edit func(*KeeperConfig)
		want string
	}{
		"no outbox":             {func(c *KeeperConfig) { c.Outbox = "" }, "outbox, keys, signing key, TEE, clock and audit log required"},
		"no keys":               {func(c *KeeperConfig) { c.Keys = nil }, "outbox, keys, signing key, TEE, clock and audit log required"},
		"no signer":             {func(c *KeeperConfig) { c.Sign = nil }, "outbox, keys, signing key, TEE, clock and audit log required"},
		"no chip":               {func(c *KeeperConfig) { c.Chip = nil }, "outbox, keys, signing key, TEE, clock and audit log required"},
		"no chip kind":          {func(c *KeeperConfig) { c.ChipKind = "" }, "outbox, keys, signing key, TEE, clock and audit log required"},
		"no clock":              {func(c *KeeperConfig) { c.Clock = nil }, "outbox, keys, signing key, TEE, clock and audit log required"},
		"no audit log":          {func(c *KeeperConfig) { c.Journal = nil }, "outbox, keys, signing key, TEE, clock and audit log required"},
		"no way to the standby": {func(c *KeeperConfig) { c.Standby = nil }, "the way to the standby and a verifier for its TEE required"},
		"no standby verifier":   {func(c *KeeperConfig) { c.StandbyVerifier = nil }, "the way to the standby and a verifier for its TEE required"},
		"no stop list":          {func(c *KeeperConfig) { c.Stop = nil }, "the stop list required"},
		// A keeper of the chain the standby continues destroys the key of a
		// share a re-dealing replaced, and that under the operator's stop too.
		"a keeper of the standby's chain without the stop list": {func(c *KeeperConfig) {
			c.Continued, c.Standby, c.StandbyVerifier, c.Stop = true, nil, nil, nil
		}, "the stop list required"},
		// One keeper tends one chain: the primary's, closed or not, or the
		// standby's.
		"a closed chain and the standby's at once": {func(c *KeeperConfig) { c.Closed, c.Continued = true, true }, "and not both"},
		"a negative pace":                          {func(c *KeeperConfig) { c.AskStandbyEvery = -time.Second }, "the time between two questions to the standby must not be negative"},
		"a policy of one":                          {func(c *KeeperConfig) { c.Policy = oneAuthority }, "names no custodians"},
		"a pinned primary":                         {func(c *KeeperConfig) { c.Policy = pinned }, "the policy pins the primary's simulated TEE, and no verifier for it was given"},
		"no custodian":                             {func(c *KeeperConfig) { c.Keys = q.store(strangerHost) }, "this authority's escrow key"},
		"another's key ID":                         {func(c *KeeperConfig) { c.SigningKeyID = "custodian-3" }, `this authority signs under "custodian-3"`},
		"another signing key":                      {func(c *KeeperConfig) { c.SigningKey = otherKey }, "another signing key for custodian-2"},
		"another suite's key":                      {func(c *KeeperConfig) { c.SigningKey.Suite = crypto.SuiteECDSAP384SHA384 }, "another signing key for custodian-2"},
		"no verifier for it":                       {func(c *KeeperConfig) { c.Verifiers = CustodianVerifiers{1: q.verifiers[1]} }, "no verifier for the TEE of custodian 2"},
		// A keeper of the re-dealings of its set says in its word the set it
		// can show: what it can show is given with them.
		"re-dealings, and not what it can show of them": {func(c *KeeperConfig) { c.Machines, c.Shows = MachineVerifiers{}, nil }, "Shows required with Machines"},
		// It holds the others' shares to their words too: a verifier for
		// each of them, known at the start and not at the first such share.
		"no verifier for another": {func(c *KeeperConfig) { c.Verifiers = CustodianVerifiers{1: q.verifiers[1], 2: q.verifiers[2]} }, "no verifier for the TEE of custodian 3"},
		"a log it cannot read": {func(c *KeeperConfig) {
			c.Journal = func(func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
				return errors.New("the log does not verify")
			}
		}, "the log does not verify"},
	} {
		cfg := good()
		tc.edit(&cfg)
		_, err := NewKeeper(cfg)
		wantErr(t, name, err, tc.want)
	}

	// A log that holds what does not decode stops the keeper: it cannot
	// say what it holds.
	for _, kind := range []audit_event.Kind{audit_event.KindKeyShareHeld, audit_event.KindCustodyFault, audit_event.KindKeyShareDestroyed, audit_event.KindChainContinued} {
		c := q.custodians[2]
		c.audit = &memAudit{}
		_, err := c.audit.Emit(kind, []byte(`{"policy_serial":"nine"}`), "", "", "")
		must(t, err)
		_, err = NewKeeper(q.keeperConfig(3, clock))
		wantErr(t, string(kind), err, "audit event evt-1 does not decode")
	}
	// Another sentinel's shares on the log are not this chain's.
	c := q.custodians[2]
	c.audit = &memAudit{}
	for kind, payload := range map[audit_event.Kind]string{
		audit_event.KindKeyShareHeld: `{"sentinel":"sentinel-0000000000000000","key_id":"genome-aaaaaaaaaaaa-g0-bbbbbbbbbbbb"}`,
		audit_event.KindCustodyFault: `{"sentinel":"sentinel-0000000000000000","key_id":"genome-aaaaaaaaaaaa-g1-bbbbbbbbbbbb","reason":"r"}`,
	} {
		_, err := c.audit.Emit(kind, []byte(payload), "", "", "")
		must(t, err)
	}
	k3, err := NewKeeper(q.keeperConfig(3, clock))
	must(t, err)
	if len(k3.held) != 0 || len(k3.faulted) != 0 {
		t.Fatalf("another sentinel's shares were read back: %v %v", k3.held, k3.faulted)
	}

	// An executor under such a policy is wired with the same keys.
	_, err = q.executorWith(2, func(c *Config) { c.Custodian = nil })
	wantErr(t, "an executor without the custodian's keys", err, "this custodian's keys are required")
	_, err = q.executorWith(2, func(c *Config) { c.Custodian = &CustodianKeys{} })
	wantErr(t, "an executor without a key store", err, "this custodian's keys are required")
	_, err = q.executorWith(2, func(c *Config) { c.Custodian = &CustodianKeys{Keys: c.Custodian.Keys} })
	wantErr(t, "an executor without verifiers", err, "no verifier for the TEE of custodian 1")
	_, err = q.executorWith(2, func(c *Config) {
		c.Custodian = &CustodianKeys{Keys: c.Custodian.Keys, Verifiers: CustodianVerifiers{1: q.verifiers[1], 2: q.verifiers[2]}}
	})
	wantErr(t, "an executor without a verifier for another custodian", err, "no verifier for the TEE of custodian 3")
	one := newDrill(t)
	_, err = New(Config{Policy: one.policy(), Outbox: one.outbox, Coordinator: one.coord, Audit: one.audit, Events: one.audit.read,
		IDs: &seqIDs{}, Clock: clock, Poll: time.Second, ConfirmWait: time.Second})
	wantErr(t, "one authority without an escrow key", err, "the release authority's escrow key required")
}

// What is in a custodian's copy of the outbox and is not the sentinel's
// is neither held nor counted.
func TestKeeper_WhatIsNotTheSentinels(t *testing.T) {
	defer noPanic(t)
	q := newQuorum(t)
	var err error
	q.chip, err = tee.NewSimulated([]byte("primary-v1"), bytes.Repeat([]byte{6}, 32))
	must(t, err)
	q.resign(func(p *Policy) {
		p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(q.chip.Measurement())}, AttestorPublicKey: q.chip.PublicKey()}
	})
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	c1 := q.custodians[0]

	// No heartbeat at all: nothing is the sentinel's yet. The custodian
	// says its word all the same: the key of its first share.
	tend(t, ks[0])
	if w := wordOf(t, ks[0].Word()); len(w.Held) != 0 || w.Seq != 1 {
		t.Fatalf("a word before any heartbeat: %+v", w)
	}

	results := q.sentinel(context.Background())
	gen0 := q.next(ks[:1], 1, "weights v1")
	tend(t, ks[0])
	if w := wordOf(t, ks[0].Word()); !equalGenerations(heldGenerations(w), 0) {
		t.Fatalf("under the primary's chip the word holds %v", heldGenerations(w))
	}
	must(t, os.WriteFile(q.canary, []byte("touched"), 0o600))
	<-results

	// From here the outbox is written by whoever has the sentinel's seed
	// and not its chip.
	c1.outbox = t.TempDir()
	copyOutbox(t, q.outbox, c1.outbox)
	must(t, os.Remove(filepath.Join(c1.outbox, sentinel.CompromiseFile)))
	k := q.keeper(1, clock)
	events := len(c1.audit.Events())
	last := sentinel.Link{Generation: gen0.Generation, BundleSHA256: gen0.BundleSHA256, SealedAt: gen0.SealedAt}
	heartbeat := func(seq uint64, l *sentinel.Link, attest bool) {
		t.Helper()
		h := sentinel.Heartbeat{Sentinel: sentinel.KeyID(q.sentinelKey.Public()), Seq: seq, At: time.Now().UTC(), StartedAt: time.Now().UTC(), Status: sentinel.StatusWatching, Last: l}
		if attest {
			h, err = sentinel.AttestHeartbeat(h, q.chip, tee.ProviderSimulated)
			must(t, err)
		}
		h, err = sentinel.SignHeartbeat(h, q.sentinelKey)
		must(t, err)
		raw, err := json.Marshal(h)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(c1.outbox, sentinel.HeartbeatFile), raw, 0o644))
	}
	record := func(rec sentinel.SealRecord, attest bool) {
		t.Helper()
		rec.Signature, rec.Attestation = nil, nil
		if attest {
			rec, err = sentinel.AttestRecord(rec, q.chip, tee.ProviderSimulated)
			must(t, err)
		}
		rec, err = sentinel.SignRecord(rec, q.sentinelKey)
		must(t, err)
		raw, err := json.Marshal(rec)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(c1.outbox, sentinel.RecordName(rec.Generation)), raw, 0o644))
	}
	held := func() []uint64 { return heldGenerations(wordOf(t, k.Word())) }

	// A generation after the sentinel's last word, signed with its seed.
	gen1 := gen0
	gen1.Generation, gen1.Bundle, gen1.ParentBundleSHA256 = 1, sentinel.BundleName(1), gen0.BundleSHA256
	gen1.KeyID = strings.Replace(gen0.KeyID, "-g0-", "-g1-", 1)
	custody := *gen0.Custody
	custody.Shares = sentinel.SharesName(1)
	gen1.Custody = &custody
	record(gen1, true)
	heartbeat(1000, &last, true)
	must(t, k.Tend(context.Background()))
	if !equalGenerations(held(), 0) {
		t.Fatalf("a generation after the sentinel's last word: the word holds %v", held())
	}
	// The heartbeat names it, and it carries no report of the chip.
	record(gen1, false)
	next := sentinel.Link{Generation: 1, BundleSHA256: gen1.BundleSHA256, SealedAt: gen1.SealedAt}
	heartbeat(1001, &next, true)
	must(t, k.Tend(context.Background()))
	if !equalGenerations(held(), 0) {
		t.Fatalf("a record without the chip's report: the word holds %v", held())
	}
	// The heartbeat itself without the chip's report, without a generation,
	// and one that does not verify: nothing of the outbox is the sentinel's,
	// and the word holds nothing of it.
	for name, write := range map[string]func(){
		"no report on the heartbeat":   func() { heartbeat(1002, &next, false) },
		"a heartbeat of no generation": func() { heartbeat(1003, nil, true) },
		"a heartbeat that is none":     func() { must(t, os.WriteFile(filepath.Join(c1.outbox, sentinel.HeartbeatFile), []byte("{}"), 0o644)) },
		"an outbox against the sentinel": func() {
			other := last
			other.BundleSHA256 = strings.Repeat("ee", 32)
			heartbeat(1004, &other, true)
		},
	} {
		write()
		must(t, k.Tend(context.Background()))
		if len(held()) != 0 {
			t.Errorf("%s: the word holds %v", name, held())
		}
	}
	if len(c1.audit.Events()) != events {
		t.Fatalf("what was not the sentinel's left %d events on the log", len(c1.audit.Events())-events)
	}

	// An outbox that cannot be listed is an error, and said.
	skipAsRoot(t)
	heartbeat(1005, &last, true)
	must(t, os.Chmod(c1.outbox, 0o300))
	err = k.Tend(context.Background())
	must(t, os.Chmod(c1.outbox, 0o755))
	wantErr(t, "an outbox that cannot be listed", err, "permission denied")
}

// A share the custodian cannot take is a fault on its record, with the
// reason; shares that have not come yet are not.
func TestKeeper_SharesItCannotTake(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	results := q.sentinel(context.Background())
	gen0 := q.next(nil, 1, "weights v1")
	must(t, os.WriteFile(q.canary, []byte("touched"), 0o600))
	<-results
	c2 := q.custodians[1]
	var said strings.Builder
	fresh := func() *Keeper {
		t.Helper()
		c2.audit = &memAudit{}
		c2.outbox = t.TempDir()
		copyOutbox(t, q.outbox, c2.outbox)
		must(t, os.Remove(filepath.Join(c2.outbox, sentinel.CompromiseFile)))
		said.Reset()
		cfg := q.keeperConfig(2, clock)
		cfg.Log = slog.New(slog.NewTextHandler(&said, nil))
		k, err := NewKeeper(cfg)
		must(t, err)
		return k
	}
	fault := func(k *Keeper) string {
		t.Helper()
		w := wordOf(t, k.Word())
		if len(w.Held) != 0 || len(w.Faults) != 1 || kindsOf(c2)[audit_event.KindCustodyFault] != 1 {
			t.Fatalf("word %+v, log %v", w, kindsOf(c2))
		}
		return w.Faults[0].Reason
	}

	// The shares have not reached this copy yet: nothing is held, and
	// nothing is at fault.
	k := fresh()
	shares := filepath.Join(c2.outbox, gen0.Custody.Shares)
	raw, err := os.ReadFile(shares)
	must(t, err)
	must(t, os.Remove(shares))
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); len(w.Held) != 0 || len(w.Faults) != 0 || len(c2.audit.Events()) != 0 {
		t.Fatalf("shares that have not come: word %+v, %d events", w, len(c2.audit.Events()))
	}
	// They come, and the custodian holds its share.
	must(t, os.WriteFile(shares, raw, 0o644))
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0) {
		t.Fatalf("after the shares came the word holds %v", heldGenerations(w))
	}

	// A shares file that is not the sharing its record commits to.
	k = fresh()
	doc, err := escrow.ParseShares(raw)
	must(t, err)
	doc.Threshold = 3
	doc.Commitments = append(doc.Commitments, doc.Commitments[0])
	doc.Sharing = doc.Commitments.ID()
	other, err := doc.Marshal()
	must(t, err)
	must(t, os.WriteFile(filepath.Join(c2.outbox, gen0.Custody.Shares), other, 0o644))
	// In its copy only, the file is another than the one the record names:
	// nothing is found against the dealing, and nothing is held.
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); len(w.Held) != 0 || len(w.Faults) != 0 || kindsOf(c2)[audit_event.KindCustodyFault] != 0 || !strings.Contains(said.String(), "not the shares file its seal record names") {
		t.Fatalf("a shares file its record does not name: word %+v, log %v, said %q", w, kindsOf(c2), said.String())
	}
	// Named by the sentinel's record, it is the sentinel's dealing, and at
	// fault.
	k = fresh()
	must(t, os.WriteFile(filepath.Join(c2.outbox, gen0.Custody.Shares), other, 0o644))
	namedByItsRecord(t, q.sentinelKey, nil, c2.outbox, gen0)
	must(t, k.Tend(context.Background()))
	if reason := fault(k); !strings.Contains(reason, "is not the sharing its record commits to") {
		t.Fatalf("reason %q", reason)
	}
	// A keeper started again finds the fault on its log and records it
	// once.
	again := q.keeper(2, clock)
	must(t, again.Tend(context.Background()))
	if kindsOf(c2)[audit_event.KindCustodyFault] != 1 || len(wordOf(t, again.Word()).Faults) != 1 {
		t.Fatal("a fault on the log was recorded again, or not said")
	}

	// A generation dealt as the policy does not say.
	was := q.pol
	q.resign(func(p *Policy) { c := *p.Custody; c.Threshold = 3; p.Custody = &c })
	k = fresh()
	must(t, k.Tend(context.Background()))
	if reason := fault(k); !strings.Contains(reason, "generation 0: dealt 2 of 3; the policy's custody is 3 of 3") {
		t.Fatalf("reason %q", reason)
	}
	q.pol = was

	// A custodian that has lost its keys: the share is dealt to a key it
	// does not have. Here its escrow key in the policy is another than
	// the one the sentinel dealt to.
	mine := c2.escrow
	replacement, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	c2.escrow = replacement
	pemBytes, err := escrow.PublicPEM(replacement.PublicKey())
	must(t, err)
	q.resign(func(p *Policy) {
		c := *p.Custody
		c.Custodians = append([]Custodian(nil), c.Custodians...)
		c.Custodians[1].EscrowPublicKeyPEM = string(pemBytes)
		p.Custody = &c
	})
	lost := fresh()
	must(t, lost.Tend(context.Background()))
	if reason := fault(lost); !strings.Contains(reason, "and no word of it offers another") {
		t.Fatalf("reason %q", reason)
	}
	c2.escrow, q.pol = mine, was

	// The file of the key the share was dealt to no longer reads as a key:
	// that is the custodian's own store, and says nothing of what it was
	// dealt. No fault is recorded and its word says nothing of the
	// generation; once the file reads again, it holds the share.
	k = fresh()
	keyFile := filepath.Join(c2.dirs[escrow.KeyTag(c2.escrow.PublicKey())], "escrow.key")
	sealed, err := os.ReadFile(keyFile)
	must(t, err)
	must(t, os.WriteFile(keyFile, []byte("not a key"), 0o600))
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); len(w.Held) != 0 || len(w.Faults) != 0 || kindsOf(c2)[audit_event.KindCustodyFault] != 0 || !strings.Contains(said.String(), "sharekeys: key 0") {
		t.Fatalf("a key of its own that does not read: word %+v, log %v, said %q", w, kindsOf(c2), said.String())
	}
	must(t, os.WriteFile(keyFile, sealed, 0o600))
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0) || len(w.Faults) != 0 {
		t.Fatalf("once its key reads again the word holds %v, faults %+v", heldGenerations(w), w.Faults)
	}

	// A reason longer than a word may carry is cut to it.
	if got := bounded(strings.Repeat("r", 1000)); len(got) != sentinel.MaxWordFaultReason {
		t.Fatalf("a long reason came as %d bytes", len(got))
	}
	// It is as long once the word was written and read again, and the same.
	for reason, want := range map[string]string{
		strings.Repeat("r", 254) + "éé":           strings.Repeat("r", 254) + "é",
		strings.Repeat("r", 255) + "é":            strings.Repeat("r", 255),
		strings.Repeat("r", 250) + "\xff\xfe\xff": strings.Repeat("r", 250) + "\ufffd\ufffd",
		"no \xff\xfe": "no \ufffd\ufffd",
	} {
		var again string
		raw, err := json.Marshal(bounded(reason))
		must(t, err)
		must(t, json.Unmarshal(raw, &again))
		if got := bounded(reason); got != want || again != want || bounded(again) != want {
			t.Fatalf("the reason %q is cut to %q, and read again as %q; want %q", reason, got, again, want)
		}
	}
	_ = ks
}

// A step that fails leaves nothing half done: what is not on the
// custodian's log has no effect, and what is on it is finished at the
// next pass without a second record.
func TestKeeper_FailuresLeaveNothingHalfDone(t *testing.T) {
	skipAsRoot(t)
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	c1, c2 := q.custodians[0], q.custodians[1]
	tend(t, ks[0], ks[1])
	q.sentinel(context.Background())
	gen0 := q.next([]*Keeper{ks[0], ks[1], nil}, 1, "weights v1")

	// Custodian two's share went to the key of its word, so it is to make
	// a key for the next one — and the directory of its keys cannot be
	// written. It holds the share; it has no new word to say.
	dir2 := filepath.Join(c2.dirs[escrow.KeyTag(c2.escrow.PublicKey())], "share-keys")
	must(t, os.Chmod(dir2, 0o500))
	err := ks[1].Tend(context.Background())
	must(t, os.Chmod(dir2, 0o700))
	wantErr(t, "no key can be made for the next share", err, "permission denied")
	if kindsOf(c2)[audit_event.KindKeyShareHeld] != 1 || len(wordOf(t, ks[1].Word()).Held) != 0 {
		t.Fatalf("custodian two: log %v, word %+v", kindsOf(c2), wordOf(t, ks[1].Word()))
	}
	must(t, ks[1].Tend(context.Background()))
	if w := wordOf(t, ks[1].Word()); !equalGenerations(heldGenerations(w), 0) {
		t.Fatalf("custodian two's word holds %v", heldGenerations(w))
	}

	// A custodian that has lost the directory of its keys: the share was
	// dealt to a key its own word offered, and it has that key no more.
	lostDir := t.TempDir()
	lostStore, err := sharekeys.Open(filepath.Join(lostDir, "share-keys"), sharekeys.Sealing{Sealer: c2.chip, Provider: tee.ProviderSimulated, Measurement: c2.chip.Measurement()},
		filepath.Join(c2.dirs[escrow.KeyTag(c2.escrow.PublicKey())], "escrow.key"))
	must(t, err)
	lostCfg := q.keeperConfig(2, clock)
	lostCfg.Keys = lostStore
	audit2 := c2.audit
	c2.audit = &memAudit{}
	lostCfg = withAudit(lostCfg, c2.audit)
	lost, err := NewKeeper(lostCfg)
	must(t, err)
	must(t, lost.Tend(context.Background()))
	if w := wordOf(t, lost.Word()); len(w.Faults) != 1 || !strings.Contains(w.Faults[0].Reason, "which this custodian has no record of") {
		t.Fatalf("the word of a custodian that lost its keys: %+v", w)
	}
	c2.audit = audit2

	// The log cannot be written: the share is not held, and the word does
	// not say it is.
	cfg := q.keeperConfig(1, clock)
	journal, broken := cfg.Journal, true
	cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			return act(events, func(kind audit_event.Kind, payload []byte) error {
				if broken {
					return errors.New("the log is full")
				}
				return emit(kind, payload)
			})
		})
	}
	k, err := NewKeeper(cfg)
	must(t, err)
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[0].Endpoint, k)
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[1].Endpoint, nil)
	wantErr(t, "a log that cannot be written", k.Tend(context.Background()), "the log is full")
	if len(k.held) != 0 || len(c1.audit.Events()) != 0 {
		t.Fatalf("a share whose record could not be written is held: %v", k.held)
	}
	broken = false
	must(t, k.Tend(context.Background()))
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0) {
		t.Fatalf("once the log could be written the word holds %v", heldGenerations(w))
	}

	// The chip does not quote, or the key does not sign: the word stays
	// the one it was.
	said := wordOf(t, k.Word()).Seq
	gen1 := q.next([]*Keeper{k, nil, nil}, 2, "weights v2")
	chip, sign := k.cfg.Chip, k.cfg.Sign
	k.cfg.Chip = silentChip{}
	wantErr(t, "a chip that does not quote", k.Tend(context.Background()), "custodian 1's word")
	k.cfg.Chip = chip
	k.cfg.Sign = func([]byte) ([]byte, error) { return nil, errors.New("the signing key is gone") }
	wantErr(t, "a key that does not sign", k.Tend(context.Background()), "the signing key is gone")
	k.cfg.Sign = sign
	if got := wordOf(t, k.Word()); got.Seq != said || !equalGenerations(heldGenerations(got), 0) {
		t.Fatalf("a word that could not be said replaced the one before: %+v", got)
	}
	must(t, k.Tend(context.Background()))
	if got := wordOf(t, k.Word()); !equalGenerations(heldGenerations(got), 0, 1) {
		t.Fatalf("the word holds %v", heldGenerations(got))
	}

	// The directory of the keys cannot be written: no key is made for the
	// next share, no word is numbered.
	dir := filepath.Join(c1.dirs[escrow.KeyTag(c1.escrow.PublicKey())], "share-keys")
	gen2 := q.next([]*Keeper{k, nil, nil}, 3, "weights v3")
	must(t, os.Chmod(dir, 0o500))
	err = k.Tend(context.Background())
	must(t, os.Chmod(dir, 0o700))
	wantErr(t, "a directory of keys that cannot be written", err, "permission denied")

	// A key that is due cannot be destroyed: its file will not be
	// overwritten. The destruction is on the log, and the key — the record
	// of its destruction written — gives nothing from then on: the shares
	// of its envelopes are held no more, and the custodian's word says so.
	// The next pass records nothing again.
	store := q.store(c1)
	due, ok := store.Lookup(gen0.Custody.Custodians[0].EscrowKey)
	if !ok || !due.Held() {
		t.Fatalf("the key of generation 0 before its destruction: %+v", due)
	}
	entries, err := os.ReadDir(dir)
	must(t, err)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "key-") && strings.HasSuffix(e.Name(), ".json") && !strings.Contains(e.Name(), "destroyed") {
			must(t, os.Chmod(filepath.Join(dir, e.Name()), 0o400))
		}
	}
	k.nextAsk = time.Time{} // the standby may be asked in this pass
	err = k.Tend(context.Background())
	// Every file writable again: a key's file that could not be overwritten
	// was moved out of its name before, and is chmodded where it is.
	entries, rerr := os.ReadDir(dir)
	must(t, rerr)
	for _, e := range entries {
		if e.Type().IsRegular() {
			must(t, os.Chmod(filepath.Join(dir, e.Name()), 0o600))
		}
	}
	wantErr(t, "a key that cannot be destroyed", err, "destroy key")
	if key, _ := store.Lookup(due.Tag); key.Held() {
		t.Fatal("the key is held after the record of its destruction was written")
	}
	if _, held := k.held[gen0.KeyID]; held {
		t.Fatal("the keeper holds generation 0 after the key of its envelope was destroyed")
	}
	destroyed := kindsOf(c1)[audit_event.KindKeyShareDestroyed]
	must(t, k.Tend(context.Background()))
	for _, h := range wordOf(t, k.Word()).Held {
		if h.KeyID == gen0.KeyID {
			t.Fatalf("the word holds generation 0 after the key of its envelope was destroyed: %+v", h)
		}
	}
	if key, _ := store.Lookup(due.Tag); key.Held() {
		t.Fatal("the key was not destroyed once its file could be overwritten")
	}
	if got := kindsOf(c1)[audit_event.KindKeyShareDestroyed]; got != destroyed {
		t.Fatalf("a destruction was recorded twice: %d records, %d before", got, destroyed)
	}
	// A keeper started in between finds the destruction on its log and
	// finishes it the same way.
	_, _ = gen1, gen2
}

// withAudit gives a keeper's wiring another audit log.
func withAudit(cfg KeeperConfig, audit *memAudit) KeeperConfig {
	cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return act(audit.Events(), func(kind audit_event.Kind, payload []byte) error {
			_, err := audit.Emit(kind, payload, "", "", "")
			return err
		})
	}
	return cfg
}

type silentChip struct{}

func (silentChip) Quote(tee.Nonce) (tee.Evidence, error) {
	return nil, errors.New("the chip does not answer")
}
func (silentChip) Measurement() tee.Measurement { return nil }

// custodyMatches is dealtTo for the policy's own custodians.
func (p Policy) custodyMatches(c *sentinel.Custody, doc escrow.Shares, sentinelID string, verifiers CustodianVerifiers) error {
	return p.dealtTo(p.Custody.Custodians, c, doc, sentinelID, verifiers)
}

// A share's key is held to the policy: the custodian's escrow key, or the
// key a word of that custodian offers, the word beside the share. The
// rig's sentinel seals generation 0 once it holds every custodian's word
// (sealOnWords): sealed at once, a share of it went to an escrow key of the
// policy, with no word beside it, whenever the sentinel sealed before that
// word came in.
func TestCustodyMatches_TheKeysOfWords(t *testing.T) {
	q := newQuorum(t)
	q.sealOnWords()
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	results := q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	must(t, os.WriteFile(q.canary, []byte("touched"), 0o600))
	<-results
	doc, err := sentinel.CheckShares(q.outbox, gen0)
	must(t, err)
	_, sid := q.pol.Sentinel()
	must(t, q.pol.custodyMatches(gen0.Custody, doc, sid, q.verifiers))
	for i := range doc.Shares {
		if len(doc.Shares[i].Word) == 0 {
			t.Fatalf("share %d carries no word", i+1)
		}
	}

	edited := func(edit func(c *sentinel.Custody, d *escrow.Shares)) error {
		c := *gen0.Custody
		c.Custodians = append([]sentinel.Custodian(nil), c.Custodians...)
		d := doc
		d.Shares = append([]escrow.SealedShare(nil), d.Shares...)
		edit(&c, &d)
		return q.pol.custodyMatches(&c, d, sid, q.verifiers)
	}
	wantErr(t, "a share in another's place", edited(func(c *sentinel.Custody, _ *escrow.Shares) { c.Custodians[1].Index = 3 }), "share 3 stands in the place of the policy's custodian 2")
	wantErr(t, "no word beside the share", edited(func(_ *sentinel.Custody, d *escrow.Shares) { d.Shares[1].Word = nil }), "and no word of it offers another")
	wantErr(t, "another custodian's word", edited(func(_ *sentinel.Custody, d *escrow.Shares) { d.Shares[1].Word = d.Shares[0].Word }), "the word beside it is not custodian 2's")
	wantErr(t, "a word that is none", edited(func(_ *sentinel.Custody, d *escrow.Shares) { d.Shares[1].Word = []byte("{}") }), "the word beside it is not custodian 2's")
	// Custodian two's own later word offers another key than the share went to.
	must(t, ks[1].Tend(context.Background()))
	later := ks[1].Word()
	wantErr(t, "a word that offers another key", edited(func(_ *sentinel.Custody, d *escrow.Shares) { d.Shares[1].Word = later }), "the word beside it offers")
	// Another sentinel's word, and no verifier for the custodian's chip.
	wantErr(t, "a word for another sentinel", q.pol.custodyMatches(gen0.Custody, doc, "sentinel-0000000000000000", q.verifiers), "the word beside it is not custodian 1's")
	wantErr(t, "no verifier", q.pol.custodyMatches(gen0.Custody, doc, sid, CustodianVerifiers{}), "no verifier for the TEE of custodian 1")
}
