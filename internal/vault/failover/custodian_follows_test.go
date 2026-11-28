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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A custodian that released nothing of the generation restored follows
// the others (ADR 0042, decision 11). It confirmed no restore, so it has
// none to go on from; what it goes by is the record that continues the
// chain and, beside its shares, the words of as many custodians as give a
// key — each addressed to the standby's sentinel, which a custodian does
// only after a restore it confirmed.

// spoiledCopy gives custodian i a copy of the primary's outbox in which
// its own envelope of generation g is another custodian's — a share that
// does not open under its key —, as the sentinel's doing: the record of
// that generation, in that copy, is the sentinel's and names the file so.
// A file its record did not name would be another file than the
// sentinel's, and nothing found against the dealing
// (TestKeeper_AnotherFileThanTheRecordNamesIsNoFault).
func (q *quorum) spoiledCopy(i int, g uint64) {
	q.t.Helper()
	dir := q.t.TempDir()
	entries, err := os.ReadDir(q.outbox)
	must(q.t, err)
	var spoiled []byte
	for _, e := range entries {
		if !sentinel.IsPublicFile(e.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(q.outbox, e.Name()))
		must(q.t, err)
		if e.Name() == sentinel.SharesName(g) {
			doc, err := escrow.ParseShares(raw)
			must(q.t, err)
			doc.Shares[i-1].Ciphertext = doc.Shares[i%len(doc.Shares)].Ciphertext
			raw, err = doc.Marshal()
			must(q.t, err)
			spoiled = raw
		}
		must(q.t, os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o644))
	}
	rec, _, err := sentinel.ReadRecord(q.outbox, g, q.sentinelKey.Public())
	must(q.t, err)
	if spoiled == nil || rec.Attestation != nil {
		q.t.Fatalf("the rig spoils the shares of a generation whose record is under no chip's report: shares found %v, report %v", spoiled != nil, rec.Attestation != nil)
	}
	custody := *rec.Custody
	custody.SharesSHA256 = sentinel.SharesDigest(spoiled)
	rec.Custody = &custody
	signed, err := sentinel.SignRecord(rec, q.sentinelKey)
	must(q.t, err)
	out, err := json.Marshal(signed)
	must(q.t, err)
	must(q.t, os.WriteFile(filepath.Join(dir, sentinel.RecordName(g)), out, 0o644))
	q.custodians[i-1].outbox = dir
}

// All three custodians live, and the share of custodian two does not
// open. Custodians one and three give the key; the standby restores and
// goes on, and its sentinel deals the next generation by their two words.
// Custodian two decided with them, found its share wanting and refused:
// it follows the two. Its decision is closed and the chain is on its
// record, once, with whose words it went by; it decides nothing more
// under this policy; and it takes its share of the generation sealed
// after its own word.
func TestCustodians_OneThatReleasedNothingFollowsTheOthers(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	q.spoiledCopy(2, 1)
	_, primaryID := q.pol.Sentinel()
	_, standbyID, _ := q.pol.StandbySentinel()
	c2 := q.custodians[1]
	var none tee.Verifier // the drill's policy pins no chip of the primary's
	find := func(p Policy, primaryOutbox, standbyOutbox string, standby tee.Verifier) (*Following, *sentinel.Rejected, error) {
		return FindFollowing(primaryOutbox, standbyOutbox, p, OwnSet(p, q.verifiers), nil, none, standby)
	}
	// resigned is the drill's policy with an edit, under the operator's key.
	resigned := func(edit func(p *Policy)) Policy {
		p := q.pol
		p.Schema, p.Signature = "", nil
		edit(&p)
		p, err := Sign(p, q.operator)
		must(t, err)
		return p
	}

	two, err := q.executorWith(2, func(cfg *Config) { cfg.StandbyOutbox, cfg.StandbySentinel = side.outbox, side.verifier })
	must(t, err)
	type result struct {
		rep Report
		err error
	}
	done := make(chan result, 1)
	go func() {
		rep, err := two.Run(context.Background())
		done <- result{rep, err}
	}()
	exs, reports, _ := q.failedOver(side, 1, 3)
	restored := filepath.Join(q.restores, chain[1].KeyID)
	q.until("custodian two to find its share wanting", func() bool { return q.did(2, audit_event.KindCustodyFault) })

	// The standby has sealed nothing yet: there is nothing to follow, and
	// nothing set aside.
	if f, rejected, err := find(q.pol, c2.outbox, side.outbox, side.verifier); err != nil || f != nil || rejected != nil {
		t.Fatalf("before the standby sealed anything: %+v, %+v, %v", f, rejected, err)
	}

	// The two that carried the failover out tend the standby's chain: each
	// gives the standby's sentinel a word. It seals the next state by them.
	words := &keeperWords{keepers: map[string]*Keeper{}}
	keepers := map[int]*Keeper{}
	for _, i := range []int{1, 3} {
		k := q.continuing(i, side)
		must(t, k.Tend(context.Background()))
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
		keepers[i] = k
	}
	q.goesOn(side, restored, filepath.Join(q.outbox, reports[1].Genome.Bundle), words)
	for _, i := range []int{1, 3} {
		wordTaken(t, side, i, keepers[i])
	}
	writeModel(t, restored, "weights v3, trained on the standby", 1.5, -2)
	rec := side.wait(t, 2)
	side.named(t, 2)
	if got := rec.Custody.Custodians[1].EscrowKey; got != escrow.KeyTag(c2.escrow.PublicKey()) {
		t.Fatalf("custodian two's share of the standby's first generation went to %s: it had given the standby's sentinel no word", got)
	}

	// Custodian two's run ends: it follows.
	var r result
	select {
	case r = <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("custodian two did not follow the others; its log:\n%s", c2.log.String())
	}
	must(t, r.err)
	cr := r.rep.Continued
	if r.rep.Status != StatusFollowed || cr == nil || cr.Generation != 2 || cr.BundleSHA256 != rec.BundleSHA256 || cr.ParentGeneration != 1 ||
		cr.ParentBundleSHA256 != chain[1].BundleSHA256 || cr.Sentinel != standbyID || len(cr.FollowedBy) != 2 || cr.FollowedBy[0].Index != 1 || cr.FollowedBy[1].Index != 3 {
		t.Fatalf("custodian two's report %+v, continued %+v", r.rep, cr)
	}
	kinds := c2.audit.actKinds()
	if n := len(kinds); n < 7 || kinds[0] != audit_event.KindFailoverDecided || kinds[n-2] != audit_event.KindFailoverNotCompleted || kinds[n-1] != audit_event.KindChainContinued ||
		kindsOf(c2)[audit_event.KindFailoverDecided] != 1 || kindsOf(c2)[audit_event.KindCustodyFault] != 1 || kindsOf(c2)[audit_event.KindKeyReleaseAuthorized] != 0 {
		t.Fatalf("custodian two's audit log %v: its decision, its fault and its refusal, the decision closed, and the chain it follows", kinds)
	}
	events := c2.audit.Events()
	var closed notCompletedPayload
	must(t, json.Unmarshal(events[len(events)-2].Payload, &closed))
	var on continuedPayload
	must(t, json.Unmarshal(events[len(events)-1].Payload, &on))
	if !strings.Contains(closed.Reason, "this custodian confirmed no restore") || !on.DecisionID.IsZero() || len(on.FollowedBy) != 2 ||
		on.FollowedBy[0].Custodian != string(q.custodians[0].kid) || on.FollowedBy[1].Custodian != string(q.custodians[2].kid) || len(on.FollowedBy[0].WordSHA256) != 32 {
		t.Fatalf("its decision closed as %+v; the chain recorded as %+v", closed, on)
	}
	if log := c2.log.String(); !strings.Contains(log, "follows the others") || !strings.Contains(log, "this custodian's share does not check") {
		t.Fatalf("custodian two's log does not say that it follows the others, or what it found of its share:\n%s", log)
	}

	// Its place, read from its own log: the policy is spent for it, nothing
	// is open, and what it goes on from is the generation the record names.
	pr, err := ReadProgress(q.pol, events)
	must(t, err)
	if !pr.Spent() || pr.Open != nil || !pr.DecisionID.IsZero() || len(pr.Followed) != 2 || pr.Released == nil || pr.Released.Generation != 1 ||
		pr.Released.BundleSHA256 != chain[1].BundleSHA256 || pr.Continued == nil || pr.Continued.Generation != 2 {
		t.Fatalf("custodian two's progress %+v", pr)
	}
	// Asked again it records nothing twice, and it decides nothing more.
	f, rejected, err := find(q.pol, c2.outbox, side.outbox, side.verifier)
	if err != nil || f == nil || rejected != nil {
		t.Fatalf("the chain it follows: %+v, %+v, %v", f, rejected, err)
	}
	// The record and the words beside it are held to the set it names, as
	// the custodian's lineage holds that set: one that knows no such set yet
	// has nothing to follow yet, and sets nothing aside.
	unknown := func(string) ([]Custodian, CustodianVerifiers, bool) { return nil, nil, false }
	if f, rejected, err := FindFollowing(c2.outbox, side.outbox, q.pol, unknown, nil, none, side.verifier); err != nil || f != nil || rejected != nil {
		t.Fatalf("the set unknown: %+v, %+v, %v", f, rejected, err)
	}
	// What it is asked to follow is held to itself first: the record is the
	// generation after its parent.
	apart := *f
	apart.Parent.Generation = 0
	if _, err := two.Follow(apart); err == nil || !strings.Contains(err.Error(), "does not follow generation 0 of the primary's chain") {
		t.Fatalf("a record and a parent that are not one after the other: %v", err)
	}
	again, err := two.Follow(*f)
	must(t, err)
	if again.AuditID != cr.AuditID || len(c2.audit.Events()) != len(events) {
		t.Fatalf("custodian two recorded the chain twice: %+v", again)
	}
	if rep, err := two.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "follows the standby's chain under policy serial") {
		t.Fatalf("custodian two, asked to decide again: %+v, %v", rep, err)
	}
	// One that confirmed its own restore has no need to follow.
	if _, err := exs[1].Follow(*f); err == nil || !strings.Contains(err.Error(), "confirmed the restore of generation 1 itself") {
		t.Fatalf("custodian one, which confirmed its own restore, asked to follow: %v", err)
	}

	// What is no chain to follow. Each is set aside with its reason, or not
	// there at all — and nothing is recorded.
	doc, err := sentinel.CheckShares(side.outbox, rec)
	must(t, err)
	// The words beside its shares name generation 1 as the one restored.
	gen1 := &sentinel.RestoredGeneration{Generation: 1, BundleSHA256: chain[1].BundleSHA256}
	if by, err := q.pol.wordsBeside(q.pol.Custody.Custodians, rec.Custody, doc, standbyID, q.verifiers, &sentinel.RestoredGeneration{Generation: 0, BundleSHA256: chain[0].BundleSHA256}); err != nil || len(by) != 0 {
		t.Fatalf("words that name generation 1 as restored, counted for a record that goes on from generation 0: %d (%v)", len(by), err)
	}
	// The words count under this policy and no other, and to the standby's
	// sentinel and no other.
	next := resigned(func(p *Policy) { p.Serial++ })
	// And what is on its log is on it under this policy: under the next it
	// has followed nothing.
	if under, err := ReadProgress(next, events); err != nil || under.Spent() || under.Followed != nil || under.Continued != nil {
		t.Fatalf("under the operator's next policy its log says %+v (%v)", under, err)
	}
	if by, err := next.wordsBeside(next.Custody.Custodians, rec.Custody, doc, standbyID, q.verifiers, gen1); err != nil || len(by) != 0 {
		t.Fatalf("under the operator's next policy the words of this one count as %d (%v)", len(by), err)
	}
	if err := next.custodyMatches(rec.Custody, doc, standbyID, q.verifiers); err != nil {
		t.Fatalf("under the next policy the dealing itself is still to its custodians: %v", err)
	}
	if f, rejected, err := find(next, c2.outbox, side.outbox, side.verifier); err != nil || f != nil || rejected == nil ||
		!strings.Contains(rejected.Reason, "the words of 0 machine(s) of the set it was dealt to") {
		t.Fatalf("under the next policy: %+v, %+v, %v", f, rejected, err)
	}
	if by, err := q.pol.wordsBeside(q.pol.Custody.Custodians, rec.Custody, doc, primaryID, q.verifiers, gen1); err != nil || len(by) != 0 {
		t.Fatalf("words to the standby's sentinel counted as words to the primary's: %d (%v)", len(by), err)
	}
	// A word whose custodian's chip could not be asked about is not counted
	// and not left out: it is not found out.
	deaf := CustodianVerifiers{}
	for i, v := range q.verifiers {
		deaf[i] = v
	}
	deaf[1] = unreachable{}
	if by, err := q.pol.wordsBeside(q.pol.Custody.Custodians, rec.Custody, doc, standbyID, deaf, gen1); err == nil || !errors.Is(err, tee.ErrUnreachable) || by != nil {
		t.Fatalf("a word whose report could not be verified: %+v, %v", by, err)
	}
	if f, rejected, err := FindFollowing(c2.outbox, side.outbox, q.pol, OwnSet(q.pol, deaf), nil, none, side.verifier); err == nil || !errors.Is(err, tee.ErrUnreachable) || f != nil || rejected != nil {
		t.Fatalf("a record beside whose share a word could not be verified: %+v, %+v, %v", f, rejected, err)
	}
	// Fewer words than the threshold are no ground.
	one1 := doc
	one1.Shares = append([]escrow.SealedShare{}, doc.Shares...)
	one1.Shares[0].Word = nil
	by, err := q.pol.wordsBeside(q.pol.Custody.Custodians, rec.Custody, one1, standbyID, q.verifiers, gen1)
	if err != nil || len(by) != 1 || by[0].Index != 3 {
		t.Fatalf("with one word taken away: %+v (%v)", by, err)
	}
	short := *f
	short.By = by
	if _, err := two.Follow(short); err == nil || !strings.Contains(err.Error(), "fewer than the policy's threshold of 2") {
		t.Fatalf("followed by one custodian's word: %v", err)
	}
	// The record under another key than the policy names for the standby's
	// sentinel; under a chip that is not the standby's; under a chip whose
	// maker does not answer — which is no finding.
	otherKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	other := resigned(func(p *Policy) {
		s := *p.Standby.Sentinel
		s.PublicKey = otherKey.Public().Bytes
		p.Standby.Sentinel = &s
	})
	if f, rejected, err := find(other, c2.outbox, side.outbox, side.verifier); err != nil || f != nil || rejected == nil {
		t.Fatalf("under a policy that names another key for the standby's sentinel: %+v, %+v, %v", f, rejected, err)
	}
	stranger, err := tee.NewSimulated([]byte("another"), []byte(strings.Repeat("8", 32)))
	must(t, err)
	if f, rejected, err := find(q.pol, c2.outbox, side.outbox, tee.NewSimulatedVerifier(stranger.PublicKey(), stranger.Measurement())); err != nil || f != nil || rejected == nil {
		t.Fatalf("a record whose report is not of the standby's chip: %+v, %+v, %v", f, rejected, err)
	}
	if f, rejected, err := find(q.pol, c2.outbox, side.outbox, unreachable{}); err == nil || !errors.Is(err, tee.ErrUnreachable) || f != nil || rejected != nil {
		t.Fatalf("a record whose report could not be verified: %+v, %+v, %v", f, rejected, err)
	}
	// Under the standby's chip, at a measurement the policy does not pin for
	// its sentinel.
	unpinned := resigned(func(p *Policy) {
		s := *p.Standby.Sentinel
		s.Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x5a}, len(side.chip.Measurement())))}
		p.Standby.Sentinel = &s
	})
	if f, rejected, err := find(unpinned, c2.outbox, side.outbox, side.verifier); err != nil || f != nil || rejected == nil ||
		!strings.Contains(rejected.Reason, "which the policy does not pin for the standby's sentinel") {
		t.Fatalf("a record at a measurement the policy does not pin: %+v, %+v, %v", f, rejected, err)
	}
	// A word that offers another key than the record deals its share to
	// says nothing of that share.
	elsewhere := *rec.Custody
	elsewhere.Custodians = append(elsewhere.Custodians[:0:0], rec.Custody.Custodians...)
	elsewhere.Custodians[0].EscrowKey = rec.Custody.Custodians[2].EscrowKey
	if by, err := q.pol.wordsBeside(q.pol.Custody.Custodians, &elsewhere, doc, standbyID, q.verifiers, gen1); err != nil || len(by) != 1 || by[0].Index != 3 {
		t.Fatalf("a word that offers another key than the share went to: %+v (%v)", by, err)
	}
	// The parent is a generation of the primary's chain as this custodian
	// holds it. Its copy says generation 1 is another bundle: the record
	// continues nothing it holds.
	another := t.TempDir()
	copyOutbox(t, c2.outbox, another)
	rec1, _, err := sentinel.ReadRecord(q.outbox, 1, q.sentinelKey.Public())
	must(t, err)
	rec1.Signature, rec1.Attestation = nil, nil
	rec1.BundleSHA256 = strings.Repeat("b", 64)
	rec1, err = sentinel.SignRecord(rec1, q.sentinelKey)
	must(t, err)
	raw1, err := json.Marshal(rec1)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(another, sentinel.RecordName(1)), raw1, 0o644))
	if f, rejected, err := find(q.pol, another, side.outbox, side.verifier); err != nil || f != nil || rejected == nil || !strings.Contains(rejected.Reason, "as its parent") {
		t.Fatalf("a record whose parent is not the generation this custodian holds: %+v, %+v, %v", f, rejected, err)
	}
	// Under a policy that pins the primary's chip the parent is held to it:
	// a record of the primary's chain with no report of that chip continues
	// nothing, and a maker of the chip that does not answer is no finding.
	pinned := resigned(func(p *Policy) {
		p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(side.chip.Measurement())}, AttestorPublicKey: side.chip.PublicKey()}
	})
	if f, rejected, err := FindFollowing(c2.outbox, side.outbox, pinned, OwnSet(pinned, q.verifiers), nil, side.verifier, side.verifier); err != nil || f != nil || rejected == nil ||
		!strings.Contains(rejected.Reason, "not under the chip the policy pins as the primary") {
		t.Fatalf("a parent with no report of the primary's chip: %+v, %+v, %v", f, rejected, err)
	}
	// The same record with a report of that chip: held to it. Under another
	// chip it continues nothing; with the chip's maker not answering nothing
	// is found out; under the chip the parent passes, and the record is held
	// to what is left — here the words, which are under another policy of
	// the same serial than this one.
	attested := t.TempDir()
	copyOutbox(t, c2.outbox, attested)
	rec1, _, err = sentinel.ReadRecord(q.outbox, 1, q.sentinelKey.Public())
	must(t, err)
	rec1.Signature, rec1.Attestation = nil, nil
	rec1, err = sentinel.AttestRecord(rec1, side.chip, tee.ProviderSimulated)
	must(t, err)
	rec1, err = sentinel.SignRecord(rec1, q.sentinelKey)
	must(t, err)
	raw1, err = json.Marshal(rec1)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(attested, sentinel.RecordName(1)), raw1, 0o644))
	if f, rejected, err := FindFollowing(attested, side.outbox, pinned, OwnSet(pinned, q.verifiers), nil, tee.NewSimulatedVerifier(stranger.PublicKey(), stranger.Measurement()), side.verifier); err != nil || f != nil || rejected == nil ||
		!strings.Contains(rejected.Reason, "not under the chip the policy pins as the primary") {
		t.Fatalf("a parent under another chip than the policy pins: %+v, %+v, %v", f, rejected, err)
	}
	if f, rejected, err := FindFollowing(attested, side.outbox, pinned, OwnSet(pinned, q.verifiers), nil, unreachable{}, side.verifier); err == nil || !errors.Is(err, tee.ErrUnreachable) || f != nil || rejected != nil {
		t.Fatalf("a parent whose report could not be verified: %+v, %+v, %v", f, rejected, err)
	}
	if f, rejected, err := FindFollowing(attested, side.outbox, pinned, OwnSet(pinned, q.verifiers), nil, side.verifier, side.verifier); err != nil || f != nil || rejected == nil ||
		!strings.Contains(rejected.Reason, "the word beside it is not custodian 1's") {
		t.Fatalf("a parent under the pinned chip, and words under another policy: %+v, %+v, %v", f, rejected, err)
	}
	// The chip's maker answers for the parent's report no more: the record
	// continues nothing — unless the reader took its share of the
	// generation by that very record, which its log names (finding N10):
	// then the parent is held to that log and to what its report claims, as
	// at a failover, and the record is held to what is left.
	gone := stale{side.verifier}
	if f, rejected, err := FindFollowing(attested, side.outbox, pinned, OwnSet(pinned, q.verifiers), nil, gone, side.verifier); err != nil || f != nil || rejected == nil ||
		!strings.Contains(rejected.Reason, "not under the chip the policy pins as the primary") {
		t.Fatalf("a parent whose report its chip's maker answers for no more: %+v, %+v, %v", f, rejected, err)
	}
	took := func(r sentinel.SealRecord) bool {
		got, err := r.Digest()
		must(t, err)
		want, err := rec1.Digest()
		must(t, err)
		return got == want
	}
	if f, rejected, err := FindFollowing(attested, side.outbox, pinned, OwnSet(pinned, q.verifiers), took, gone, side.verifier); err != nil || f != nil || rejected == nil ||
		!strings.Contains(rejected.Reason, "the word beside it is not custodian 1's") {
		t.Fatalf("a parent the reader took its share by, its chip's maker answering for its report no more: %+v, %+v, %v", f, rejected, err)
	}
	// A copy of the primary's outbox that does not hold the generation the
	// standby went on from: the record continues nothing this custodian holds.
	older := t.TempDir()
	for _, name := range []string{sentinel.RecordName(0), sentinel.SharesName(0)} {
		must(t, os.WriteFile(filepath.Join(older, name), read(t, filepath.Join(q.outbox, name)), 0o644))
	}
	if f, rejected, err := find(q.pol, older, side.outbox, side.verifier); err != nil || f != nil || rejected != nil {
		t.Fatalf("with no record of the generation restored in its own copy: %+v, %+v, %v", f, rejected, err)
	}
	if n := len(c2.audit.Events()); n != len(events) {
		t.Fatalf("custodian two's log grew by %d events over what is no chain to follow", n-len(events))
	}

	// It tends the standby's chain as the two do: its word to the standby's
	// sentinel, and its share of the generation sealed after that.
	k2 := q.continuing(2, side)
	must(t, k2.Tend(context.Background()))
	words.answer(q.pol.Custody.Custodians[1].Endpoint, k2)
	wordTaken(t, side, 2, k2)
	writeModel(t, restored, "weights v4, trained on the standby", 1.5, -2)
	rec3 := side.wait(t, 3)
	side.named(t, 3)
	if got := rec3.Custody.Custodians[1].EscrowKey; got == escrow.KeyTag(c2.escrow.PublicKey()) {
		t.Fatalf("custodian two's share of generation 3 went to its escrow key of the policy, not to the key its word offers")
	}
	before := len(c2.audit.Events())
	tend(t, k2)
	held := 0
	for _, e := range c2.audit.Events()[before:] {
		if e.Kind != audit_event.KindKeyShareHeld {
			continue
		}
		var h shareHeldPayload
		must(t, json.Unmarshal(e.Payload, &h))
		if h.Sentinel == standbyID && h.Generation == 3 && string(h.KeyID) == rec3.KeyID {
			held++
		}
	}
	if held != 1 {
		t.Fatalf("custodian two holds %d shares of the standby's generation 3", held)
	}

	// A custodian follows once. A log that says it followed two generations
	// is not read as either.
	twice := on
	twice.Generation, twice.BundleSHA256 = on.Generation+1, strings.Repeat("c", 64)
	raw, err := json.Marshal(twice)
	must(t, err)
	_, err = c2.audit.Emit(audit_event.KindChainContinued, raw, "", "", "")
	must(t, err)
	if _, err := ReadProgress(q.pol, c2.audit.Events()); err == nil || !strings.Contains(err.Error(), "two records that this custodian follows the others") {
		t.Fatalf("a log with two followings: %v", err)
	}
}

// Custodian two's decision ran out before the standby had sealed anything:
// it is closed on its record, and the custodian is one still. When the
// trigger stands and there is a chain to follow, it follows without
// deciding again: one decision on its record, and no second.
func TestCustodians_OneWhoseDecisionRanOutFollowsWithoutDecidingAgain(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	q.spoiledCopy(2, 1)
	c2 := q.custodians[1]
	wired := func(cfg *Config) { cfg.StandbyOutbox, cfg.StandbySentinel = side.outbox, side.verifier }
	two, err := q.executorWith(2, wired)
	must(t, err)
	type result struct {
		rep Report
		err error
	}
	done := make(chan result, 1)
	go func() {
		rep, err := two.Run(context.Background())
		done <- result{rep, err}
	}()
	_, reports, _ := q.failedOver(side, 1, 3)
	q.until("custodian two to find its share wanting, and to tell the standby", func() bool {
		return q.did(2, audit_event.KindCustodyFault) && q.did(2, audit_event.KindKeyReleaseDenied)
	})
	q.pass(q.life())
	r := <-done
	must(t, r.err)
	if r.rep.Status != StatusNotCompleted || kindsOf(c2)[audit_event.KindFailoverNotCompleted] != 1 {
		t.Fatalf("custodian two, its decision run out: %+v, %v", r.rep, c2.audit.kinds())
	}

	words := &keeperWords{keepers: map[string]*Keeper{}}
	keepers := map[int]*Keeper{}
	for _, i := range []int{1, 3} {
		k := q.continuing(i, side)
		must(t, k.Tend(context.Background()))
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
		keepers[i] = k
	}
	restored := filepath.Join(q.restores, chain[1].KeyID)
	q.goesOn(side, restored, filepath.Join(q.outbox, reports[1].Genome.Bundle), words)
	for _, i := range []int{1, 3} {
		wordTaken(t, side, i, keepers[i])
	}
	writeModel(t, restored, "weights v3, trained on the standby", 1.5, -2)
	side.wait(t, 2)
	side.named(t, 2)

	// The trigger stands, and it is started on it again.
	two, err = q.executorWith(2, wired)
	must(t, err)
	rep, err := two.Run(context.Background())
	must(t, err)
	kinds := kindsOf(c2)
	if rep.Status != StatusFollowed || rep.Continued == nil || rep.Continued.Generation != 2 || len(rep.Continued.FollowedBy) != 2 ||
		kinds[audit_event.KindFailoverDecided] != 1 || kinds[audit_event.KindFailoverNotCompleted] != 1 || kinds[audit_event.KindChainContinued] != 1 {
		t.Fatalf("custodian two: %+v, continued %+v; its audit log %v", rep, rep.Continued, c2.audit.kinds())
	}
}

// What the standby's sentinel dealt is not the policy's dealing: custodian
// two's share went to a key that is not its escrow key of the policy, and
// no word of custodian two's offers it. The words of the two others stand
// beside their shares all the same — and the record is not followed: a
// custodian holds it as every custodian holds a record of that chain.
func TestCustodians_ADealingThatIsNotThePolicysIsNotFollowed(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	side := newStandbySide(t)
	q.turning(side)
	chain := q.compromised()
	q.spoiledCopy(2, 1)
	_, standbyID, _ := q.pol.StandbySentinel()
	_, reports, _ := q.failedOver(side, 1, 3)
	words := &keeperWords{keepers: map[string]*Keeper{}}
	keepers := map[int]*Keeper{}
	for _, i := range []int{1, 3} {
		k := q.continuing(i, side)
		must(t, k.Tend(context.Background()))
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
		keepers[i] = k
	}
	elsewhere, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	restored := filepath.Join(q.restores, chain[1].KeyID)
	q.goesOn(side, restored, filepath.Join(q.outbox, reports[1].Genome.Bundle), words, func(c *sentinel.CustodyConfig) {
		c.Custodians[1].Standing = elsewhere.PublicKey()
	})
	for _, i := range []int{1, 3} {
		wordTaken(t, side, i, keepers[i])
	}
	writeModel(t, restored, "weights v3, trained on the standby", 1.5, -2)
	rec := side.wait(t, 2)
	side.named(t, 2)
	if got := rec.Custody.Custodians[1].EscrowKey; got != escrow.KeyTag(elsewhere.PublicKey()) {
		t.Fatalf("the drill did not deal custodian two's share elsewhere: %s", got)
	}
	doc, err := sentinel.CheckShares(side.outbox, rec)
	must(t, err)
	gen1 := &sentinel.RestoredGeneration{Generation: 1, BundleSHA256: chain[1].BundleSHA256}
	if by, err := q.pol.wordsBeside(q.pol.Custody.Custodians, rec.Custody, doc, standbyID, q.verifiers, gen1); err != nil || len(by) != 2 {
		t.Fatalf("the words of the two beside their shares: %+v (%v)", by, err)
	}
	var none tee.Verifier
	f, rejected, err := FindFollowing(q.custodians[1].outbox, side.outbox, q.pol, OwnSet(q.pol, q.verifiers), nil, none, side.verifier)
	if err != nil || f != nil || rejected == nil || !strings.Contains(rejected.Reason, "share 2 is encapsulated to the key") {
		t.Fatalf("a dealing that is not the policy's: %+v, %+v, %v", f, rejected, err)
	}
}
