// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// fakeStandby gives a custodian what a test says the standby holds.
type fakeStandby struct {
	assembling ids.KeyID
	files      map[string][]byte
	// asked are the words of the sentinel's it was asked for, by file.
	asked []string
}

func (f *fakeStandby) FetchAssembling(context.Context, string) (kms.Assembling, error) {
	return kms.Assembling{KeyID: f.assembling}, nil
}

func (f *fakeStandby) FetchOutboxFile(_ context.Context, _, name string, _ int64) ([]byte, error) {
	if raw, ok := f.files[name]; ok {
		return raw, nil
	}
	return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted, "the standby holds no "+name, nil)
}

func (f *fakeStandby) FetchOutboxWord(_ context.Context, _ string, word kms.OutboxWord) ([]byte, error) {
	f.asked = append(f.asked, word.Name)
	if raw, ok := f.files[word.Name]; ok {
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) == word.SHA256 {
			return raw, nil
		}
	}
	return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted, "the standby holds no "+word.Name+" of that digest", nil)
}

// copyRecords copies the outbox's records and shares files — no bundle —
// into a directory of its own: a custodian's copy.
func copyRecords(t *testing.T, from string) string {
	t.Helper()
	to := t.TempDir()
	entries, err := os.ReadDir(from)
	must(t, err)
	for _, e := range entries {
		if sentinel.IsPublicFile(e.Name()) {
			raw, err := os.ReadFile(filepath.Join(from, e.Name()))
			must(t, err)
			must(t, os.WriteFile(filepath.Join(to, e.Name()), raw, 0o644))
		}
	}
	return to
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	must(t, err)
	return raw
}

// vouchKey is vouch for a key the standby names with no word of the
// sentinel's beside it: the custodian goes by the word of its own copy.
func (e *Executor) vouchKey(ctx context.Context, t Trigger, kid ids.KeyID) (vouched, error) {
	return e.vouch(ctx, t, kms.Named{KeyID: kid})
}

// finding reports whether what vouch answered is what the custodian found
// of the generation — its word on it — and not that it could not find
// out.
func finding(err error) bool { return errors.As(err, new(*kms.NotVouched)) }

// What a custodian holds a generation to before it releases a share of
// it, refusal by refusal. Each is a generation the standby named and this
// custodian releases no share of: one it found wanting — its word on that
// generation — or one it could not hold to its checks, which is no word
// on it.
func TestCustodians_WhatAGenerationIsHeldTo(t *testing.T) {
	q := newQuorum(t)
	chain := q.compromised()
	tr := NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	if tr == nil || tr.Kind != TriggerCompromise || tr.reportedLast().Generation != 1 {
		t.Fatalf("trigger %+v", tr)
	}
	kid0, kid1 := ids.KeyID(chain[0].KeyID), ids.KeyID(chain[1].KeyID)
	ctx := context.Background()
	silent := &fakeStandby{files: map[string][]byte{}}
	with := func(edit func(*Config)) *Executor {
		t.Helper()
		ex, err := q.executorWith(1, func(c *Config) {
			c.Standby = silent
			if edit != nil {
				edit(c)
			}
		})
		must(t, err)
		return ex
	}
	lastSaid := func(l sentinel.Link, at time.Time) Trigger {
		c := *tr.Compromise
		c.Last = &l
		out := *tr
		out.Compromise, out.At = &c, at
		return out
	}

	// As it stands the generation passes, and what comes back is this
	// custodian's own share of it and the genome its record names.
	v, err := with(nil).vouchKey(ctx, *tr, kid1)
	must(t, err)
	if v.rec.Generation != 1 || v.keyID != kid1 || len(v.shares) != 1 || v.shares[0].KeyID != kid1 || v.shares[0].Share.Index != 1 || v.expected.BundleSHA256 != chain[1].BundleSHA256 || v.expected.TreeSHA256 == "" {
		t.Fatalf("vouched %+v", v)
	}
	// A copy of the bundle that does not serve is said to be so, and the
	// restore is held to the record alone, as where there is none.
	whole, err := os.ReadFile(filepath.Join(q.outbox, chain[1].Bundle))
	must(t, err)
	for name, tc := range map[string]struct {
		lays func(path string) error
		says string
	}{
		"no copy":                 {func(string) error { return nil }, ""},
		"one that cannot be read": {func(path string) error { return os.Mkdir(path, 0o700) }, "is a directory"},
		"other bytes":             {func(path string) error { return os.WriteFile(path, append(bytes.Clone(whole), 0), 0o600) }, "and its seal record says " + chain[1].BundleSHA256},
	} {
		own, log := t.TempDir(), &lockedBuffer{}
		must(t, os.CopyFS(own, os.DirFS(q.outbox)))
		must(t, os.Remove(filepath.Join(own, chain[1].Bundle)))
		must(t, tc.lays(filepath.Join(own, chain[1].Bundle)))
		v, err := with(func(c *Config) { c.Outbox, c.Log = own, slog.New(slog.NewTextHandler(log, nil)) }).vouchKey(ctx, *tr, kid1)
		must(t, err)
		if v.expected.BundleSHA256 != chain[1].BundleSHA256 || v.expected.PayloadSHA256 != chain[1].PayloadSHA256 || v.expected.TreeSHA256 != "" {
			t.Errorf("%s: it expects %+v", name, v.expected)
		}
		if said := strings.Contains(log.String(), "own copy of the bundle does not serve"); said != (tc.says != "") || !strings.Contains(log.String(), tc.says) {
			t.Errorf("%s: its log says %q", name, log.String())
		}
	}
	// An older generation, within the policy's bounds, passes too: the
	// standby may hold no newer one.
	if v, err = with(nil).vouchKey(ctx, *tr, kid0); err != nil || v.rec.Generation != 0 {
		t.Fatalf("generation 0: %+v, %v", v.rec, err)
	}

	otherKey := ids.KeyID(chain[1].KeyID[:len(chain[1].KeyID)-12] + "0123456789ab")
	afterIt := ids.KeyID(strings.Replace(chain[1].KeyID, "-g1-", "-g9-", 1))
	for name, tc := range map[string]struct {
		ex    *Executor
		t     Trigger
		kid   ids.KeyID
		want  string
		found bool
	}{
		"a name that is no genome key's":      {with(nil), *tr, "dek-1", `"dek-1" is not a genome key's ID`, true},
		"a generation neither holds":          {with(nil), *tr, afterIt, "ends before generation 9, and the standby gave no record of generation 2", false},
		"another key than the chain's":        {with(nil), *tr, otherKey, "generation 1 is sealed under key " + chain[1].KeyID, true},
		"after the sentinel's last word":      {with(nil), lastSaid(sentinel.Link{Generation: 0, BundleSHA256: chain[0].BundleSHA256}, tr.At), kid1, "generation 1 is after generation 0, the last the sentinel names", true},
		"another bundle than the last word's": {with(nil), lastSaid(sentinel.Link{Generation: 1, BundleSHA256: strings.Repeat("ab", 32)}, tr.At), kid1, "the sentinel's last word names bundle " + strings.Repeat("ab", 32), true},
		"sealed after the cutoff":             {with(nil), lastSaid(*tr.reportedLast(), chain[1].SealedAt.Add(-time.Millisecond)), kid1, "generation 1 was sealed at", true},
		"a last word that names nothing": {with(nil), func() Trigger {
			c := *tr.Compromise
			c.Last = nil
			out := *tr
			out.Compromise = &c
			return out
		}(), kid1, "names no sealed generation: nothing is vouched for", true},
	} {
		if _, err := tc.ex.vouchKey(ctx, tc.t, tc.kid); err == nil || !strings.Contains(err.Error(), tc.want) || finding(err) != tc.found {
			t.Errorf("%s: %v (found: %v)", name, err, finding(err))
		}
	}

	// The policy's bound on the age of the state.
	q.resign(func(p *Policy) { p.MaxRPOSeconds = 1 })
	if _, err := with(nil).vouchKey(ctx, lastSaid(*tr.reportedLast(), chain[1].SealedAt.Add(time.Hour)), kid1); err == nil || !strings.Contains(err.Error(), "the policy allows at most 1s") || !finding(err) {
		t.Errorf("past the policy's bound: %v", err)
	}
	q.resign(func(p *Policy) { p.MaxRPOSeconds = 0 })

	// Dealt to another set than the policy's custodians: another
	// threshold, or a share to a key that is not that custodian's.
	stranger, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	strangerPEM, err := escrow.PublicPEM(stranger.PublicKey())
	must(t, err)
	was := q.pol
	q.resign(func(p *Policy) { c := *p.Custody; c.Threshold = 3; p.Custody = &c })
	if _, err := with(nil).vouchKey(ctx, *tr, kid1); err == nil || !strings.Contains(err.Error(), "generation 1: dealt 2 of 3; the policy's custody is 3 of 3") || !finding(err) {
		t.Errorf("another threshold: %v", err)
	}
	q.pol = was
	q.resign(func(p *Policy) {
		c := *p.Custody
		c.Custodians = append([]Custodian(nil), c.Custodians...)
		c.Custodians[2].EscrowPublicKeyPEM = string(strangerPEM)
		p.Custody = &c
	})
	if _, err := with(nil).vouchKey(ctx, *tr, kid1); err == nil || !strings.Contains(err.Error(), "generation 1: share 3 is encapsulated to the key") || !strings.Contains(err.Error(), "and no word of it offers another") || !finding(err) {
		t.Errorf("a share to a key that is not that custodian's: %v", err)
	}
	q.pol = was

	// The shares of the generation are not there, or they are there and
	// are not the record's sharing: the standby is asked, and has none to
	// give. The custodian could not check, and found nothing.
	bare := copyRecords(t, q.outbox)
	must(t, os.Remove(filepath.Join(bare, sentinel.SharesName(1))))
	if _, err := with(func(c *Config) { c.Outbox = bare }).vouchKey(ctx, *tr, kid1); err == nil || !strings.Contains(err.Error(), "the standby's shares of generation 1") || finding(err) {
		t.Errorf("no shares anywhere: %v", err)
	}
	must(t, os.WriteFile(filepath.Join(bare, sentinel.SharesName(1)), read(t, filepath.Join(q.outbox, sentinel.SharesName(0))), 0o644))
	if _, err := with(func(c *Config) { c.Outbox = bare }).vouchKey(ctx, *tr, kid1); err == nil || !strings.Contains(err.Error(), "the standby's shares of generation 1") || finding(err) {
		t.Errorf("the shares of another generation under this one's name: %v", err)
	}
	if !bytes.Equal(read(t, filepath.Join(bare, sentinel.SharesName(1))), read(t, filepath.Join(q.outbox, sentinel.SharesName(0)))) {
		t.Error("a file of the copy was changed with nothing to put in its place")
	}
	// The standby gives shares that are not the record's sharing: refused
	// before they are taken in.
	must(t, os.Remove(filepath.Join(bare, sentinel.SharesName(1))))
	wrong := &fakeStandby{files: map[string][]byte{sentinel.SharesName(1): read(t, filepath.Join(q.outbox, sentinel.SharesName(0)))}}
	if _, err := with(func(c *Config) { c.Outbox, c.Standby = bare, wrong }).vouchKey(ctx, *tr, kid1); err == nil || !strings.Contains(err.Error(), "the standby's shares of generation 1") || finding(err) {
		t.Errorf("the standby's shares of another generation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(bare, sentinel.SharesName(1))); err == nil {
		t.Error("shares that are not the record's were taken into the custodian's copy")
	}

	// A record the standby gives is held to the sentinel's key and to the
	// generation it is given as, before it is taken in. Bytes that are not
	// that record say nothing of the generation: the way they came by is
	// not attested.
	behind := t.TempDir()
	for _, name := range []string{sentinel.RecordName(0), sentinel.SharesName(0)} {
		must(t, os.WriteFile(filepath.Join(behind, name), read(t, filepath.Join(q.outbox, name)), 0o644))
	}
	for name, file := range map[string][]byte{
		"a record under another key":       []byte(`{"schema":"vault-genome/seal-record/v2"}`),
		"the record of another generation": read(t, filepath.Join(q.outbox, sentinel.RecordName(0))),
	} {
		gives := &fakeStandby{files: map[string][]byte{sentinel.RecordName(1): file}}
		if _, err := with(func(c *Config) { c.Outbox, c.Standby = behind, gives }).vouchKey(ctx, *tr, kid1); err == nil || !strings.Contains(err.Error(), "the standby's record of generation 1") || finding(err) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(behind, sentinel.RecordName(1))); err == nil {
			t.Errorf("%s was taken into the custodian's copy", name)
		}
	}

	// A record that verifies under the sentinel's key and is of another
	// chain — another run of that sentinel, on another state — does not
	// follow the custodian's own generation 0, and is not taken in. That
	// is a finding: the record is the sentinel's, and not of the chain
	// this custodian holds.
	elsewhere := newQuorum(t)
	elsewhere.sentinelKey = q.sentinelKey
	writeModel(t, elsewhere.state, "weights of another run", 3, 4)
	elsewhere.compromised()
	foreign := &fakeStandby{files: map[string][]byte{sentinel.RecordName(1): read(t, filepath.Join(elsewhere.outbox, sentinel.RecordName(1)))}}
	if _, err := with(func(c *Config) { c.Outbox, c.Standby = behind, foreign }).vouchKey(ctx, *tr, kid1); err == nil || !strings.Contains(err.Error(), "the standby's record of generation 1: it does not follow generation 0 of this custodian's chain") || !finding(err) {
		t.Errorf("a record of another chain: %v", err)
	}
	if _, err := os.Stat(filepath.Join(behind, sentinel.RecordName(1))); err == nil {
		t.Error("a record of another chain was taken into the custodian's copy")
	}

	// A record that verifies and does not follow the custodian's own
	// chain: the chain of another run under the same key.
	fork := t.TempDir()
	must(t, os.WriteFile(filepath.Join(fork, sentinel.RecordName(0)), read(t, filepath.Join(q.outbox, sentinel.RecordName(1))), 0o644))
	chainOfOne, _, err := sentinel.ReadChain(fork, q.sentinelKey.Public())
	if err != nil || len(chainOfOne) != 0 {
		t.Fatalf("a record under the name of another generation: %v, %v", chainOfOne, err)
	}
	orphan := t.TempDir()
	must(t, os.WriteFile(filepath.Join(orphan, sentinel.RecordName(1)), read(t, filepath.Join(q.outbox, sentinel.RecordName(1))), 0o644))
	// A copy that begins after the generation named asks the standby for
	// what lies before its first record. A standby with nothing to give
	// leaves the custodian where it was; a record that verifies and is of
	// another chain is not the one the copy's first record names as its
	// parent, and is not taken in.
	if _, err := with(func(c *Config) { c.Outbox = orphan }).vouchKey(ctx, *tr, kid0); err == nil || !strings.Contains(err.Error(), "this custodian's copy of the outbox begins after generation 0, and the standby gave no record of generation 0") || finding(err) {
		t.Errorf("a generation before the copy's first: %v", err)
	}
	stray := &fakeStandby{files: map[string][]byte{sentinel.RecordName(0): read(t, filepath.Join(elsewhere.outbox, sentinel.RecordName(0)))}}
	if _, err := with(func(c *Config) { c.Outbox, c.Standby = orphan, stray }).vouchKey(ctx, *tr, kid0); err == nil || !strings.Contains(err.Error(), "the standby's record of generation 0: generation 1 of this custodian's chain does not name it as its parent") || !finding(err) {
		t.Errorf("a record of another chain before the copy's first: %v", err)
	}
	if _, err := os.Stat(filepath.Join(orphan, sentinel.RecordName(0))); err == nil {
		t.Error("a record of another chain was taken into the custodian's copy before its first")
	}

	// A custodian whose escrow key does not parse has no tag, and matches
	// nothing: a policy is signed and read only with keys that do.
	if tag := (Custodian{EscrowPublicKeyPEM: "no key"}).escrowTag(); tag != "" {
		t.Errorf("the tag of no key: %q", tag)
	}

	// A copy that cannot be read is an error, not an empty chain — and
	// no finding.
	if _, err := with(func(c *Config) { c.Outbox = filepath.Join(behind, "gone") }).vouchKey(ctx, *tr, kid1); !errors.Is(err, os.ErrNotExist) || finding(err) {
		t.Errorf("a copy that is not there: %v", err)
	}
}

// Why a copy of a bundle does not serve is told with what it is: the bytes of
// another, or a list of files that no restore may follow.
func TestTreeIn_SaysWhyACopyDoesNotServe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gen-000001.genome")
	blob, _, err := bundle.SealBytes(bundle.Header{ContentKind: bundle.ContentDir, ContentRef: "/m", ContentSnapshot: json.RawMessage(`{"components":[{"path":"../out"}]}`)}, []byte("weights"))
	must(t, err)
	must(t, os.WriteFile(path, blob, 0o600))
	id, err := bundle.Identify(path)
	must(t, err)
	for sum, says := range map[string]string{
		"sha256:00": path + " hashes to " + id.SHA256 + ", and its seal record says sha256:00",
		id.SHA256:   path + `: tree: component path "../out" is not inside the restored directory`,
	} {
		if digest, err := treeIn(path, sum); digest != "" || err == nil || err.Error() != says {
			t.Errorf("a copy whose seal record says %s: %q, %v", sum, digest, err)
		}
	}
}

// A generation escrowed to one authority has no share for a custodian,
// whatever names it.
func TestCustodians_AGenerationOfOneAuthoritysEscrowIsNotACustodians(t *testing.T) {
	q := newQuorum(t)
	one, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	s, err := sentinel.New(sentinel.Config{Source: dirSource{q.state}, Outbox: q.outbox, Key: q.sentinelKey, Escrow: one.PublicKey(),
		Wires: []sentinel.Wire{&sentinel.PathWire{Path: q.canary}}, Interval: 20 * time.Millisecond, Settle: 40 * time.Millisecond})
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan sentinel.Result, 1)
	go func() { res, _ := s.Run(ctx); done <- res }()
	chain := q.waitChain(1)
	must(t, os.WriteFile(q.canary, []byte("touched"), 0o600))
	<-done
	cancel()
	tr := NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	ex, err := q.executorWith(1, func(c *Config) { c.Standby = &fakeStandby{} })
	must(t, err)
	if _, err := ex.vouchKey(context.Background(), *tr, ids.KeyID(chain[0].KeyID)); err == nil || !strings.Contains(err.Error(), "generation 0's key is escrowed to one authority, not held in shares") || !finding(err) {
		t.Fatalf("a generation of one authority's escrow: %v", err)
	}
}

// When the policy pins the primary's chip, a custodian vouches only for a
// record that carries the chip's report at a measurement the policy pins,
// and takes a later word of the sentinel from the standby only under the
// same chip.
func TestCustodians_ThePrimarysChipIsHeldToThePolicysPin(t *testing.T) {
	q := newQuorum(t)
	var err error
	q.chip, err = tee.NewSimulated([]byte("primary-v1"), bytes.Repeat([]byte{6}, 32))
	must(t, err)
	pin := func(m tee.Measurement) {
		q.resign(func(p *Policy) {
			p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(m)}, AttestorPublicKey: q.chip.PublicKey()}
		})
	}
	pin(q.chip.Measurement())
	chain := q.compromised()
	verifier := tee.NewSimulatedVerifier(q.chip.PublicKey(), q.chip.Measurement())
	tr := NewWatcher(q.pol, q.outbox, time.Now, verifier).Observe()
	if tr == nil || len(tr.PrimaryMeasurement) == 0 {
		t.Fatalf("trigger %+v", tr)
	}
	kid := ids.KeyID(chain[1].KeyID)
	ex, err := q.executor(1)
	must(t, err)
	if _, err := ex.vouchKey(context.Background(), *tr, kid); err != nil {
		t.Fatalf("a record under the pinned chip: %v", err)
	}

	// The same records under a policy that pins another measurement.
	other := bytes.Repeat([]byte{0x5a}, len(q.chip.Measurement()))
	pin(other)
	ex, err = q.executor(1)
	must(t, err)
	if _, err := ex.vouchKey(context.Background(), *tr, kid); err == nil || !strings.Contains(err.Error(), "which the policy does not pin as the primary") || !finding(err) {
		t.Fatalf("a record at a measurement the policy does not pin: %v", err)
	}
	// And under a verifier the chip's reports do not pass.
	pin(q.chip.Measurement())
	stranger, err := tee.NewSimulated([]byte("another"), bytes.Repeat([]byte{8}, 32))
	must(t, err)
	ex, err = q.executorWith(1, func(c *Config) { c.Primary = tee.NewSimulatedVerifier(stranger.PublicKey(), stranger.Measurement()) })
	must(t, err)
	if _, err := ex.vouchKey(context.Background(), *tr, kid); err == nil || !finding(err) {
		t.Fatalf("a record whose report does not verify: %v", err)
	}
	// A verifier that could not reach the chip's maker has found nothing:
	// the report was neither found the primary's nor found another's.
	ex, err = q.executorWith(1, func(c *Config) { c.Primary = unreachable{} })
	must(t, err)
	if _, err := ex.vouchKey(context.Background(), *tr, kid); err == nil || !errors.Is(err, tee.ErrUnreachable) || finding(err) {
		t.Fatalf("a record whose report could not be verified: %v", err)
	}

	// A custodian that last saw generation 0 named takes the later word
	// the standby names when it is under the chip, and only then.
	hb := *tr
	hb.Kind, hb.Compromise = TriggerHeartbeatTimeout, nil
	hb.Heartbeat = &sentinel.Heartbeat{Seq: 1, Last: &sentinel.Link{Generation: 0, BundleSHA256: chain[0].BundleSHA256}}
	hb.At = chain[0].SealedAt
	named, err := q.rest.Words(q.sentinelKey.Public())
	must(t, err)
	if len(named) != 2 || named[0].Name != sentinel.HeartbeatFile || named[1].Name != sentinel.CompromiseFile {
		t.Fatalf("the words of the sentinel's the standby names: %+v", named)
	}
	ex, err = q.executor(1)
	must(t, err)
	if last, at, err := ex.lastWord(context.Background(), hb, named); err != nil || last.Generation != 1 || !at.After(chain[1].SealedAt) {
		t.Fatalf("the later word under the chip: %+v at %s: %v", last, at, err)
	}
	// A standby that names no word: the custodian goes by its own.
	if last, at, err := ex.lastWord(context.Background(), hb, nil); err != nil || last.Generation != 0 || !at.Equal(hb.At) {
		t.Fatalf("with no word named: %+v at %s: %v", last, at, err)
	}
	// The maker of the primary's chip does not answer for the report on
	// the word named: whether it counts is not found out, and that is no
	// finding on the generation.
	ex, err = q.executorWith(1, func(c *Config) { c.Primary = unreachable{} })
	must(t, err)
	if _, _, err := ex.lastWord(context.Background(), hb, named); err == nil || !errors.Is(err, tee.ErrUnreachable) {
		t.Fatalf("a word whose report could not be verified: %v", err)
	}
	if _, err := ex.vouch(context.Background(), hb, kms.Named{KeyID: kid, Words: named}); err == nil || !errors.Is(err, tee.ErrUnreachable) || finding(err) {
		t.Fatalf("a generation held to a word whose report could not be verified: %v", err)
	}
	ex, err = q.executorWith(1, func(c *Config) { c.Primary = tee.NewSimulatedVerifier(stranger.PublicKey(), stranger.Measurement()) })
	must(t, err)
	if last, at, err := ex.lastWord(context.Background(), hb, named); err != nil || last.Generation != 0 || !at.Equal(hb.At) {
		t.Fatalf("a later word that is not under the chip was taken: %+v at %s: %v", last, at, err)
	}
	if _, err := ex.vouch(context.Background(), hb, kms.Named{KeyID: kid, Words: named}); err == nil || !strings.Contains(err.Error(), "generation 1 is after generation 0") || !finding(err) {
		t.Fatalf("with its own word only: %v", err)
	}
	// And a later word under a chip whose report verifies, at a
	// measurement the policy does not pin: it is not the primary's word
	// either.
	pin(other)
	ex, err = q.executor(1)
	must(t, err)
	if last, at, err := ex.lastWord(context.Background(), hb, named); err != nil || last.Generation != 0 || !at.Equal(hb.At) {
		t.Fatalf("a later word under a chip the policy does not pin was taken: %+v at %s: %v", last, at, err)
	}
}

// unreachable is a verifier whose chip maker does not answer.
type unreachable struct{}

func (unreachable) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "gcp-sev: fetch VCEK", fmt.Errorf("%w: no route to AMD KDS", tee.ErrUnreachable))
}

// How a custodian's run ends when it does not end in a confirmed restore.
func TestCustodians_HowARunEndsOtherwise(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	// A decision of this drill lives a minute: several run out below, and
	// the policy stands for an hour.
	q.resign(func(p *Policy) { p.Custody.DecisionSeconds = 60 })
	chain := q.compromised()
	tr := NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	trigger := *tr
	trigger.PrimaryMeasurement = tee.Measurement(bytes.Repeat([]byte{1}, 32)) // as a pinned primary's record gives it
	ctx := context.Background()

	// A policy that has expired by the custodian's clock: declined, on the
	// record, and the serial is not spent.
	late := shared_time.NewFakeClock(time.Now().Add(2 * time.Hour))
	ex, err := q.executorWith(1, func(c *Config) { c.Clock = late })
	must(t, err)
	rep, err := ex.Failover(ctx, trigger)
	must(t, err)
	if rep.Status != StatusDeclined || !strings.Contains(rep.Decision.Reason, "expired") || rep.Decision.DecisionID != "" {
		t.Fatalf("an expired policy: %+v", rep.Decision)
	}
	declined := decidedPayloadOf(t, q.custodians[0].audit.Events())
	if declined.Decision != DecisionDeclined || declined.PrimaryMeasurementHex == "" || declined.Generation != nil {
		t.Fatalf("the decision on record %+v", declined)
	}
	// Under a policy that names one standby the record of a trigger
	// declined names it, as every decision does: there is nowhere else.
	if declined.StandbyEndpoint == "" || declined.StandbyKind == "" || declined.StandbyEndpoint != q.pol.Standby.Endpoint {
		t.Fatalf("the standby in the record of the trigger declined: %q, %q", declined.StandbyKind, declined.StandbyEndpoint)
	}

	// Nothing to name the decision by, or a log that does not take it:
	// nothing moves.
	ex, err = q.executorWith(2, func(c *Config) { c.IDs = failingIDs{} })
	must(t, err)
	if rep, err = ex.Failover(ctx, trigger); err == nil || rep.Status != StatusFailed || !strings.Contains(rep.Error, "id source down") {
		t.Fatalf("no decision ID: %+v, %v", rep, err)
	}
	refusing := &refusingAudit{memAudit: q.custodians[1].audit, refuse: audit_event.KindFailoverDecided}
	ex, err = q.executorWith(2, func(c *Config) { c.Audit = refusing })
	must(t, err)
	if rep, err = ex.Failover(ctx, trigger); err == nil || rep.Status != StatusFailed || !strings.Contains(rep.Error, "audit log refused the record") {
		t.Fatalf("a decision that cannot be recorded: %+v, %v", rep, err)
	}
	if n := len(q.custodians[1].audit.acts()); n != 0 {
		t.Fatalf("custodian two recorded %d events", n)
	}

	// The run is called off while it waits.
	ex, err = q.executor(2)
	must(t, err)
	waiting, cancel := context.WithCancel(ctx)
	ended := make(chan error, 1)
	go func() { _, err := ex.Failover(waiting, trigger); ended <- err }()
	deadline := time.Now().Add(10 * time.Second)
	for len(q.custodians[1].audit.Events()) < 4 && time.Now().Before(deadline) { // decided, handshake, attested, released
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run called off: %v", err)
	}
	// Its decision is open on its record, and the policy is not spent by
	// it (decision 5). A custodian started again takes that decision up —
	// the same one, and no second — releases its share again, and, with
	// nobody else deciding, closes it when its life has run out.
	c2 := q.custodians[1]
	open := decidedPayloadOf(t, c2.audit.Events())
	// runOut has custodian two act on the trigger and, once its log holds
	// that many releases, lets the life of a decision pass.
	runOut := func(releases int) (Report, error) {
		t.Helper()
		ex, err := q.executor(2)
		must(t, err)
		type end struct {
			rep Report
			err error
		}
		ended := make(chan end, 1)
		go func() { rep, err := ex.Failover(ctx, trigger); ended <- end{rep, err} }()
		q.until("custodian two's release", func() bool { return kindsOf(c2)[audit_event.KindKeyReleaseAuthorized] == releases })
		q.pass(q.life())
		got := <-ended
		return got.rep, got.err
	}
	rep, err = runOut(2)
	if err != nil || rep.Status != StatusNotCompleted || !rep.Custody.TakenUp || rep.Decision.DecisionID != open.DecisionID || !rep.Decision.DecidedAt.Equal(open.DecidedAt) {
		t.Fatalf("a decision taken up from the log: %+v, %v", rep, err)
	}
	if got := kindsOf(c2); got[audit_event.KindFailoverDecided] != 1 || got[audit_event.KindKeyReleaseAuthorized] != 2 || got[audit_event.KindFailoverNotCompleted] != 1 {
		t.Fatalf("custodian two's log after it took its decision up: %v", got)
	}
	// With the first closed, the next trigger is a decision of its own.
	rep, err = runOut(3)
	if err != nil || rep.Status != StatusNotCompleted || rep.Custody.TakenUp || rep.Decision.DecisionID == open.DecisionID {
		t.Fatalf("a new decision after the first was closed: %+v, %v", rep, err)
	}
	if got := kindsOf(c2); got[audit_event.KindFailoverDecided] != 2 || got[audit_event.KindFailoverNotCompleted] != 2 {
		t.Fatalf("custodian two's log after its second decision: %v", got)
	}
	// A decision that ran out while nobody carried it out — the custodian
	// was not running — is closed on the record when the custodian is
	// back, and the trigger at hand is decided on anew.
	ex, err = q.executor(2)
	must(t, err)
	waiting, cancel = context.WithCancel(ctx)
	go func() { _, err := ex.Failover(waiting, trigger); ended <- err }()
	q.until("custodian two's third decision and its release", func() bool { return kindsOf(c2)[audit_event.KindKeyReleaseAuthorized] == 4 })
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a run called off: %v", err)
	}
	var left decidedPayload // the decision left open: the last on the log
	for _, e := range c2.audit.Events() {
		if e.Kind == audit_event.KindFailoverDecided {
			must(t, json.Unmarshal(e.Payload, &left))
		}
	}
	q.pass(q.life())
	rep, err = runOut(5)
	if err != nil || rep.Status != StatusNotCompleted || rep.Custody.TakenUp || rep.Decision.DecisionID == left.DecisionID {
		t.Fatalf("a decision that ran out while the custodian was down: %+v, %v", rep, err)
	}
	if got := kindsOf(c2); got[audit_event.KindFailoverDecided] != 4 || got[audit_event.KindFailoverNotCompleted] != 4 {
		t.Fatalf("custodian two's log after a decision ran out untended: %v", got)
	}
	var closing []notCompletedPayload
	for _, e := range c2.audit.Events() {
		if e.Kind == audit_event.KindFailoverNotCompleted {
			var c notCompletedPayload
			must(t, json.Unmarshal(e.Payload, &c))
			closing = append(closing, c)
		}
	}
	if c := closing[2]; c.DecisionID != left.DecisionID || !strings.Contains(c.Reason, "its life ran out while this custodian was not carrying it out") {
		t.Fatalf("the record that closes the decision nobody carried out: %+v", c)
	}
	must(t, CheckNotSpent(q.pol, c2.audit.Events()))

	// A log that no longer shows this custodian's own release cannot hold
	// a receipt to it: the run ends, and says why.
	c3 := q.custodians[2]
	ex, err = q.executorWith(3, func(c *Config) { c.Events = func() ([]audit_event.AuditEvent, error) { return nil, nil } })
	must(t, err)
	if rep, err = ex.Failover(ctx, trigger); err == nil || !strings.Contains(err.Error(), "records no authorized release of key "+`"`+chain[1].KeyID+`"`) {
		t.Fatalf("a release that is not on the record: %+v, %v", rep, err)
	}
	if got := c3.audit.kinds(); got[len(got)-1] != audit_event.KindKeyReleaseAuthorized {
		t.Fatalf("custodian three's log %v", got)
	}
}

// A standby that cannot be reached is waited for, with a growing pause,
// and the failover completes when it answers.
func TestCustodians_AStandbyThatIsNotReachableIsWaitedFor(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	q.down.Store(true)
	go func() {
		time.Sleep(300 * time.Millisecond)
		q.down.Store(false)
	}()
	reports, errs := q.run(1, 2)
	for n, rep := range reports {
		must(t, errs[n])
		if rep.Status != StatusRestored || rep.Genome.KeyID != chain[1].KeyID {
			t.Fatalf("report %+v", rep)
		}
		kinds := q.custodians[n].audit.kinds()
		handshakes := 0
		for _, k := range kinds {
			if k == audit_event.KindCrossCloudHandshakeInitiated {
				handshakes++
			}
		}
		if handshakes < 2 {
			t.Fatalf("custodian %d came to the standby %d times; it was down at first", n+1, handshakes)
		}
	}
}

// lying is a standby whose unattested word names a key it is not
// assembling.
type lying struct {
	StandbyReader
	says ids.KeyID
}

func (l *lying) FetchAssembling(context.Context, string) (kms.Assembling, error) {
	// It says it holds every custodian's share of that key: nothing in what
	// it says is a reason to bring a share again.
	return kms.Assembling{KeyID: l.says, Held: []uint32{1, 2, 3}}, nil
}

// The standby's unattested word only tells a custodian to come again; the
// attested answer is what it acts on. When the two disagree the custodian
// releases nothing more, stops following the unattested word, and still
// confirms the restore.
func TestCustodians_TheUnattestedWordIsNotActedOn(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	chain := q.compromised()
	older := ids.KeyID(chain[0].KeyID)
	ex1, err := q.executorWith(1, func(c *Config) { c.Standby = &lying{StandbyReader: c.Standby, says: older} })
	must(t, err)
	ex3, err := q.executor(3)
	must(t, err)
	first := make(chan Report, 1)
	go func() {
		rep, err := ex1.Run(context.Background())
		if err != nil {
			t.Errorf("custodian one: %v", err)
		}
		first <- rep
	}()
	// Custodian one has released and been told, without attestation, of
	// another key; it comes again, and the attested answer is the key it
	// released for.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		kinds := q.custodians[0].audit.kinds()
		if len(kinds) > 0 && kinds[len(kinds)-1] == audit_event.KindKeyReleaseDenied {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	rep3, err := ex3.Run(context.Background())
	must(t, err)
	rep1 := <-first
	for _, rep := range []Report{rep1, rep3} {
		if rep.Status != StatusRestored || rep.Genome.KeyID != chain[1].KeyID || !*rep.Custody.ShareUsed {
			t.Fatalf("report %+v", rep)
		}
	}
	if len(rep1.Custody.Released) != 1 {
		t.Fatalf("custodian one released %v", rep1.Custody.Released)
	}
	denied, handshakes := 0, 0
	for _, k := range q.custodians[0].audit.kinds() {
		switch k {
		case audit_event.KindKeyReleaseDenied:
			denied++
		case audit_event.KindCrossCloudHandshakeInitiated:
			handshakes++
		}
	}
	if denied != 1 || handshakes != 2 {
		t.Fatalf("custodian one: %d handshakes, %d refusals; it comes again once and does not follow the word a second time", handshakes, denied)
	}
}

// A restore the standby signs for with a gate verdict the policy does not
// accept is no confirmed restore: the custodian's run ends on the
// receipt, and says what it said.
func TestCustodians_AReceiptThePolicyDoesNotAcceptEndsTheRun(t *testing.T) {
	q := newQuorum(t, 7, 7) // the door answers what the model's fixtures do not
	q.compromised()
	reports, errs := q.run(1, 3)
	for n, rep := range reports {
		if errs[n] == nil || rep.Status != StatusFailed || !strings.Contains(rep.Error, "gate verdict FAIL") {
			t.Fatalf("report %+v, err %v", rep, errs[n])
		}
	}
}

// A fault that cannot be put on the record is still not released over.
func TestCustodians_AFaultThatCannotBeRecordedIsStillAFault(t *testing.T) {
	q := newQuorum(t)
	chain := q.compromised()
	spoiled := copyRecords(t, q.outbox)
	doc, err := escrow.ParseShares(read(t, filepath.Join(spoiled, sentinel.SharesName(1))))
	must(t, err)
	doc.Shares[0].Ciphertext = doc.Shares[1].Ciphertext
	raw, err := doc.Marshal()
	must(t, err)
	must(t, os.WriteFile(filepath.Join(spoiled, sentinel.SharesName(1)), raw, 0o644))
	// As the sentinel dealt it: its record names the file.
	namedByItsRecord(t, q.sentinelKey, nil, spoiled, chain[1])
	refusing := &refusingAudit{memAudit: q.custodians[0].audit, refuse: audit_event.KindCustodyFault}
	ex, err := q.executorWith(1, func(c *Config) { c.Outbox, c.Audit, c.Standby = spoiled, refusing, &fakeStandby{} })
	must(t, err)
	tr := NewWatcher(q.pol, spoiled, time.Now, nil).Observe()
	if _, err := ex.vouchKey(context.Background(), *tr, ids.KeyID(chain[1].KeyID)); err == nil || !strings.Contains(err.Error(), "open share 1") {
		t.Fatalf("a share that does not open: %v", err)
	}
}
