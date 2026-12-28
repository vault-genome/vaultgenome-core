// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// The copy of the chains is the custodian's own: a directory no other user
// can open, made when there is none, with a directory for each sentinel's
// chain, named as the sentinel's key is named — and nothing else names a
// chain.
func TestChainCopy_IsTheCustodiansOwnAndNamesAChainBySentinel(t *testing.T) {
	if _, err := OpenChainCopy(""); err == nil {
		t.Fatal("a copy of the chains with no directory was opened")
	}
	open := filepath.Join(t.TempDir(), "open")
	must(t, os.Mkdir(open, 0o700))
	must(t, os.Chmod(open, 0o755))
	if _, err := OpenChainCopy(open); err == nil || !strings.Contains(err.Error(), "is open to other users") {
		t.Fatalf("a directory other users can open: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "chains")
	c, err := OpenChainCopy(dir)
	must(t, err)
	for _, path := range []string{dir} {
		info, err := os.Stat(path)
		must(t, err)
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("%s is made with mode %04o", path, info.Mode().Perm())
		}
	}
	for _, bad := range []string{"", "../outbox", "Sentinel-1", "a/b", "-a", strings.Repeat("a", 129)} {
		if _, err := c.Outbox(bad); err == nil {
			t.Fatalf("%q names a sentinel's chain", bad)
		}
	}
	got, err := c.Outbox("sentinel-0123abcd")
	must(t, err)
	if info, err := os.Stat(got); err != nil || info.Mode().Perm() != 0o700 || filepath.Dir(got) != dir {
		t.Fatalf("the chain's directory %s: %v %v", got, info, err)
	}
	must(t, os.WriteFile(filepath.Join(dir, "notes"), []byte("x"), 0o600))
	must(t, os.Mkdir(filepath.Join(dir, "Not-A-Chain"), 0o700))
	chains, err := c.Chains()
	must(t, err)
	if !slices.Equal(chains, []string{"sentinel-0123abcd"}) {
		t.Fatalf("the chains of the copy: %v", chains)
	}
}

// The copy holds only what holds where the custodian reads the outbox: a
// record under the sentinel's key that is the generation the custodian
// read, and a shares file held to its record. What does not hold there is
// left out, and taken once it does; what the copy holds once never changes,
// whatever is put where the custodian reads later. Of the sentinel's
// heartbeat the copy holds the latest: one put back older takes nothing
// from it, and one in the copy that does not verify is none of the
// sentinel's and gives way.
func TestChainCopy_HoldsOnlyWhatHoldsWhereItIsRead(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	pub := q.sentinelKey.Public()
	_, sid := q.pol.Sentinel()
	read := t.TempDir()
	copyOutbox(t, q.outbox, read)
	chain, _, err := sentinel.ReadChain(read, pub)
	must(t, err)
	c, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	dir, err := c.Outbox(sid)
	must(t, err)
	file := func(in, name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(in, name))
		if err != nil {
			return nil
		}
		return raw
	}

	// Where the custodian reads, generation 0's record is generation 1's,
	// and generation 1's shares are generation 0's: neither is taken.
	must(t, os.WriteFile(filepath.Join(read, sentinel.RecordName(0)), file(q.outbox, sentinel.RecordName(1)), 0o600))
	must(t, os.WriteFile(filepath.Join(read, sentinel.SharesName(1)), file(q.outbox, sentinel.SharesName(0)), 0o600))
	pending, err := c.Keep(sid, read, pub, chain)
	if len(pending) != 2 || err == nil || !strings.Contains(err.Error(), "generation 0") {
		t.Fatalf("with both spoiled where it reads: pending %d, %v", len(pending), err)
	}
	if file(dir, sentinel.RecordName(0)) != nil || file(dir, sentinel.SharesName(0)) != nil || file(dir, sentinel.SharesName(1)) != nil {
		t.Fatal("the copy took what does not hold where the custodian reads")
	}
	if !bytes.Equal(file(dir, sentinel.RecordName(1)), file(q.outbox, sentinel.RecordName(1))) {
		t.Fatal("the copy did not take generation 1's record, which holds")
	}
	// Mended there: taken.
	copyOutbox(t, q.outbox, read)
	pending, err = c.Keep(sid, read, pub, pending)
	must(t, err)
	if len(pending) != 0 {
		t.Fatalf("%d generations left out once both hold", len(pending))
	}
	for _, rec := range []sentinel.SealRecord{gen0, gen1} {
		for _, name := range []string{sentinel.RecordName(rec.Generation), sentinel.SharesName(rec.Generation)} {
			if !bytes.Equal(file(dir, name), file(q.outbox, name)) {
				t.Fatalf("the copy's %s is not the sentinel's", name)
			}
		}
	}
	// A record of generation 0 under the sentinel's key that is another than
	// the one the custodian read — the sentinel's key signed two —: a copy
	// that does not hold generation 0 yet does not take it.
	other := gen0
	other.BundleSHA256 = gen1.BundleSHA256
	other, err = sentinel.SignRecord(other, q.sentinelKey)
	must(t, err)
	twice, err := json.Marshal(other)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(read, sentinel.RecordName(0)), twice, 0o600))
	fresh, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	pending, err = fresh.Keep(sid, read, pub, chain[:1])
	if len(pending) != 1 || err == nil || !strings.Contains(err.Error(), "another than the one this custodian read") {
		t.Fatalf("another record of generation 0 under the sentinel's key: pending %d, %v", len(pending), err)
	}
	copyOutbox(t, q.outbox, read)

	// Spoiled there again: the copy holds what it held.
	must(t, os.WriteFile(filepath.Join(read, sentinel.SharesName(0)), file(q.outbox, sentinel.SharesName(1)), 0o600))
	pending, err = c.Keep(sid, read, pub, chain)
	must(t, err)
	if len(pending) != 0 || !bytes.Equal(file(dir, sentinel.SharesName(0)), file(q.outbox, sentinel.SharesName(0))) {
		t.Fatalf("after generation 0's shares were spoiled where it reads: pending %d, the copy's held %v", len(pending), bytes.Equal(file(dir, sentinel.SharesName(0)), file(q.outbox, sentinel.SharesName(0))))
	}

	// The heartbeat: the latest, and forward only.
	h1, raw1, err := sentinel.ReadHeartbeat(q.outbox, pub)
	must(t, err)
	seq, err := c.KeepHeartbeat(sid, h1, raw1, pub, 0)
	must(t, err)
	if seq != h1.Seq || !bytes.Equal(file(dir, sentinel.HeartbeatFile), raw1) {
		t.Fatalf("the first heartbeat: the copy says %d, holds it %v", seq, bytes.Equal(file(dir, sentinel.HeartbeatFile), raw1))
	}
	q.next(ks, 3, "weights v3")
	h2, raw2, err := sentinel.ReadHeartbeat(q.outbox, pub)
	must(t, err)
	if h2.Seq <= h1.Seq {
		t.Fatalf("the sentinel's heartbeats %d then %d", h1.Seq, h2.Seq)
	}
	if seq, err = c.KeepHeartbeat(sid, h2, raw2, pub, seq); err != nil || seq != h2.Seq || !bytes.Equal(file(dir, sentinel.HeartbeatFile), raw2) {
		t.Fatalf("a later heartbeat: %d, %v", seq, err)
	}
	for _, held := range []uint64{seq, 0} {
		got, err := c.KeepHeartbeat(sid, h1, raw1, pub, held)
		if err != nil || got != h2.Seq || !bytes.Equal(file(dir, sentinel.HeartbeatFile), raw2) {
			t.Fatalf("an older heartbeat put back, the copy's read as %d: %d, %v", held, got, err)
		}
	}
	must(t, os.WriteFile(filepath.Join(dir, sentinel.HeartbeatFile), []byte(`{"schema":"none of the sentinel's"}`), 0o600))
	if got, err := c.KeepHeartbeat(sid, h1, raw1, pub, 0); err != nil || got != h1.Seq || !bytes.Equal(file(dir, sentinel.HeartbeatFile), raw1) {
		t.Fatalf("a heartbeat that verifies, over one in the copy that does not: %d, %v", got, err)
	}
}

// A policy kept with a chain is kept once for its serial: kept again it is
// the same, and another policy of that serial is refused. The policy a
// chain was last dealt under before a serial is the newest kept below it
// that names the chain's sentinel as the primary's, as the operator signed
// it: one that is not under the operator's key is an error, and one that
// names another sentinel is not that chain's.
func TestChainCopy_KeepsEachPolicyOnceAndGivesThePolicyBefore(t *testing.T) {
	opPub, op := operatorKey(t)
	sPub, _ := operatorKey(t)
	signed := func(serial uint64, change func(*Policy)) Policy {
		t.Helper()
		p := testPolicy(sPub)
		p.Serial = serial
		if change != nil {
			change(&p)
		}
		s, err := Sign(p, op)
		must(t, err)
		return s
	}
	p1, p2 := signed(1, nil), signed(2, nil)
	_, sid := p1.Sentinel()
	c, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	must(t, c.KeepPolicy(sid, p1))
	must(t, c.KeepPolicy(sid, p1))
	if err := c.KeepPolicy(sid, signed(1, func(p *Policy) { p.MaxRPOSeconds++ })); err == nil || !strings.Contains(err.Error(), "another policy serial 1") {
		t.Fatalf("another policy of a serial kept: %v", err)
	}
	must(t, c.KeepPolicy(sid, p2))
	for serial, want := range map[uint64]uint64{3: 2, 2: 1} {
		got, ok, err := c.Before(sid, serial, opPub, "operator-1")
		must(t, err)
		if !ok || got.Serial != want || !bytes.Equal(got.Digest(), map[uint64]Policy{1: p1, 2: p2}[want].Digest()) {
			t.Fatalf("the policy before serial %d: %d (%v)", serial, got.Serial, ok)
		}
	}
	if _, ok, err := c.Before(sid, 1, opPub, "operator-1"); ok || err != nil {
		t.Fatalf("a policy before the first: %v, %v", ok, err)
	}
	// Under another operator key, or another key ID: an error.
	otherPub, _ := operatorKey(t)
	if _, _, err := c.Before(sid, 3, otherPub, "operator-1"); err == nil {
		t.Fatal("a policy kept was taken under another key than the operator's")
	}
	if _, _, err := c.Before(sid, 3, opPub, "operator-2"); err == nil {
		t.Fatal("a policy kept was taken under another operator key ID")
	}
	// Kept under the chain of another sentinel's name: not that chain's.
	tPub, _ := operatorKey(t)
	_, tid := signed(1, func(p *Policy) { p.SentinelPublicKey = tPub.Bytes }).Sentinel()
	must(t, c.KeepPolicy(tid, p2))
	if _, ok, err := c.Before(tid, 3, opPub, "operator-1"); ok || err != nil {
		t.Fatalf("a policy that names another sentinel, kept with this one's chain: %v, %v", ok, err)
	}
}
