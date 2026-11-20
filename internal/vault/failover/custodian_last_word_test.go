// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// The sentinel's last word, as the standby names it (ADR 0042, decision 6).
// A custodian vouches for nothing sealed after the sentinel's last word,
// and which word is the last it knows from its own copy of the outbox — a
// copy that may be behind. The standby names the latest word its own copy
// holds under its chip's quote, and the custodian takes that word and no
// other: a word it could not read is no finding, and it refuses nothing
// for it.

// behindByAWord is the drill of this part, up to the trigger. The copies
// of the custodians named are taken when the sentinel's word names
// generation 0, records only; the sentinel then seals generation 1, and
// reports an intrusion: its last word names generation 1. The standby's
// copy is the primary's outbox, and holds that word.
func behindByAWord(t *testing.T, which ...int) (*quorum, []sentinel.SealRecord) {
	t.Helper()
	q := newQuorum(t, 1.5, -2)
	results := q.sentinel(context.Background())
	q.waitChain(1)
	q.until("a heartbeat that names generation 0", func() bool {
		h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
		return err == nil && h.Last != nil && h.Last.Generation == 0
	})
	for _, i := range which {
		behind := t.TempDir()
		for _, name := range []string{sentinel.RecordName(0), sentinel.SharesName(0), sentinel.HeartbeatFile} {
			must(t, os.WriteFile(filepath.Join(behind, name), read(t, filepath.Join(q.outbox, name)), 0o644))
		}
		q.custodians[i-1].outbox = behind
	}
	writeModel(t, q.state, "weights v2", 1.5, -2)
	chain := q.waitChain(2)
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised || res.Last == nil || res.Last.Generation != 1 {
		t.Fatalf("sentinel %+v", res)
	}
	return q, chain
}

// cameAgain reports whether each of the custodians named has begun a
// second handshake with the standby.
func (q *quorum) cameAgain(which ...int) bool {
	for _, i := range which {
		if kindsOf(q.custodians[i-1])[audit_event.KindCrossCloudHandshakeInitiated] < 2 {
			return false
		}
	}
	return true
}

// nothingSaid holds that, so far, none of the custodians named has refused
// the generation whose key is kid — on its own record or at the standby —
// and that the standby has restored nothing. And that each has said, in
// its log, why it released nothing: whoever runs it reads there that the
// word the standby named could not be had, and that it comes again.
func (q *quorum) nothingSaid(kid string, which ...int) {
	q.t.Helper()
	for _, i := range which {
		if log := q.custodians[i-1].log.String(); !strings.Contains(log, "no share released") || !strings.Contains(log, "comes again") || !strings.Contains(log, "of the sentinel's") {
			q.t.Errorf("custodian %d's log does not say that it released nothing for want of the word the standby named, and comes again:\n%s", i, log)
		}
		recorded, err := kms.RecordedRefusals(q.custodians[i-1].audit.Events())
		must(q.t, err)
		if len(recorded) != 0 || q.counts(kid, i) {
			q.t.Errorf("custodian %d refused a generation while the sentinel's later word could not be read: its record %+v; counted at the standby: %v", i, recorded, q.counts(kid, i))
		}
	}
	if entries, err := os.ReadDir(q.restores); err != nil || len(entries) != 0 {
		q.t.Errorf("the standby restored %v (%v) while the sentinel's later word could not be read", entries, err)
	}
}

// restoredNewest holds the custodians' reports to a failover that restored
// the generation of rec with no step back, and no refusal on any record.
func (q *quorum) restoredNewest(reports []Report, errs []error, which []int, rec sentinel.SealRecord, content string) {
	q.t.Helper()
	for n, i := range which {
		rep := reports[n]
		if errs[n] != nil || rep.Status != StatusRestored || rep.Genome == nil || rep.Genome.KeyID != rec.KeyID || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed || len(rep.Custody.SteppedBack) != 0 {
			q.t.Fatalf("custodian %d: %+v custody %+v: %v", i, rep, rep.Custody, errs[n])
		}
		recorded, err := kms.RecordedRefusals(q.custodians[i-1].audit.Events())
		must(q.t, err)
		if len(recorded) != 0 {
			q.t.Fatalf("custodian %d's record holds a refusal: %+v", i, recorded)
		}
		// What the restored state does not hold is counted from the sentinel's
		// last word as this custodian came to know it — the later one, which
		// the standby named — and not from the earlier word of its own copy,
		// which was said before this generation was sealed.
		if rep.Timing == nil || rep.Timing.RPOSeconds < 0 {
			q.t.Fatalf("custodian %d reports the restored state as sealed %v s before the sentinel's last word", i, rep.Timing)
		}
	}
	if got := q.restored(rec.KeyID); got != content {
		q.t.Fatalf("the standby restored %q", got)
	}
}

// The copies of two custodians are behind the sentinel's last word, and
// the standby's is not. For a while nothing of the sentinel's words comes
// from the standby: it does not answer for them, or the answer that comes
// is that there is no such file — whoever stands between a custodian and
// the standby can make it so, with no key and no chip of anyone's. Neither
// custodian refuses the newest generation for that. Each comes again; once
// the word can be read they read it, and the newest generation is
// restored, with no step back.
func TestCustodians_ALaterWordThatCouldNotBeReadIsNoRefusal(t *testing.T) {
	for name, status := range map[string]int{
		"the standby does not answer for the sentinel's words": http.StatusServiceUnavailable,
		"the answer is that there is no such file":             http.StatusNotFound,
	} {
		t.Run(name, func(t *testing.T) {
			q, chain := behindByAWord(t, 1, 3)
			q.wordsClosed.Store(int64(status))
			which := []int{1, 3}
			reports, errs := q.runThen(func() {
				q.until("both custodians to come to the standby again", func() bool { return q.cameAgain(which...) })
				q.nothingSaid(chain[1].KeyID, which...)
				q.wordsClosed.Store(0)
			}, which...)
			q.restoredNewest(reports, errs, which, chain[1], "weights v2")
		})
	}
}

// What comes in place of the word the standby named is another file: an
// earlier word of the sentinel's, which is genuine and is not the one
// named. It is not taken for the named word, and no refusal comes of it.
func TestCustodians_AnotherFileInPlaceOfTheNamedWordIsNotTaken(t *testing.T) {
	q, chain := behindByAWord(t, 1, 3)
	earlier := read(t, filepath.Join(q.custodians[0].outbox, sentinel.HeartbeatFile))
	q.wordsAre.Store(&earlier)
	which := []int{1, 3}
	reports, errs := q.runThen(func() {
		q.until("both custodians to come to the standby again", func() bool { return q.cameAgain(which...) })
		q.nothingSaid(chain[1].KeyID, which...)
		q.wordsAre.Store(nil)
	}, which...)
	q.restoredNewest(reports, errs, which, chain[1], "weights v2")
}

// Which word of the sentinel's is its last, of the custodian's own and of
// those the standby named: a later heartbeat that names a generation, and
// over it — whatever heartbeat stands beside it, and in whatever order the
// standby named the two — the sentinel's report of a compromise. An
// earlier heartbeat, a word that names no generation, a word under another
// key and a file of another name change nothing. A custodian whose own
// word is the sentinel's report of a compromise asks for no other: the
// sentinel seals nothing after it.
func TestCustodians_WhichWordOfTheSentinelsIsItsLast(t *testing.T) {
	q := newQuorum(t)
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	id := sentinel.KeyID(q.sentinelKey.Public())
	t0 := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	link := func(g uint64) *sentinel.Link {
		return &sentinel.Link{Generation: g, BundleSHA256: strings.Repeat("a", 64), SealedAt: t0.Add(time.Duration(g) * time.Minute)}
	}
	said := func(seq uint64) time.Time { return t0.Add(time.Hour + time.Duration(seq)*time.Second) }
	detected := t0.Add(2 * time.Hour)
	heartbeat := func(key *crypto.SigningKey, seq uint64, last *sentinel.Link) []byte {
		h, err := sentinel.SignHeartbeat(sentinel.Heartbeat{Sentinel: sentinel.KeyID(key.Public()), Seq: seq, At: said(seq), StartedAt: t0, Status: sentinel.StatusWatching, Wires: 1, Last: last}, key)
		must(t, err)
		raw, err := json.Marshal(h)
		must(t, err)
		return raw
	}
	report := func(last *sentinel.Link) []byte {
		c, err := sentinel.SignCompromise(sentinel.Compromise{Sentinel: id, DetectedAt: detected, Last: last,
			Tripped: []sentinel.Trip{{Wire: "path", Target: "/canary", Got: "missing"}}}, q.sentinelKey)
		must(t, err)
		raw, err := json.Marshal(c)
		must(t, err)
		return raw
	}
	name := func(file string, raw []byte) kms.OutboxWord {
		sum := sha256.Sum256(raw)
		return kms.OutboxWord{Name: file, SHA256: hex.EncodeToString(sum[:])}
	}
	// The custodian's own word: its copy's last heartbeat, the fifth, which
	// names generation 1; or the sentinel's report of a compromise, which
	// names generation 2.
	own := Trigger{Kind: TriggerHeartbeatTimeout, At: said(5),
		Heartbeat: &sentinel.Heartbeat{Sentinel: id, Seq: 5, At: said(5), Last: link(1)}}
	reported := Trigger{Kind: TriggerCompromise, At: detected,
		Compromise: &sentinel.Compromise{Sentinel: id, DetectedAt: detected, Last: link(2)}}

	for what, tc := range map[string]struct {
		t      Trigger
		holds  map[string][]byte // what the standby holds, by file
		named  []string          // the files it names, in this order
		last   uint64
		at     time.Time
		asked  []string
		failed string
	}{
		"the standby names no word": {t: own, last: 1, at: said(5)},
		"an earlier heartbeat": {t: own, holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 3, link(0))},
			named: []string{sentinel.HeartbeatFile}, last: 1, at: said(5), asked: []string{sentinel.HeartbeatFile}},
		"the heartbeat the custodian has": {t: own, holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 5, link(2))},
			named: []string{sentinel.HeartbeatFile}, last: 1, at: said(5), asked: []string{sentinel.HeartbeatFile}},
		"a later heartbeat": {t: own, holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 9, link(2))},
			named: []string{sentinel.HeartbeatFile}, last: 2, at: said(9), asked: []string{sentinel.HeartbeatFile}},
		"a later heartbeat that names no generation": {t: own, holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 9, nil)},
			named: []string{sentinel.HeartbeatFile}, last: 1, at: said(5), asked: []string{sentinel.HeartbeatFile}},
		"a later heartbeat under another key": {t: own, holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(stranger, 9, link(2))},
			named: []string{sentinel.HeartbeatFile}, last: 1, at: said(5), asked: []string{sentinel.HeartbeatFile}},
		"a report of a compromise, and a later heartbeat that names an earlier generation": {t: own,
			holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 9, link(2)), sentinel.CompromiseFile: report(link(3))},
			named: []string{sentinel.HeartbeatFile, sentinel.CompromiseFile}, last: 3, at: detected, asked: []string{sentinel.HeartbeatFile, sentinel.CompromiseFile}},
		"the same two, the report named first": {t: own,
			holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 9, link(2)), sentinel.CompromiseFile: report(link(3))},
			named: []string{sentinel.CompromiseFile, sentinel.HeartbeatFile}, last: 3, at: detected, asked: []string{sentinel.HeartbeatFile, sentinel.CompromiseFile}},
		"a report of a compromise that names no generation, and a later heartbeat": {t: own,
			holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 9, link(2)), sentinel.CompromiseFile: report(nil)},
			named: []string{sentinel.HeartbeatFile, sentinel.CompromiseFile}, last: 2, at: said(9), asked: []string{sentinel.HeartbeatFile, sentinel.CompromiseFile}},
		"a file of another name": {t: own, holds: map[string][]byte{sentinel.RecordName(2): heartbeat(q.sentinelKey, 9, link(2))},
			named: []string{sentinel.RecordName(2)}, last: 1, at: said(5)},
		"a later heartbeat the standby does not give": {t: own, holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 9, link(2))},
			named: []string{sentinel.HeartbeatFile}, asked: []string{sentinel.HeartbeatFile}, failed: "it could not be read there"},
		// Its own word is the report: a heartbeat the standby names beside
		// it — here a later one in number, which names an earlier
		// generation — is not asked for, and does not turn the word back.
		"the custodian's own word is the report of a compromise": {t: reported,
			holds: map[string][]byte{sentinel.HeartbeatFile: heartbeat(q.sentinelKey, 99, link(1)), sentinel.CompromiseFile: report(link(0))},
			named: []string{sentinel.HeartbeatFile, sentinel.CompromiseFile}, last: 2, at: detected},
	} {
		standby := &fakeStandby{files: tc.holds}
		var named []kms.OutboxWord
		for _, file := range tc.named {
			named = append(named, name(file, tc.holds[file]))
		}
		if tc.failed != "" {
			standby.files = nil
		}
		ex, err := q.executorWith(1, func(c *Config) { c.Standby = standby })
		must(t, err)
		last, at, err := ex.lastWord(context.Background(), tc.t, named)
		if !slices.Equal(standby.asked, tc.asked) {
			t.Errorf("%s: the standby was asked for %v, want %v", what, standby.asked, tc.asked)
		}
		if tc.failed != "" {
			if err == nil || !strings.Contains(err.Error(), tc.failed) || errors.As(err, new(found)) || last != nil {
				t.Errorf("%s: %+v, %v; want no word and an error that is no finding", what, last, err)
			}
			continue
		}
		if err != nil || last == nil || last.Generation != tc.last || !at.Equal(tc.at) {
			t.Errorf("%s: the last word names %+v at %s (%v); want generation %d at %s", what, last, at, err, tc.last, tc.at)
		}
	}
}
