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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// The standby steps back (ADR 0042, decision 6): a generation the
// custodians do not vouch for does not keep an older one, which they
// would release, from being restored.

// steppedBackFrom holds a custodian's report of a failover in which the
// standby stepped back from one generation — the one whose record is
// newest — to the one restored: who refused it, why, and that each
// refusal is on its custodian's own record.
func (q *quorum) steppedBackFrom(reports []Report, which []int, newest, restoredRec sentinel.SealRecord, why string) {
	q.t.Helper()
	for n, rep := range reports {
		i := which[n]
		if rep.Status != StatusRestored || rep.Genome == nil || rep.Genome.KeyID != restoredRec.KeyID || !*rep.Custody.ShareUsed {
			q.t.Fatalf("custodian %d: %+v, genome %+v", i, rep, rep.Genome)
		}
		back := rep.Custody.SteppedBack
		if len(back) != 1 || back[0].KeyID != newest.KeyID || back[0].Generation != newest.Generation || len(back[0].Refusals) != len(which) {
			q.t.Fatalf("custodian %d: what the standby stepped back from, by the receipt: %+v", i, back)
		}
		for m, f := range back[0].Refusals {
			if int(f.Index) != which[m] || f.Custodian != string(q.custodians[which[m]-1].kid) || !strings.Contains(f.Reason, why) || f.RefusalID == "" {
				q.t.Fatalf("custodian %d: refusal %d by the receipt: %+v", i, m, f)
			}
		}
		// First the generation it refused, then the one it released.
		if len(rep.Custody.Released) != 1 || string(rep.Custody.Released[0]) != restoredRec.KeyID {
			q.t.Fatalf("custodian %d released %v", i, rep.Custody.Released)
		}
		// On its own record: the refusal it gave, as the receipt names it,
		// before the release; and the account of the step back with the
		// restore it confirmed.
		c := q.custodians[i-1]
		recorded, err := kms.RecordedRefusals(c.audit.Events())
		must(q.t, err)
		if len(recorded) != 1 || string(recorded[0].KeyID) != newest.KeyID || string(recorded[0].RefusalID) != back[0].Refusals[n].RefusalID ||
			string(recorded[0].RequestID) != back[0].Refusals[n].RequestID || !strings.Contains(recorded[0].Reason, why) {
			q.t.Fatalf("custodian %d's record of its refusal %+v; the receipt names %+v", i, recorded, back[0].Refusals[n])
		}
		var confirmed struct {
			Custody *receipt.Custody `json:"custody"`
		}
		for _, ev := range c.audit.Events() {
			if ev.Kind == audit_event.KindCrossCloudRestoreCompleted {
				must(q.t, json.Unmarshal(ev.Payload, &confirmed))
			}
		}
		if confirmed.Custody == nil || len(confirmed.Custody.SteppedBack) != 1 || confirmed.Custody.SteppedBack[0].KeyID != newest.KeyID {
			q.t.Fatalf("custodian %d's record of the restore does not say what was stepped back from: %+v", i, confirmed.Custody)
		}
	}
	// The standby signed for it, and never had the newer generation's key.
	signed, _, ok := q.rest.Receipt(restoredRec.KeyID)
	if !ok || len(signed.Receipt) == 0 {
		q.t.Fatal("no receipt for the generation restored")
	}
	rc, err := receipt.Parse(signed.Receipt)
	must(q.t, err)
	if rc.Generation != restoredRec.Generation || len(rc.Custody.SteppedBack) != 1 || rc.Custody.SteppedBack[0].Generation != newest.Generation {
		q.t.Fatalf("the receipt: generation %d, stepped back from %+v", rc.Generation, rc.Custody.SteppedBack)
	}
	if _, err := os.Stat(filepath.Join(q.restores, newest.KeyID)); err == nil {
		q.t.Fatal("the generation the custodians refused was restored")
	}
}

// Under a policy with a quarantine the custodians vouch for nothing
// sealed within it before the trigger. A standby that counts no cutoff —
// its copy of the outbox holds no word of the sentinel's — names the
// newest generation it holds whole, one they do not release a share of.
// Each says so to the standby, under its signature; on the refusals of two
// the standby steps back, and the failover restores the newest generation
// older than the quarantine, as it does under one authority (ADR 0012).
// The receipt and each custodian's record say what was stepped back from,
// who refused it and why.
func TestCustodians_UnderAQuarantineTheNewestGenerationOlderThanItIsRestored(t *testing.T) {
	q, gen0, gen1 := quarantined(t)
	reports, errs := q.run(1, 3)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("custodian %d: %+v %v", []int{1, 3}[i], reports[i], err)
		}
	}
	q.steppedBackFrom(reports, []int{1, 3}, gen1, gen0, "after the cutoff")
	if got := q.restored(gen0.KeyID); got != "weights v1" {
		t.Fatalf("restored %q", got)
	}
}

// forged has whoever holds the sentinel's key, and not the primary, seal
// one more generation after the sentinel's last word and put it into the
// standby's copy of the outbox: the record, the shares and the bundle. It
// is sealed by a run of a sentinel under that key in a copy of the outbox
// without the sentinel's report of the compromise, and with a heartbeat
// under that key that says `watching` in the place of the one that says a
// tripwire fired — an outbox that holds the report, or whose last
// heartbeat says so, is closed to a sentinel — and with no chip to report
// on its record.
func (q *quorum) forged(content string, generations int) sentinel.SealRecord {
	q.t.Helper()
	standby, chip := q.outbox, q.chip
	work := q.t.TempDir()
	entries, err := os.ReadDir(standby)
	must(q.t, err)
	for _, e := range entries {
		if e.Name() == sentinel.CompromiseFile || !e.Type().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(standby, e.Name()))
		must(q.t, err)
		must(q.t, os.WriteFile(filepath.Join(work, e.Name()), raw, 0o644))
	}
	h, _, err := sentinel.ReadHeartbeat(work, q.sentinelKey.Public())
	must(q.t, err)
	if h.Status != sentinel.StatusCompromised {
		q.t.Fatalf("the sentinel's last heartbeat says %q", h.Status)
	}
	h.Status, h.Attestation, h.Signature = sentinel.StatusWatching, nil, nil
	h, err = sentinel.SignHeartbeat(h, q.sentinelKey)
	must(q.t, err)
	said, err := json.Marshal(h)
	must(q.t, err)
	must(q.t, os.WriteFile(filepath.Join(work, sentinel.HeartbeatFile), said, 0o644))
	writeModel(q.t, q.state, content, 1.5, -2)
	must(q.t, os.WriteFile(q.canary, []byte("no process reads this"), 0o600))
	q.outbox, q.chip = work, nil
	ctx, cancel := context.WithCancel(context.Background())
	q.sentinel(ctx)
	rec := q.waitChain(generations)[generations-1]
	cancel()
	q.outbox, q.chip = standby, chip
	for _, name := range []string{sentinel.RecordName(rec.Generation), sentinel.SharesName(rec.Generation), rec.Bundle} {
		raw, err := os.ReadFile(filepath.Join(work, name))
		must(q.t, err)
		must(q.t, os.WriteFile(filepath.Join(standby, name), raw, 0o644))
	}
	return rec
}

// The sentinel's key is stolen, and a generation is sealed under it after
// the sentinel's last word: a record no custodian vouches for, in the
// standby's copy of the outbox, with its bundle and its shares — whole,
// and so the one the standby names. It does not hold the failover: the
// two custodians refuse it, the standby steps back, and the newest
// generation the sentinel itself named is restored. So it is when the
// policy pins the primary's chip and the forged record carries no report
// of it: what was sealed after the chip's last word is refused all the
// same.
func TestCustodians_AGenerationSealedAfterTheSentinelsLastWordDoesNotHoldTheFailover(t *testing.T) {
	for name, pinned := range map[string]bool{"under the sentinel's key alone": false, "with the primary's chip pinned": true} {
		t.Run(name, func(t *testing.T) {
			q := newQuorum(t, 1.5, -2)
			if pinned {
				var err error
				q.chip, err = tee.NewSimulated([]byte("primary-v1"), bytes.Repeat([]byte{6}, 32))
				must(t, err)
				q.resign(func(p *Policy) {
					p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(q.chip.Measurement())}, AttestorPublicKey: q.chip.PublicKey()}
				})
			}
			chain := q.compromised()
			// Each custodian holds its copy of the outbox as the sentinel
			// left it; the forged generation reaches the standby's copy.
			for _, i := range []int{1, 3} {
				q.custodians[i-1].outbox = copyRecords(t, q.outbox)
			}
			planted := q.forged("planted weights", 3)
			if planted.Generation != 2 || (pinned && planted.Attestation != nil) {
				t.Fatalf("the forged record %+v", planted)
			}
			reports, errs := q.run(1, 3)
			for i, err := range errs {
				if err != nil {
					t.Fatalf("custodian %d: %+v %v", []int{1, 3}[i], reports[i], err)
				}
			}
			q.steppedBackFrom(reports, []int{1, 3}, planted, chain[1], "generation 2 is after generation 1, the last the sentinel names")
			if got := q.restored(chain[1].KeyID); got != "weights v2" {
				t.Fatalf("restored %q", got)
			}
			// The forged record, and the shares it names, went into no
			// custodian's copy where the policy pins the primary's chip:
			// it is under the sentinel's key alone, which whoever holds the
			// key outside the primary can put it under (finding A6-7).
			// Under a policy of the key alone it is the sentinel's by all
			// the policy holds a record to, and it went in.
			for _, i := range []int{1, 3} {
				for _, name := range []string{sentinel.RecordName(planted.Generation), planted.Custody.Shares} {
					_, err := os.Stat(filepath.Join(q.custodians[i-1].outbox, name))
					if taken := err == nil; taken == pinned {
						t.Fatalf("custodian %d's copy holds %s: %v", i, name, taken)
					}
				}
			}
		})
	}
}

// A record under the sentinel's key alone, in a custodian's copy where the
// policy pins the primary's chip, is not the sentinel's: whoever holds the
// key outside the primary can make it. It does not keep the sentinel's
// record out of the copy: the standby's, under the chip, takes its place,
// and the custodian vouches for the generation (finding A6-7).
func TestCustodians_ARecordOfTheKeyAloneGivesWayToTheStandbysUnderTheChip(t *testing.T) {
	q := newQuorum(t)
	var err error
	q.chip, err = tee.NewSimulated([]byte("primary-v1"), bytes.Repeat([]byte{6}, 32))
	must(t, err)
	q.resign(func(p *Policy) {
		p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(q.chip.Measurement())}, AttestorPublicKey: q.chip.PublicKey()}
	})
	chain := q.compromised()
	tr := NewWatcher(q.pol, q.outbox, time.Now, tee.NewSimulatedVerifier(q.chip.PublicKey(), q.chip.Measurement())).Observe()
	if tr == nil {
		t.Fatal("no trigger")
	}
	// Custodian one's copy holds generation 0 as the sentinel wrote it, and
	// in the place of generation 1's record one under the sentinel's key
	// alone, which follows nothing of the chain.
	mine := copyRecords(t, q.outbox)
	forged := chain[1]
	forged.Attestation, forged.Signature, forged.ParentBundleSHA256 = nil, nil, strings.Repeat("ab", 32)
	forged, err = sentinel.SignRecord(forged, q.sentinelKey)
	must(t, err)
	raw, err := json.Marshal(forged)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(mine, sentinel.RecordName(1)), raw, 0o644))
	q.custodians[0].outbox = mine
	ex, err := q.executor(1)
	must(t, err)
	if _, err := ex.vouchKey(context.Background(), *tr, ids.KeyID(chain[1].KeyID)); err != nil {
		t.Fatalf("a record of the key alone kept the sentinel's out of the copy: %v", err)
	}
	if !bytes.Equal(read(t, filepath.Join(mine, sentinel.RecordName(1))), read(t, filepath.Join(q.outbox, sentinel.RecordName(1)))) {
		t.Fatal("the copy does not hold the sentinel's record of generation 1")
	}
}

// silentWhereItFails is the primary's verifier whose chip maker does not
// answer for a report it would not pass: a reader cannot tell such a
// report from one of the chip's.
type silentWhereItFails struct{ tee.Verifier }

func (s silentWhereItFails) Verify(e tee.Evidence, n tee.Nonce) (tee.Measurement, error) {
	m, err := s.Verifier.Verify(e, n)
	if err != nil {
		return unreachable{}.Verify(e, n)
	}
	return m, nil
}

func (s silentWhereItFails) Unwrap() tee.Verifier { return s.Verifier }

// A record of the custodian's copy whose chip's maker does not answer may
// be the sentinel's, and is not put out for the standby's: the custodian
// has no word on the generation, and comes again (finding A6-7).
func TestCustodians_ARecordTheChipsMakerDoesNotAnswerForStaysInTheCopy(t *testing.T) {
	q := newQuorum(t)
	var err error
	q.chip, err = tee.NewSimulated([]byte("primary-v1"), bytes.Repeat([]byte{6}, 32))
	must(t, err)
	q.resign(func(p *Policy) {
		p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(q.chip.Measurement())}, AttestorPublicKey: q.chip.PublicKey()}
	})
	chain := q.compromised()
	verifier := tee.NewSimulatedVerifier(q.chip.PublicKey(), q.chip.Measurement())
	tr := NewWatcher(q.pol, q.outbox, time.Now, verifier).Observe()
	if tr == nil {
		t.Fatal("no trigger")
	}
	// In the place of generation 1's record, one under the sentinel's key
	// that carries a report of the chip on another record, and follows
	// nothing of the chain.
	mine := copyRecords(t, q.outbox)
	other := chain[1]
	other.Signature, other.ParentBundleSHA256 = nil, strings.Repeat("ab", 32)
	other, err = sentinel.SignRecord(other, q.sentinelKey)
	must(t, err)
	held, err := json.Marshal(other)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(mine, sentinel.RecordName(1)), held, 0o644))
	q.custodians[0].outbox = mine
	ex, err := q.executorWith(1, func(c *Config) { c.Primary = silentWhereItFails{verifier} })
	must(t, err)
	_, err = ex.vouchKey(context.Background(), *tr, ids.KeyID(chain[1].KeyID))
	if err == nil || finding(err) || !strings.Contains(err.Error(), "already holds another") {
		t.Fatalf("a record the chip's maker does not answer for: %v", err)
	}
	if !bytes.Equal(read(t, filepath.Join(mine, sentinel.RecordName(1))), held) {
		t.Fatal("a record that may be the sentinel's was put out of the copy")
	}
}

// A custodian whose copy has lost its oldest records takes the ones it
// lacks from the standby newest first, and the copy is one chain at every
// moment: a record under the sentinel's key alone, where the policy pins
// the primary's chip, does not go into it, nor does any the standby gives
// after it on that way. The generation the standby names, under the chip
// and reached past such a record, passes its checks; the custodian has no
// word on it — a link that is not the sentinel's says nothing of the
// generation following its chain, and it vouches only for a generation
// its copy holds — and it comes again (finding A6-7).
func TestCustodians_NothingGoesIntoTheCopyPastARecordOfTheKeyAlone(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	var err error
	q.chip, err = tee.NewSimulated([]byte("primary-v1"), bytes.Repeat([]byte{6}, 32))
	must(t, err)
	q.resign(func(p *Policy) {
		p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(q.chip.Measurement())}, AttestorPublicKey: q.chip.PublicKey()}
	})
	results := q.sentinel(context.Background())
	q.waitChain(1)
	writeModel(t, q.state, "weights v2", 1.5, -2)
	q.waitChain(2)
	writeModel(t, q.state, "weights v3", 1.5, -2)
	chain := q.waitChain(3)
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised || res.Last == nil || res.Last.Generation != 2 {
		t.Fatalf("sentinel %+v", res)
	}
	tr := NewWatcher(q.pol, q.outbox, time.Now, tee.NewSimulatedVerifier(q.chip.PublicKey(), q.chip.Measurement())).Observe()
	if tr == nil {
		t.Fatal("no trigger")
	}
	// Custodian one's copy has lost the records of generations 0 and 1; it
	// holds generation 0's shares still. In the standby's, generation 1's
	// record is one under the sentinel's key alone, of the same bundle and
	// parent.
	mine := copyRecords(t, q.outbox)
	for _, g := range []int{0, 1} {
		must(t, os.Remove(filepath.Join(mine, sentinel.RecordName(uint64(g)))))
	}
	keyAlone := chain[1]
	keyAlone.Attestation, keyAlone.Signature = nil, nil
	keyAlone, err = sentinel.SignRecord(keyAlone, q.sentinelKey)
	must(t, err)
	raw, err := json.Marshal(keyAlone)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(q.outbox, sentinel.RecordName(1)), raw, 0o644))
	q.custodians[0].outbox = mine
	ex, err := q.executor(1)
	must(t, err)
	_, err = ex.vouchKey(context.Background(), *tr, ids.KeyID(chain[0].KeyID))
	if err == nil || finding(err) || !strings.Contains(err.Error(), "generation 0 passes its checks, and its record, as the standby gave it, did not go into this custodian's copy of the outbox") {
		t.Fatalf("generation 0, reached past a record of the key alone: %v", err)
	}
	held, _, err := sentinel.ReadChain(mine, q.sentinelKey.Public())
	must(t, err)
	var gens []uint64
	for _, r := range held {
		gens = append(gens, r.Generation)
	}
	if len(gens) != 1 || gens[0] != 2 {
		t.Fatalf("the copy's chain is of generations %v", gens)
	}
	for _, name := range []string{sentinel.RecordName(0), sentinel.RecordName(1)} {
		if _, err := os.Stat(filepath.Join(mine, name)); err == nil {
			t.Fatalf("%s went into the copy", name)
		}
	}
}

// quarantined is the drill of a refusal and a step back under the
// quarantine, up to the trigger: two generations, the newer sealed within
// the policy's quarantine, and a standby that counts no cutoff, so that it
// names the newer, which the custodians refuse. A standby that counts the
// cutoff names the older at once (TestCustodians_UnderAQuarantineMore…).
func quarantined(t *testing.T) (q *quorum, gen0, gen1 sentinel.SealRecord) {
	t.Helper()
	return quarantinedWith(t, nil)
}

// drillQuarantine is the quarantine of the drills that have one. They keep
// the primary's time by their clock too, and move it past the quarantine
// (pass) where a generation is to be older; what is to come within it has
// two minutes of the machine the tests run on. A quarantine of a second,
// or of three, by the system's clock was over before the last generation
// meant to be within it was sealed: on GitHub's runner, and on a Mac that
// ran the package twice at once.
const drillQuarantine = 2 * time.Minute

// quarantinedWith is quarantined under a policy edited first.
func quarantinedWith(t *testing.T, edit func(*Policy)) (q *quorum, gen0, gen1 sentinel.SealRecord) {
	t.Helper()
	q = newQuorum(t, 1.5, -2)
	q.standbyNoCutoff.Store(true)
	q.primaryClock = q.clock.Now
	q.resign(func(p *Policy) {
		p.QuarantineSeconds = int64(drillQuarantine / time.Second)
		if edit != nil {
			edit(p)
		}
	})
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	results := q.sentinel(context.Background())
	gen0 = q.waitChain(1)[0]
	q.pass(drillQuarantine + time.Second)
	writeModel(t, q.state, "weights v2", 1.5, -2)
	gen1 = q.waitChain(2)[1]
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	return q, gen0, gen1
}

// A refusal that does not reach the standby is not one the standby
// counts, and the custodian that gave it does not go on as if it were: it
// comes again, and gives its word again in a new handshake. Every try is
// on its record; the receipt names the one the standby took.
func TestCustodians_ARefusalThatDidNotReachTheStandbyIsGivenAgain(t *testing.T) {
	q, gen0, gen1 := quarantined(t)
	q.refusalsLost.Store(3)
	// Each custodian's own log, as its operator reads it.
	which := []int{1, 3}
	logs := make([]*lockedBuffer, len(which))
	reports, errs := make([]Report, len(which)), make([]error, len(which))
	done := make(chan int, len(which))
	for n, i := range which {
		logs[n] = &lockedBuffer{}
		ex, err := q.executorWith(i, func(c *Config) { c.Log = slog.New(slog.NewTextHandler(logs[n], nil)) })
		must(t, err)
		go func(n int) {
			reports[n], errs[n] = ex.Run(context.Background())
			done <- n
		}(n)
	}
	for range which {
		<-done
	}
	for i, err := range errs {
		if err != nil || reports[i].Status != StatusRestored || reports[i].Genome.KeyID != gen0.KeyID {
			t.Fatalf("custodian %d: %+v %v", which[i], reports[i], err)
		}
	}
	given := 0
	for n, i := range which {
		recorded, err := kms.RecordedRefusals(q.custodians[i-1].audit.Events())
		must(t, err)
		given += len(recorded)
		named := reports[n].Custody.SteppedBack[0].Refusals[n]
		if len(recorded) == 0 || string(recorded[0].RefusalID) != named.RefusalID || string(recorded[0].KeyID) != gen1.KeyID {
			t.Fatalf("custodian %d: the receipt names refusal %s; the last on its record is %+v", i, named.RefusalID, recorded)
		}
		// It says it told the standby once: of the refusal the standby took,
		// and of none that was lost on the way.
		log := logs[n].String()
		if told := strings.Count(log, "this custodian refused the generation, and told the standby"); told != 1 || !strings.Contains(log, "refusal_id="+named.RefusalID) {
			t.Fatalf("custodian %d says %d times that it told the standby; it recorded %d refusals, and the standby took one (%s)\n%s", i, told, len(recorded), named.RefusalID, log)
		}
	}
	if given != 2+3 {
		t.Fatalf("the two custodians recorded %d refusals; three were lost on the way and two were taken", given)
	}
}

// lockedBuffer is a log a custodian writes while a test reads nothing of
// it, and the test reads afterwards.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// refusalsHidden is a standby whose unattested word shows no refusal: as
// one says that was started again, and counts nothing it was told before.
type refusalsHidden struct {
	StandbyReader
	asked atomic.Int64
}

func (h *refusalsHidden) FetchAssembling(ctx context.Context, endpoint string) (kms.Assembling, error) {
	h.asked.Add(1)
	at, err := h.StandbyReader.FetchAssembling(ctx, endpoint)
	at.Refused = nil
	return at, err
}

// A standby that was started again counts no refusal it was given
// before. A custodian whose decision is open sees, in the standby's
// unattested word, that it still names the generation the custodian
// refused and that its refusal is not there, and gives it again — at a
// pace of its own, since anybody can say such a thing. A standby that
// counts the refusal is told nothing twice.
func TestCustodians_ARefusalTheStandbyNoLongerCountsIsGivenAgain(t *testing.T) {
	run := func(standby func(StandbyReader) StandbyReader, wait time.Duration) (given int, counted []crosscloud.RefusedView) {
		t.Helper()
		q, _, gen1 := quarantined(t)
		trigger := *NewWatcher(q.pol, q.outbox, q.clock.Now, nil).Observe()
		ex, err := q.executorWith(1, func(c *Config) {
			if standby != nil {
				c.Standby = standby(c.Standby)
			}
		})
		must(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		ended := make(chan error, 1)
		go func() { _, err := ex.Failover(ctx, trigger); ended <- err }()
		time.Sleep(wait)
		cancel()
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Fatalf("a run stopped: %v", err)
		}
		recorded, err := kms.RecordedRefusals(q.custodians[0].audit.Events())
		must(t, err)
		for _, r := range recorded {
			if string(r.KeyID) != gen1.KeyID || r.DecisionID != recorded[0].DecisionID {
				t.Fatalf("a refusal of another generation, or under another decision: %+v", recorded)
			}
		}
		view, _ := q.receiver.CustodyView()
		return len(recorded), view.Refused
	}

	// As it is, the standby counts the refusal: one, however long.
	if given, counted := run(nil, 400*time.Millisecond); given != 1 || len(counted) != 1 || len(counted[0].Refusals) != 1 || counted[0].SteppedBack {
		t.Fatalf("a refusal the standby counts was given %d times; the standby counts %+v", given, counted)
	}
	// It shows none: the refusal is given again, each time after twice
	// the wait — in two seconds no more than nine times in all.
	given, counted := run(func(s StandbyReader) StandbyReader { return &refusalsHidden{StandbyReader: s} }, 2*time.Second)
	if given < 3 || given > 9 {
		t.Fatalf("a refusal the standby says it does not count: given %d times in two seconds of 20 ms polls", given)
	}
	// One custodian is counted once, however often it says so.
	if len(counted) != 1 || len(counted[0].Refusals) != 1 || counted[0].SteppedBack {
		t.Fatalf("the standby counts %+v", counted)
	}
}

// What a receipt says of the generations the standby stepped back from
// is held to the custodian's policy — how many custodians send a standby
// back, and who they are — and, for a refusal named as its own, to its
// own record: that refusal, of that generation, given to the TEE that
// signed the receipt, under a decision that is this failover's.
func TestCustodians_WhatAReceiptsAccountOfAStepBackIsHeldTo(t *testing.T) {
	q, _, gen1 := quarantined(t)
	// Custodian one as it stands before the failover: what holds a
	// receipt's account, here asked directly.
	ex, err := q.executor(1)
	must(t, err)
	reports, errs := q.run(1, 3)
	for i, err := range errs {
		if err != nil || reports[i].Status != StatusRestored {
			t.Fatalf("custodian %d: %+v %v", []int{1, 3}[i], reports[i], err)
		}
	}
	events := q.custodians[0].audit.Events()
	pr, err := ReadProgress(q.pol, events)
	must(t, err)
	// The decision the restore was confirmed under, as its log holds it.
	onRecord, ok, err := decisionOnRecord(q.pol, events, pr.DecisionID)
	if err != nil || !ok {
		t.Fatalf("the decision on record: %v %v", ok, err)
	}
	decided := OpenDecision{DecisionID: onRecord.DecisionID, DecidedAt: onRecord.DecidedAt, TriggerAt: onRecord.TriggerAt}
	measurement := q.standby.Measurement()
	check := ex.steppedBack(decided, events, measurement[:])
	good := reports[0].Custody.SteppedBack
	must(t, check(good))
	must(t, check(nil))

	edited := func(f func(b []receipt.SteppedBack)) []receipt.SteppedBack {
		raw, err := json.Marshal(good)
		must(t, err)
		var out []receipt.SteppedBack
		must(t, json.Unmarshal(raw, &out))
		f(out)
		return out
	}
	for name, tc := range map[string]struct {
		back []receipt.SteppedBack
		want string
	}{
		"on one refusal":                     {edited(func(b []receipt.SteppedBack) { b[0].Refusals = b[0].Refusals[1:] }), "on 1 refusals; under the policy's custody of 2 of 3 it takes 2 to send the standby back"},
		"by a custodian the policy has not":  {edited(func(b []receipt.SteppedBack) { b[0].Refusals[1].Index = 9 }), "a refusal under index 9, and the set in force for this custodian has no place of that index"},
		"under another custodian's index":    {edited(func(b []receipt.SteppedBack) { b[0].Refusals[1].Index = 2 }), `a refusal under index 2 by "custodian-3"; the machine in place 2 of the set in force for this custodian signs under "custodian-2"`},
		"a refusal of its own it never gave": {edited(func(b []receipt.SteppedBack) { b[0].Refusals[0].RefusalID = "made-up" }), "its audit log records no such refusal of key " + gen1.KeyID},
		"its refusal, of another generation": {edited(func(b []receipt.SteppedBack) { b[0].KeyID = strings.Replace(b[0].KeyID, "-g1-", "-g7-", 1) }), "its audit log records no such refusal of key"},
		"its refusal, in another handshake":  {edited(func(b []receipt.SteppedBack) { b[0].Refusals[0].RequestID = "another-request" }), "its audit log records no such refusal"},
	} {
		if err := check(tc.back); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Given to another TEE than the one that signed the receipt.
	other := bytes.Repeat([]byte{9}, len(measurement))
	if err := ex.steppedBack(decided, events, other)(good); err == nil || !strings.Contains(err.Error(), "the receipt is signed by TEE measurement") {
		t.Errorf("a refusal given to another TEE: %v", err)
	}
	// Given under a decision of its own about another alarm: the sentinel
	// spoke on for longer than a decision lives after it.
	later := decided
	later.DecisionID, later.TriggerAt = "a-later-decision", decided.TriggerAt.Add(q.life()+time.Second)
	if err := ex.steppedBack(later, events, measurement[:])(good); err == nil || !strings.Contains(err.Error(), "the two are about two alarms, and what the standby stepped back on at the first is no part of this failover") {
		t.Errorf("a refusal of an earlier alarm: %v", err)
	}
	// And one about the same alarm, under the decision before: counted.
	near := decided
	near.DecisionID, near.TriggerAt = "the-next-decision", decided.TriggerAt.Add(q.life()-time.Second)
	must(t, ex.steppedBack(near, events, measurement[:])(good))
	// A log that does not decode says nothing.
	broken := append([]audit_event.AuditEvent{}, events...)
	broken = append(broken, audit_event.AuditEvent{EventID: "audit-x", Kind: audit_event.KindKeyReleaseDenied, Payload: []byte("{")})
	if err := ex.steppedBack(decided, broken, measurement[:])(good); err == nil || !strings.Contains(err.Error(), "does not decode") {
		t.Errorf("a log that does not decode: %v", err)
	}
}

// busyVerifier refuses every report, and what every report claims, with a
// refusal of the operational class: a verifier that says "not now", and
// does not say that its chip's maker could not be reached.
type busyVerifier struct{}

func (busyVerifier) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted, "the verifier is busy", nil)
}

func (busyVerifier) Claimed(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return busyVerifier{}.Verify(nil, nil)
}

// A custodian's word on a generation is its word whatever it rests on.
// Once the standby has taken the refusal, the custodian waits for the
// standby to name another generation: it does not come again and refuse
// again because the reason it found, read as an error, looks like
// something to try again.
func TestCustodians_ARefusalTheStandbyTookIsNotGivenAgainForItsReason(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	results := q.sentinel(context.Background())
	q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	trigger := *NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	// Custodian one holds the word beside custodian two's share to a
	// verifier that refuses it: a finding, and its reason carries an error
	// of the class a custodian tries again on.
	ex, err := q.executorWith(1, func(c *Config) {
		vs := CustodianVerifiers{}
		for i, v := range c.Custodian.Verifiers {
			vs[i] = v
		}
		vs[2] = busyVerifier{}
		c.Custodian = &CustodianKeys{Keys: c.Custodian.Keys, Verifiers: vs}
	})
	must(t, err)
	if _, err := ex.vouchKey(context.Background(), trigger, ids.KeyID(gen1.KeyID)); !finding(err) || !shared_errors.Is(errors.Unwrap(err), shared_errors.CategoryOperational) {
		t.Fatalf("the finding, and what it rests on: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { _, err := ex.Failover(ctx, trigger); ended <- err }()
	time.Sleep(1500 * time.Millisecond)
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the run stopped: %v", err)
	}
	recorded, err := kms.RecordedRefusals(q.custodians[0].audit.Events())
	must(t, err)
	if len(recorded) != 1 || string(recorded[0].KeyID) != gen1.KeyID {
		t.Fatalf("a refusal the standby took was given %d times in a second and a half of 20 ms polls: %+v", len(recorded), recorded)
	}
}
