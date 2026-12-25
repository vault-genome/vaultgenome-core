// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// wholeOf is a generation as a standby that holds it whole names it.
func wholeOf(rec sentinel.SealRecord) sentinel.WholeGeneration {
	return sentinel.WholeGeneration{Generation: rec.Generation, KeyID: rec.KeyID, BundleSHA256: rec.BundleSHA256}
}

// destructions are the records of the keys a custodian destroyed, in the
// order of its log.
func destructions(t *testing.T, c *custodian) []shareDestroyedPayload {
	t.Helper()
	var out []shareDestroyedPayload
	for _, e := range c.audit.Events() {
		if e.Kind == audit_event.KindKeyShareDestroyed {
			var p shareDestroyedPayload
			must(t, json.Unmarshal(e.Payload, &p))
			out = append(out, p)
		}
	}
	return out
}

// A standby whose copy of the outbox is behind. By the sentinel's records
// two generations are past what a custodian keeps; the standby holds the
// first generation whole and no later one, so that generation may be the
// last it could restore, and no custodian destroys what opens its share
// of it. When the standby catches up, the keys go: what opens the
// generation it names, and the one before it, is kept, and each
// destruction's record carries the standby's word.
func TestKeeper_AStandbyThatIsBehindLosesNothing(t *testing.T) {
	q := newQuorum(t)
	ks := q.keepers(shared_time.NewSystemClock())
	tend(t, ks...)
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	q.holder.set(func(h *holder) {
		h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen0), true }
	})
	tend(t, ks...)
	q.next(ks, 2, "weights v2")
	tend(t, ks...)
	gen2 := q.next(ks, 3, "weights v3")
	tend(t, ks...)
	q.next(ks, 4, "weights v4")
	tend(t, ks...)
	if q.holder.asks() == 0 {
		t.Fatal("no custodian asked the standby what it holds")
	}
	for i, k := range ks {
		c := q.custodians[i]
		if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0, 1, 2, 3) {
			t.Fatalf("custodian %d holds %v with the standby at generation 0", i+1, heldGenerations(w))
		}
		// Its escrow key of the policy went when the sentinel moved on, and
		// on the standby's word like any other key: it opens no generation,
		// and this custodian's copy of the outbox begins at the first.
		if d := destructions(t, c); len(d) != 1 || len(d[0].Generations) != 0 || d[0].Standby == nil || d[0].Standby.Generation != 0 {
			t.Fatalf("custodian %d destroyed %+v with the standby at generation 0", i+1, d)
		}
		if !strings.Contains(k.waiting, "the standby holds generation 0 whole: what opens it and the 1 before it is kept") {
			t.Fatalf("custodian %d waits because %q", i+1, k.waiting)
		}
	}

	// The standby holds generation 2: generation 0's key goes, on its word.
	q.holder.set(func(h *holder) {
		h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen2), true }
	})
	tend(t, ks...)
	m := q.standby.Measurement()
	for i, k := range ks {
		if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 1, 2, 3) {
			t.Fatalf("custodian %d holds %v with the standby at generation 2", i+1, heldGenerations(w))
		}
		d := destructions(t, q.custodians[i])
		if len(d) != 2 || !equalGenerations(d[1].Generations, 0) || d[1].Standby == nil {
			t.Fatalf("custodian %d destroyed %+v with the standby at generation 2", i+1, d)
		}
		s := d[1].Standby
		if s.Generation != 2 || string(s.KeyID) != gen2.KeyID || s.BundleSHA256 != gen2.BundleSHA256 || s.At.IsZero() ||
			s.MeasurementHex != hex.EncodeToString(m[:]) || len(s.EvidenceSHA256) != 64 || !strings.Contains(d[1].Reason, "the standby holds generation 2 whole") {
			t.Fatalf("custodian %d's record of the standby's word: %+v, reason %q", i+1, s, d[1].Reason)
		}
	}

	// The standby's own word, with all of the outbox: generation 1's goes.
	q.holder.set(func(h *holder) { h.say = nil })
	tend(t, ks...)
	for i, k := range ks {
		if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 2, 3) {
			t.Fatalf("custodian %d holds %v with the standby whole", i+1, heldGenerations(w))
		}
		if d := destructions(t, q.custodians[i]); len(d) != 3 || d[2].Standby == nil || d[2].Standby.Generation != 3 {
			t.Fatalf("custodian %d destroyed %+v with the standby whole", i+1, d)
		}
	}
}

// Why no key is destroyed is said once for as long as it stands, and three times
// and then once a minute when it reads otherwise at every pass: it says how old a
// server's statement is. Once nothing stood in the way it is said anew.
func TestKeeper_SaysWhyNoKeyIsDestroyedOnce(t *testing.T) {
	clock := shared_time.NewFakeClock(time.Date(2026, time.December, 25, 13, 0, 0, 0, time.UTC))
	var log bytes.Buffer
	k := &Keeper{cfg: KeeperConfig{Clock: clock}, log: slog.New(slog.NewTextHandler(&log, nil))}
	lines := func(want int, what string) {
		t.Helper()
		if n := strings.Count(log.String(), "no key is destroyed yet"); n != want {
			t.Fatalf("%s: %d lines, want %d:\n%s", what, n, want, log.String())
		}
	}
	for i := 0; i < 90; i++ {
		reason := fmt.Sprintf("its statement was asked for %ds ago", i)
		k.wait(reason)
		if k.waiting != reason {
			t.Fatalf("the keeper waits because %q, want %q", k.waiting, reason)
		}
		clock.Step(time.Second)
	}
	lines(4, "a reason that reads otherwise at every pass, for a minute and a half")
	clock.Step(time.Hour)
	for i := 0; i < 90; i++ {
		k.wait("the standby is not reachable")
		clock.Step(time.Second)
	}
	lines(5, "a reason that stands")
	k.waitsNoMore()
	if k.waiting != "" {
		t.Fatalf("nothing stands in the way, and the keeper waits because %q", k.waiting)
	}
	k.wait("the standby is not reachable")
	lines(6, "the same reason, once nothing stood in the way")
}

// What is not the standby's word destroys nothing: a standby that does not
// answer or holds nothing whole, a generation that is none of this
// custodian's, an answer under another policy, to another custodian or
// another question, without its chip's report, changed after it, or under
// the report of another machine. And the standby is asked no more often
// than the custodian is set to.
func TestKeeper_TheStandbysWordIsHeldToWhatItIs(t *testing.T) {
	q := newQuorum(t)
	own := shared_time.NewFakeClock(time.Now().UTC())
	ks := q.keepers(own)
	k, c1 := ks[0], q.custodians[0]
	only := []*Keeper{k, nil, nil}
	tend(t, k)
	q.sentinel(context.Background())
	q.next(only, 1, "weights v1")
	tend(t, k)
	q.next(only, 2, "weights v2")
	tend(t, k)
	q.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	gen2 := q.next(only, 3, "weights v3")
	tend(t, k)
	base := len(destructions(t, c1))
	if base != 1 || !strings.Contains(k.waiting, "the standby is not reachable") {
		t.Fatalf("with the standby away: %d destructions, waiting because %q", base, k.waiting)
	}

	twin, err := tee.NewSimulated([]byte("standby-v1"), bytes.Repeat([]byte{5}, 32))
	must(t, err)
	for name, tc := range map[string]struct {
		change func(h *holder)
		want   string
	}{
		"nothing whole": {func(h *holder) {
			h.say = func() (sentinel.WholeGeneration, bool) { return sentinel.WholeGeneration{}, false }
		}, "the standby holds no generation whole"},
		"a generation of another chain": {func(h *holder) {
			h.say = func() (sentinel.WholeGeneration, bool) {
				return sentinel.WholeGeneration{Generation: 9, KeyID: "genome-aaaaaaaaaaaa-g9-bbbbbbbbbbbb", BundleSHA256: gen2.BundleSHA256}, true
			}
		}, "which is none of the sentinel's generations in this custodian's copy of the outbox"},
		"another bundle of that generation": {func(h *holder) {
			h.say = func() (sentinel.WholeGeneration, bool) {
				w := wholeOf(gen2)
				w.BundleSHA256 = strings.Repeat("0", 64)
				return w, true
			}
		}, "which is none of the sentinel's generations"},
		"another policy":       {func(h *holder) { h.edit = func(a *sentinel.Holding) { a.PolicySerial++ } }, "is under policy serial"},
		"to another custodian": {func(h *holder) { h.edit = func(a *sentinel.Holding) { a.Custodian = "custodian-2" } }, "custodian-1 asked"},
		"to another question": {func(h *holder) {
			h.edit = func(a *sentinel.Holding) { a.Nonce = bytes.Repeat([]byte{1}, tee.NonceMinBytes) }
		}, "does not carry this question's number"},
		"no report": {func(h *holder) { h.after = func(a *sentinel.Holding) { a.Attestation = nil } }, sentinel.ErrUnattested.Error()},
		"changed after the report": {func(h *holder) {
			h.after = func(a *sentinel.Holding) { a.At = a.At.Add(time.Second) }
		}, "attestation does not verify"},
		"another machine's report": {func(h *holder) {
			h.after = func(a *sentinel.Holding) {
				a.Attestation = nil
				quoted, err := sentinel.AttestHolding(*a, twin, tee.ProviderSimulated)
				must(t, err)
				*a = quoted
			}
		}, "attestation does not verify"},
	} {
		q.holder.set(func(h *holder) {
			h.fail, h.say, h.edit, h.after = nil, nil, nil, nil
			tc.change(h)
		})
		tend(t, k)
		if n := len(destructions(t, c1)); n != base || !strings.Contains(k.waiting, tc.want) {
			t.Fatalf("%s: %d destructions, waiting because %q; want %q", name, n, k.waiting, tc.want)
		}
	}

	// A question that cannot be made is no question.
	trusted, _, err := k.trusted()
	must(t, err)
	sign, nonce := k.cfg.Sign, k.cfg.Nonce
	k.cfg.Nonce = func(int) ([]byte, error) { return nil, errors.New("no randomness") }
	_, err = k.ask(context.Background(), trusted, own.Now())
	wantErr(t, "a question without a number", err, "the question to the standby: no randomness")
	k.cfg.Nonce = nonce
	k.cfg.Sign = func([]byte) ([]byte, error) { return nil, errors.New("the key store is closed") }
	_, err = k.ask(context.Background(), trusted, own.Now())
	wantErr(t, "a question that is not signed", err, "the question to the standby")
	k.cfg.Sign = sign

	// The pace: with the standby away, one question in a minute.
	k.cfg.AskStandbyEvery = time.Minute
	q.holder.set(func(h *holder) {
		h.fail, h.say, h.edit, h.after = errors.New("the standby is not reachable"), nil, nil, nil
	})
	k.nextAsk = time.Time{}
	asked := q.holder.asks()
	for range 3 {
		must(t, k.Tend(context.Background()))
	}
	if n := q.holder.asks() - asked; n != 1 {
		t.Fatalf("the standby was asked %d times in one minute", n)
	}
	own.Step(time.Minute)
	must(t, k.Tend(context.Background()))
	if n := q.holder.asks() - asked; n != 2 {
		t.Fatalf("the standby was asked %d times in two minutes", n)
	}
	// It answers: the key of generation 0 goes.
	q.holder.set(func(h *holder) { h.fail = nil })
	own.Step(time.Minute)
	must(t, k.Tend(context.Background()))
	if d := destructions(t, c1); len(d) != base+1 || !equalGenerations(d[base].Generations, 0) || k.waiting != "" {
		t.Fatalf("with the standby back: %+v, waiting because %q", d, k.waiting)
	}
}

// While the operator's stop stands a custodian destroys nothing — not a
// key the standby holds a later generation than, and not its escrow key
// of the policy — and the same when the stop list refuses the standby the
// word came from. A stop list that cannot be read stops the pass. A
// destruction that was recorded and not finished is finished whatever
// the standby and the stop say: the record stands.
func TestKeeper_NothingIsDestroyedUnderTheOperatorsStop(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	k, c1 := ks[0], q.custodians[0]
	only := []*Keeper{k, nil, nil}
	c1.stop = revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"}
	tend(t, k)
	q.sentinel(context.Background())
	q.next(only, 1, "weights v1")
	tend(t, k)
	q.next(only, 2, "weights v2")
	tend(t, k)
	q.next(only, 3, "weights v3")
	tend(t, k)
	if d := destructions(t, c1); len(d) != 0 || !strings.Contains(k.waiting, "the operator's stop: operator stop in force (revocation serial 2): an intrusion is being looked into") {
		t.Fatalf("under the stop: %+v, waiting because %q", d, k.waiting)
	}
	if w := wordOf(t, k.Word()); !equalGenerations(heldGenerations(w), 0, 1, 2) {
		t.Fatalf("under the stop the custodian holds %v", heldGenerations(w))
	}

	// The standby's measurement revoked, and no stop of everything.
	m := q.standby.Measurement()
	c1.stop = revocation.List{Serial: 3, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(m[:])}}}
	tend(t, k)
	if d := destructions(t, c1); len(d) != 0 || !strings.Contains(k.waiting, "destination measurement revoked by the operator") {
		t.Fatalf("with the standby revoked: %+v, waiting because %q", d, k.waiting)
	}

	// A stop list that cannot be read: nothing that cannot be undone.
	stop := k.cfg.Stop
	k.cfg.Stop = func() (revocation.List, error) {
		return revocation.List{}, errors.New("the list does not verify")
	}
	k.nextAsk = time.Time{}
	wantErr(t, "a stop list that cannot be read", k.Tend(context.Background()), "the operator's stop list: the list does not verify")
	k.cfg.Stop = stop

	// The stop lifted: the escrow key of the policy and the key of
	// generation 0 go.
	c1.stop = revocation.List{Serial: 4}
	tend(t, k)
	d := destructions(t, c1)
	if len(d) != 2 || len(d[0].Generations) != 0 || d[0].Standby == nil || !equalGenerations(d[1].Generations, 0) || d[1].Standby == nil {
		t.Fatalf("with the stop lifted: %+v", d)
	}

	// A destruction on the record that did not happen — the custodian
	// stopped between the two — is finished by the next run, with the
	// standby away and the stop in force again.
	gen3 := q.next(only, 4, "weights v4")
	c1.stop = revocation.List{Serial: 5, StopAll: true}
	q.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	tend(t, k)
	store := q.store(c1)
	trusted, _, err := k.trusted()
	must(t, err)
	tag := trusted[1].Custody.Custodians[0].EscrowKey
	if key, ok := store.Lookup(tag); !ok || !key.Held() {
		t.Fatalf("the key of generation 1 before its destruction: %+v %v", key, ok)
	}
	raw, err := json.Marshal(shareDestroyedPayload{PolicySerial: q.pol.Serial, Sentinel: k.sid, Index: 1, EscrowKey: tag,
		Generations: []uint64{1}, KeyIDs: nil, Reason: "recorded by a run that did not finish", DestroyedAt: time.Now().UTC()})
	must(t, err)
	_, err = c1.audit.Emit(audit_event.KindKeyShareDestroyed, raw, "", "", "")
	must(t, err)
	events := len(c1.audit.Events())
	again := q.keeper(1, clock)
	asked := q.holder.asks()
	tend(t, again)
	if key, _ := q.store(c1).Lookup(tag); key.Held() || len(c1.audit.Events()) != events || q.holder.asks() != asked {
		t.Fatalf("the unfinished destruction: key held %v, %d events (were %d), the standby asked %d times", key.Held(), len(c1.audit.Events()), events, q.holder.asks()-asked)
	}
	if w := wordOf(t, again.Word()); !equalGenerations(heldGenerations(w), 2, gen3.Generation) {
		t.Fatalf("after it the custodian holds %v", heldGenerations(w))
	}
}

// A keeper reads and verifies the records of its copy of the outbox once
// for each generation the sentinel seals, and not at every pass. A copy
// that is behind the sentinel's last word is read again until its records
// have come.
func TestKeeper_ReadsTheRecordsOnceForAGeneration(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	only := []*Keeper{ks[0], nil, nil}
	tend(t, ks[0])
	q.sentinel(context.Background())
	q.next(only, 1, "weights v1")
	tend(t, ks[0])
	gen1 := q.next(only, 2, "weights v2")
	tend(t, ks[0])
	if k := ks[0]; !k.sc.reached || k.sc.last != gen1.Generation || k.sc.sum != gen1.BundleSHA256 || len(k.sc.trusted) != 2 {
		t.Fatalf("custodian one's records after generation 1: read %v, last %d, %d generations", k.sc.reached, k.sc.last, len(k.sc.trusted))
	}

	// Custodian two's copy is behind: the sentinel's heartbeat names
	// generation 1, and that generation's record has not come.
	c2 := q.custodians[1]
	c2.outbox = t.TempDir()
	copyOutbox(t, q.outbox, c2.outbox)
	record := filepath.Join(c2.outbox, sentinel.RecordName(1))
	raw, err := os.ReadFile(record)
	must(t, err)
	must(t, os.Remove(record))
	k := q.keeper(2, clock)
	trusted, _, err := k.trusted()
	must(t, err)
	if len(trusted) != 1 || k.sc.reached {
		t.Fatalf("a copy behind the sentinel's last word: %d generations, kept as read %v", len(trusted), k.sc.reached)
	}
	// The record comes: the copy is read again, and now it is kept.
	must(t, os.WriteFile(record, raw, 0o644))
	trusted, _, err = k.trusted()
	must(t, err)
	if len(trusted) != 2 || !k.sc.reached || k.sc.last != gen1.Generation || k.sc.sum != gen1.BundleSHA256 {
		t.Fatalf("the copy once the record came: %d generations, read %v, last %d", len(trusted), k.sc.reached, k.sc.last)
	}
	// While the sentinel's last link stands the records are not read
	// again: one taken away since is not missed.
	must(t, os.Remove(record))
	trusted, _, err = k.trusted()
	must(t, err)
	if len(trusted) != 2 {
		t.Fatalf("with the sentinel's last link unchanged the records were read again: %d generations", len(trusted))
	}
	// Another generation: they are.
	gen2 := q.next(only, 3, "weights v3")
	copyOutbox(t, q.outbox, c2.outbox)
	trusted, _, err = k.trusted()
	must(t, err)
	if len(trusted) != 3 || k.sc.last != gen2.Generation {
		t.Fatalf("after generation 2: %d generations, last %d", len(trusted), k.sc.last)
	}
}

// A custodian's copy of the outbox is not its memory. Whoever can write to
// the copy — or a tool that mirrors an outbox whose oldest generations
// were pruned — takes the oldest records away, and the chain the custodian
// reads then begins later: by the copy alone, the keys those records dealt
// to were dealt nothing. No key goes on that. With the standby behind, at
// a generation the copy no longer has, the custodian takes no word and
// destroys nothing. When the standby names a generation of the copy, what
// opens it and the one before it is kept by the generations' numbers: by
// what the custodian's own log says it holds under a key, and, for a key
// it has no record of a share under, as if that key had been dealt the
// last generation before the copy begins.
func TestKeeper_ACopyThatLostItsOldestRecordsDestroysNothingEarly(t *testing.T) {
	for name, withheld := range map[string]bool{
		"the shares were held":        false,
		"the shares never reached it": true,
	} {
		t.Run(name, func(t *testing.T) {
			q := newQuorum(t)
			clock := shared_time.NewSystemClock()
			c1 := q.custodians[0]
			c1.outbox = t.TempDir()
			ks := q.keepers(clock)
			k := ks[0]
			only := []*Keeper{k, nil, nil}
			var gen0 sentinel.SealRecord
			pass := func() {
				t.Helper()
				copyOutbox(t, q.outbox, c1.outbox)
				if withheld && gen0.Custody != nil {
					// Generation 0's shares never reach this custodian's copy.
					must(t, os.Remove(filepath.Join(c1.outbox, gen0.Custody.Shares)))
				}
				tend(t, k)
			}
			pass()
			q.sentinel(context.Background())
			gen0 = q.next(only, 1, "weights v1")
			q.holder.set(func(h *holder) {
				h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen0), true }
			})
			pass()
			gen1 := q.next(only, 2, "weights v2")
			pass()
			gen2 := q.next(only, 3, "weights v3")
			pass()
			gen3 := q.next(only, 4, "weights v4")
			pass()
			store := q.store(c1)
			held := func(rec sentinel.SealRecord) bool {
				key, ok := store.Lookup(rec.Custody.Custodians[0].EscrowKey)
				return ok && key.Held()
			}
			// The standby is at generation 0: the escrow key of the policy,
			// which nothing was dealt to, is all that went.
			if d := destructions(t, c1); len(d) != 1 || len(d[0].Generations) != 0 || !held(gen0) || !held(gen1) {
				t.Fatalf("before the copy lost anything: %+v; the keys of generations 0 and 1 held: %v %v", d, held(gen0), held(gen1))
			}

			// The copy loses the records of generations 0 and 1, and the
			// custodian starts again.
			for _, rec := range []sentinel.SealRecord{gen0, gen1} {
				must(t, os.Remove(filepath.Join(c1.outbox, sentinel.RecordName(rec.Generation))))
			}
			k = q.keeper(1, clock)
			tend(t, k)
			if d := destructions(t, c1); len(d) != 1 || !held(gen0) || !held(gen1) {
				t.Fatalf("with the standby at generation 0, after the copy lost its oldest records: %d destructions %+v; the keys of generations 0 and 1 held: %v %v", len(d), d, held(gen0), held(gen1))
			}
			if !strings.Contains(k.waiting, "which is none of the sentinel's generations in this custodian's copy of the outbox") {
				t.Fatalf("the custodian waits because %q", k.waiting)
			}

			// The standby holds generation 2, the first the copy still has:
			// what opens it and generation 1 before it is kept.
			q.holder.set(func(h *holder) {
				h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen2), true }
			})
			tend(t, k)
			d := destructions(t, c1)
			if withheld {
				// The key generation 0 was dealt to: this custodian has no
				// record of a share under it, and it may have opened the
				// generation before the copy begins.
				if len(d) != 1 || !held(gen0) || !held(gen1) {
					t.Fatalf("with the standby at generation 2: %+v; held %v %v", d, held(gen0), held(gen1))
				}
			} else if len(d) != 2 || !equalGenerations(d[1].Generations, 0) || d[1].Standby == nil || d[1].Standby.Generation != 2 || held(gen0) || !held(gen1) {
				t.Fatalf("with the standby at generation 2: %+v; held %v %v", d, held(gen0), held(gen1))
			}

			// It holds generation 3: generation 1's key goes, and the key
			// this custodian has no record of a share under.
			q.holder.set(func(h *holder) {
				h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen3), true }
			})
			tend(t, k)
			d = destructions(t, c1)
			if len(d) != 3 || held(gen0) || held(gen1) || !held(gen2) || !held(gen3) {
				t.Fatalf("with the standby at generation 3: %+v; held %v %v %v %v", d, held(gen0), held(gen1), held(gen2), held(gen3))
			}
			for _, p := range d {
				if p.Standby == nil {
					t.Fatalf("a destruction without the standby's word: %+v", p)
				}
			}
			if withheld && (len(d[1].Generations) != 0 || !equalGenerations(d[2].Generations, 1)) {
				t.Fatalf("the records of the two destructions: %+v", d[1:])
			}
			if !withheld && !equalGenerations(d[2].Generations, 1) {
				t.Fatalf("the record of the last destruction: %+v", d[2])
			}
		})
	}
}

// A record that deals to fewer custodians than the policy names is a
// fault this custodian records, and no more: it has no place in it, and
// reading it for one stops nothing.
func TestKeeper_ARecordDealtToFewerCustodiansIsAFaultAndNoMore(t *testing.T) {
	q := newQuorum(t)
	q.dealTo = 2
	c3 := q.custodians[2]
	k := q.keeper(3, shared_time.NewSystemClock())
	tend(t, k)
	q.sentinel(context.Background())
	q.next(nil, 1, "weights v1")
	tend(t, k)
	tend(t, k)
	if got := kindsOf(c3); got[audit_event.KindCustodyFault] != 1 || got[audit_event.KindKeyShareHeld] != 0 || got[audit_event.KindKeyShareDestroyed] != 0 {
		t.Fatalf("custodian three's log: %v", got)
	}
	if w := wordOf(t, k.Word()); len(w.Faults) != 1 || !strings.Contains(w.Faults[0].Reason, "dealt 2 of 2; the policy's custody is 2 of 3") {
		t.Fatalf("custodian three's word: %+v", w)
	}
}

// A destruction on the custodian's log is carried out before anything
// else, and whatever its copy of the outbox says: the record stands. Here
// the copy has lost the sentinel's heartbeat, so nothing in it is trusted
// and no key is outlived by it.
func TestKeeper_ARecordedDestructionIsCarriedOutWhateverTheCopySays(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	c1 := q.custodians[0]
	c1.outbox = t.TempDir()
	ks := q.keepers(clock)
	k := ks[0]
	tend(t, k)
	q.sentinel(context.Background())
	gen0 := q.next([]*Keeper{k, nil, nil}, 1, "weights v1")
	copyOutbox(t, q.outbox, c1.outbox)
	tend(t, k)
	store := q.store(c1)
	tag := gen0.Custody.Custodians[0].EscrowKey
	if key, ok := store.Lookup(tag); !ok || !key.Held() || !equalGenerations(heldGenerations(wordOf(t, k.Word())), 0) {
		t.Fatalf("the key of generation 0 before its destruction: %+v %v", key, ok)
	}
	raw, err := json.Marshal(shareDestroyedPayload{PolicySerial: q.pol.Serial, Sentinel: k.sid, Index: 1, EscrowKey: tag,
		Generations: []uint64{0}, KeyIDs: []ids.KeyID{ids.KeyID(gen0.KeyID)}, Reason: "recorded by a run that did not finish", DestroyedAt: time.Now().UTC()})
	must(t, err)
	_, err = c1.audit.Emit(audit_event.KindKeyShareDestroyed, raw, "", "", "")
	must(t, err)
	must(t, os.Remove(filepath.Join(c1.outbox, sentinel.HeartbeatFile)))
	events, asked := len(c1.audit.Events()), q.holder.asks()
	again := q.keeper(1, clock)
	tend(t, again)
	if key, _ := store.Lookup(tag); key.Held() || len(c1.audit.Events()) != events || q.holder.asks() != asked {
		t.Fatalf("the destruction on record: key held %v, %d events (were %d), the standby asked %d times", key.Held(), len(c1.audit.Events()), events, q.holder.asks()-asked)
	}
	if w := wordOf(t, again.Word()); len(w.Held) != 0 {
		t.Fatalf("after it the custodian's word holds %v", heldGenerations(w))
	}
}

// The policy's quarantine has a failover choose the newest generation older
// than it, whatever newer ones stand, and a custodian keeps what opens
// that generation. When its copy of the outbox has lost that generation's
// record, every generation the copy still shows is within the quarantine:
// the one a failover would choose is not among them, and the custodian
// keeps every key that may open anything — whatever the standby holds.
func TestKeeper_ACopyThatLostTheGenerationAFailoverWouldChooseKeepsItsKey(t *testing.T) {
	q := newQuorum(t)
	q.resign(func(p *Policy) { p.QuarantineSeconds = 3600 })
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	// The primary's clock leaps two hours after generation 1.
	var leap atomic.Int64
	q.primaryClock = func() time.Time { return time.Now().Add(time.Duration(leap.Load())) }
	own := shared_time.NewFakeClock(time.Now().UTC())
	c1 := q.custodians[0]
	c1.outbox = t.TempDir()
	ks := q.keepers(own)
	k := ks[0]
	only := []*Keeper{k, nil, nil}
	pass := func() {
		t.Helper()
		copyOutbox(t, q.outbox, c1.outbox)
		tend(t, k)
	}
	pass()
	q.sentinel(context.Background())
	gen0 := q.next(only, 1, "weights v1")
	// Generation 1 is sealed two minutes after generation 0 by the
	// primary's clock: in a later segment of a quarantine of an hour (a
	// segment is its 58th part; sentinel.Retention), so that generation 0
	// is not the anchor a custodian keeps under the quarantine.
	leap.Store(int64(2 * time.Minute))
	pass()
	gen1 := q.next(only, 2, "weights v2")
	pass()
	leap.Store(int64(2 * time.Hour))
	q.next(only, 3, "weights v3")
	pass()
	q.next(only, 4, "weights v4")
	pass()
	own.Step(time.Hour + time.Second)
	pass()
	store := q.store(c1)
	held := func(rec sentinel.SealRecord) bool {
		key, ok := store.Lookup(rec.Custody.Custodians[0].EscrowKey)
		return ok && key.Held()
	}
	// Generation 1 is the newest older than the quarantine by the
	// primary's records: a failover would choose it, and its key stays.
	// Generation 0's has gone, and the escrow key of the policy.
	if d := destructions(t, c1); len(d) != 2 || held(gen0) || !held(gen1) {
		t.Fatalf("before the copy lost anything: %+v; the keys of generations 0 and 1 held: %v %v", d, held(gen0), held(gen1))
	}

	// The copy loses the records of generations 0 and 1: what it still
	// shows, generations 2 and 3, is within the quarantine.
	for _, rec := range []sentinel.SealRecord{gen0, gen1} {
		must(t, os.Remove(filepath.Join(c1.outbox, sentinel.RecordName(rec.Generation))))
	}
	k = q.keeper(1, own)
	tend(t, k)
	own.Step(time.Minute)
	tend(t, k)
	if d := destructions(t, c1); len(d) != 2 || !held(gen1) {
		t.Fatalf("after the copy lost the generation a failover would choose: %d destructions %+v; its key held: %v", len(d), d, held(gen1))
	}
}

// stepping is a verifier whose check takes time by a custodian's clock: of
// a report — a chip's certificate fetched from its maker, say —, or of what
// a report claims. checked is that clock when its last check ended.
type stepping struct {
	tee.Verifier
	clock   *shared_time.FakeClock
	takes   time.Duration
	checked *time.Time
}

func (s stepping) Verify(evidence tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	s.clock.Step(s.takes)
	*s.checked = s.clock.Now().UTC()
	return s.Verifier.Verify(evidence, nonce)
}

func (s stepping) Claimed(evidence tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	s.clock.Step(s.takes)
	*s.checked = s.clock.Now().UTC()
	return tee.ClaimerOf(s.Verifier).Claimed(evidence, nonce)
}

// What a custodian records it dates when it records it: a share once it is
// taken and checked, a destruction once the standby's word is in hand, its
// own word once it is made — and not when the pass that led to them began.
// Checking the word a generation was dealt under can take half a minute,
// and so can the standby. Neither leaves a record of a share held before
// it was checked, or of a key destroyed before the word it was destroyed
// on.
func TestKeeper_ARecordIsDatedWhenItIsMade(t *testing.T) {
	q := newQuorum(t)
	own := shared_time.NewFakeClock(time.Now().UTC())
	ks := q.keepers(own)
	k, c := ks[0], q.custodians[0]
	tend(t, k)
	q.sentinel(context.Background())
	gen0 := q.next([]*Keeper{k, nil, nil}, 1, "weights v1")

	// Checking the word generation 0 was dealt under takes this custodian
	// twenty seconds; the standby takes thirty to say what it holds, and
	// dates its answer when it gives it.
	var checked time.Time
	slow := CustodianVerifiers{}
	for i, v := range k.cfg.Verifiers {
		slow[i] = stepping{Verifier: v, clock: own, takes: 20 * time.Second, checked: &checked}
	}
	k.cfg.Verifiers = slow
	q.holder.set(func(h *holder) {
		h.say = func() (sentinel.WholeGeneration, bool) { return wholeOf(gen0), true }
		h.edit = func(a *sentinel.Holding) {
			own.Step(30 * time.Second)
			a.At = own.Now().UTC()
		}
	})
	began := own.Now().UTC()
	tend(t, k)

	var held []shareHeldPayload
	for _, e := range c.audit.Events() {
		if e.Kind == audit_event.KindKeyShareHeld {
			var p shareHeldPayload
			must(t, json.Unmarshal(e.Payload, &p))
			held = append(held, p)
		}
	}
	d := destructions(t, c)
	if len(held) != 1 || !checked.After(began) || len(d) != 1 || d[0].Standby == nil || !d[0].Standby.At.After(checked) {
		t.Fatalf("in a pass begun at %s: %d shares on record, the check of the word ended at %s, destructions %+v", began, len(held), checked, d)
	}
	if held[0].HeldAt.Before(checked) {
		t.Errorf("the share is on record as held at %s; its check ended at %s", held[0].HeldAt, checked)
	}
	if first := k.seen[gen0.KeyID]; !first.Equal(held[0].HeldAt) {
		t.Errorf("the quarantine of generation 0 counts from %s; the share is on record at %s", first, held[0].HeldAt)
	}
	if d[0].DestroyedAt.Before(d[0].Standby.At) {
		t.Errorf("the key is on record as destroyed at %s, on the standby's word of %s", d[0].DestroyedAt, d[0].Standby.At)
	}
	if key := q.store(c).Standing(); key.Held() || key.DestroyedAt.Before(d[0].Standby.At) {
		t.Errorf("the key's own record has it destroyed at %s, on the standby's word of %s", key.DestroyedAt, d[0].Standby.At)
	}
	if w := wordOf(t, k.Word()); w.At.Before(d[0].Standby.At) || w.At.Before(d[0].DestroyedAt) {
		t.Errorf("the word that follows the destruction is dated %s; the standby's word %s, the destruction %s", w.At, d[0].Standby.At, d[0].DestroyedAt)
	}
}

// A custodian that has left its shares for a failover changes nothing.
// Its host has everything a pass changes — the log, the keys, the word —
// go through one gate (KeeperConfig.Acts). Once the gate refuses, a pass
// that was still at work records nothing, destroys no key, makes none and
// says no word.
func TestKeeper_APassChangesNothingOnceTheCustodianHasLeft(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	var (
		left  atomic.Bool
		acted atomic.Int32
	)
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := make([]*Keeper, len(q.custodians))
	configs := make([]KeeperConfig, len(q.custodians))
	for i := range q.custodians {
		configs[i] = q.keeperConfig(i+1, clock)
		if i == 0 {
			configs[i].Acts = func(act func() error) error {
				if left.Load() {
					return errors.New("left for the failover")
				}
				acted.Add(1)
				return act()
			}
		}
		k, err := NewKeeper(configs[i])
		must(t, err)
		ks[i] = k
		words.answer(q.pol.Custody.Custodians[i].Endpoint, k)
	}
	q.words = words
	tend(t, ks...)
	if acted.Load() == 0 {
		t.Fatal("custodian one said its first word past its host's gate")
	}
	q.sentinel(context.Background())
	q.next(ks, 1, "weights v1")
	tend(t, ks...)
	c1, store := q.custodians[0], configs[0].Keys
	held := func() (n int) {
		for _, key := range store.Keys() {
			if key.Held() {
				n++
			}
		}
		return n
	}
	events, word, keys, kept := len(c1.audit.Events()), ks[0].Word(), len(store.Keys()), held()
	if got := kindsOf(c1); got[audit_event.KindKeyShareHeld] != 1 || got[audit_event.KindKeyShareDestroyed] != 1 {
		t.Fatalf("custodian one's log after generation 0, through its host's gate: %v", got)
	}

	// The sentinel seals again, and custodian one is called away: the pass
	// that finds the new share is refused, and leaves everything as it was.
	q.next(ks, 2, "weights v2")
	left.Store(true)
	if err := ks[0].Tend(context.Background()); err == nil {
		t.Fatal("a pass went on after the custodian had left its shares")
	}
	if len(c1.audit.Events()) != events || !bytes.Equal(ks[0].Word(), word) || len(store.Keys()) != keys || held() != kept {
		t.Fatalf("a pass changed something after the custodian had left: %d events (were %d), %d keys (were %d), %d held (were %d), word changed: %v",
			len(c1.audit.Events()), events, len(store.Keys()), keys, held(), kept, !bytes.Equal(ks[0].Word(), word))
	}
	// The others, who have not left, take the share as before.
	tend(t, ks[1], ks[2])
	if n := kindsOf(q.custodians[1])[audit_event.KindKeyShareHeld]; n != 2 {
		t.Fatalf("custodian two recorded %d shares held", n)
	}
}

// silentStandby takes a custodian's question and gives no answer: it
// returns when the custodian stops waiting, with the reason it stopped.
type silentStandby struct{ asked chan struct{} }

func (s silentStandby) FetchHolding(ctx context.Context, _ string, _ []byte) ([]byte, error) {
	select {
	case s.asked <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// A question that is dropped because the custodian was called away is no
// answer of the standby's: the pass does not give it as the reason why a
// key was not destroyed.
func TestKeeper_AQuestionDroppedIsNoReason(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	standby := silentStandby{asked: make(chan struct{}, 1)}
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := make([]*Keeper, len(q.custodians))
	for i := range q.custodians {
		cfg := q.keeperConfig(i+1, clock)
		if i == 0 {
			cfg.Standby = standby
		}
		k, err := NewKeeper(cfg)
		must(t, err)
		ks[i] = k
		words.answer(q.pol.Custody.Custodians[i].Endpoint, k)
	}
	q.words = words
	tend(t, ks...)
	q.sentinel(context.Background())
	q.next(ks, 1, "weights v1")

	// Custodian one takes its share; the escrow key of the policy is due,
	// and it asks the standby, which keeps it waiting.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ks[0].Tend(ctx) }()
	select {
	case <-standby.asked:
	case <-time.After(10 * time.Second):
		t.Fatal("custodian one never asked the standby")
	}
	cancel()
	must(t, <-done)
	if ks[0].waiting != "" {
		t.Fatalf("a question that was dropped is given as a reason: %q", ks[0].waiting)
	}
	if n := kindsOf(q.custodians[0])[audit_event.KindKeyShareDestroyed]; n != 0 {
		t.Fatalf("custodian one destroyed %d keys without the standby's word", n)
	}
}
