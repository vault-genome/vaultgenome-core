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
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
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
		// Its escrow key of the policy went when the sentinel moved on: no
		// generation was dealt to it, and it waits for no word.
		if d := destructions(t, c); len(d) != 1 || len(d[0].Generations) != 0 || d[0].Standby != nil {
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
	k.cfg.Stop = func(tee.Provider, []byte) (bool, string, error) {
		return false, "", errors.New("the list does not verify")
	}
	k.nextAsk = time.Time{}
	wantErr(t, "a stop list that cannot be read", k.Tend(context.Background()), "the operator's stop list: the list does not verify")
	k.cfg.Stop = stop

	// The stop lifted: the escrow key of the policy and the key of
	// generation 0 go.
	c1.stop = revocation.List{Serial: 4}
	tend(t, k)
	d := destructions(t, c1)
	if len(d) != 2 || len(d[0].Generations) != 0 || d[0].Standby != nil || !equalGenerations(d[1].Generations, 0) || d[1].Standby == nil {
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
	if k := ks[0]; !k.chainRead || k.chainLast != gen1.Generation || k.chainSum != gen1.BundleSHA256 || len(k.chain) != 2 {
		t.Fatalf("custodian one's records after generation 1: read %v, last %d, %d generations", k.chainRead, k.chainLast, len(k.chain))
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
	if len(trusted) != 1 || k.chainRead {
		t.Fatalf("a copy behind the sentinel's last word: %d generations, kept as read %v", len(trusted), k.chainRead)
	}
	// The record comes: the copy is read again, and now it is kept.
	must(t, os.WriteFile(record, raw, 0o644))
	trusted, _, err = k.trusted()
	must(t, err)
	if len(trusted) != 2 || !k.chainRead || k.chainLast != gen1.Generation || k.chainSum != gen1.BundleSHA256 {
		t.Fatalf("the copy once the record came: %d generations, read %v, last %d", len(trusted), k.chainRead, k.chainLast)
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
	if len(trusted) != 3 || k.chainLast != gen2.Generation {
		t.Fatalf("after generation 2: %d generations, last %d", len(trusted), k.chainLast)
	}
}
