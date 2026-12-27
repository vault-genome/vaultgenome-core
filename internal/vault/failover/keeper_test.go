// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// keeperWords is what the custodians answer when the sentinel asks: each
// endpoint's keeper says its word as it stands. A test puts another
// keeper at an endpoint, or takes one away, while the sentinel asks.
type keeperWords struct {
	mu      sync.Mutex
	keepers map[string]*Keeper
}

func (k *keeperWords) Word(_ context.Context, endpoint string) ([]byte, error) {
	k.mu.Lock()
	kp, ok := k.keepers[endpoint]
	k.mu.Unlock()
	if !ok || kp.Word() == nil {
		return nil, errors.New("the custodian has no word yet")
	}
	return kp.Word(), nil
}

// said counts, among custodians, those whose keeper has a word: the words
// a sentinel that is started now finds when it asks.
func (k *keeperWords) said(custodians []sentinel.CustodianConfig) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, m := range custodians {
		if kp, ok := k.keepers[m.Endpoint]; ok && kp.Word() != nil {
			n++
		}
	}
	return n
}

// answer has kp answer at endpoint from now on; nobody, when kp is nil.
func (k *keeperWords) answer(endpoint string, kp *Keeper) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if kp == nil {
		delete(k.keepers, endpoint)
		return
	}
	k.keepers[endpoint] = kp
}

// holder is the standby as a custodian asks it what it holds whole: the
// rig's standby chip, the policy as it stands, and the restorer's word —
// or what a test has it say.
type holder struct {
	q *quorum

	mu    sync.Mutex
	asked int
	// say, when set, is what the standby holds whole in place of the
	// restorer's word; fail, what its endpoint answers in place of an
	// answer; edit changes the answer before the chip quotes it, and
	// after changes it once it is quoted.
	say   func() (sentinel.WholeGeneration, bool)
	fail  error
	edit  func(*sentinel.Holding)
	after func(*sentinel.Holding)
}

// set changes what the holder answers, under its lock.
func (h *holder) set(change func(h *holder)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	change(h)
}

func (h *holder) asks() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.asked
}

func (h *holder) FetchHolding(_ context.Context, endpoint string, raw []byte) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked++
	q := h.q
	if h.fail != nil {
		return nil, h.fail
	}
	if endpoint != q.pol.Standby.Endpoint {
		return nil, fmt.Errorf("asked at %s; the policy's standby is at %s", endpoint, q.pol.Standby.Endpoint)
	}
	_, sid := q.pol.Sentinel()
	digest := hex.EncodeToString(q.pol.Digest())
	query, err := sentinel.ParseHoldingQuery(raw, sentinel.HoldingQueryCheck{PolicySerial: q.pol.Serial, PolicySHA256: digest, Sentinel: sid,
		Custodian: func(kid string) (crypto.SuitePublicKey, uint32, bool) {
			for _, m := range q.pol.Custody.Custodians {
				if m.SigningKeyID == kid {
					return m.SigningKey(), m.Index, true
				}
			}
			return crypto.SuitePublicKey{}, 0, false
		}})
	if err != nil {
		return nil, err
	}
	answer := sentinel.Holding{PolicySerial: q.pol.Serial, PolicySHA256: digest, Sentinel: sid, Custodian: query.Custodian, Nonce: query.Nonce, At: time.Now().UTC()}
	whole, ok, err := q.rest.Whole(q.sentinelKey.Public())
	if h.say != nil {
		err = nil
		whole, ok = h.say()
	}
	if err != nil {
		return nil, err
	}
	if ok {
		answer.Whole = &whole
	}
	if h.edit != nil {
		h.edit(&answer)
	}
	if answer, err = sentinel.AttestHolding(answer, q.standby, tee.ProviderSimulated); err != nil {
		return nil, err
	}
	if h.after != nil {
		h.after(&answer)
	}
	return sentinel.EncodeHolding(answer)
}

// stopList is the operator's stop list custodian c reads, as its host
// reads it: signed under the operator's key, the key the policy is signed
// with. A test says what the operator decided (custodian.stop), and the
// list read is that decision, signed — issued at t0 unless it says when.
// The zero list is none.
func (q *quorum) stopList(c *custodian) StopList {
	return func() (revocation.List, error) {
		l := c.stop
		if l.Serial == 0 {
			return l, nil
		}
		if l.IssuedAt.IsZero() {
			l.IssuedAt = t0
		}
		if l.SigningKeyID == "" {
			l.SigningKeyID = q.pol.SigningKeyID
		}
		return revocation.Sign(l, q.operator)
	}
}

// goesBy is how custodian c's records name the list its host reads now.
func (q *quorum) goesBy(c *custodian) revocation.Under {
	q.t.Helper()
	list, err := q.stopList(c)()
	must(q.t, err)
	return list.Under()
}

// keeperConfig is custodian i's keeper as `sagvd failover` wires it on
// its host: its keys, its signing key, its chip and its own audit log,
// the way to the standby and the operator's stop list.
func (q *quorum) keeperConfig(i int, clock shared_time.Clock) KeeperConfig {
	q.t.Helper()
	return q.keeperConfigOf(q.custodians[i-1], clock)
}

// keeperConfigOf is keeperConfig for a machine: a custodian, or a machine
// of the policy's reserve.
func (q *quorum) keeperConfigOf(c *custodian, clock shared_time.Clock) KeeperConfig {
	q.t.Helper()
	cfg := KeeperConfig{
		Policy: q.pol, Outbox: c.outbox, CustodianKeys: CustodianKeys{Keys: q.store(c), Verifiers: q.verifiers},
		SigningKeyID: c.kid, SigningKey: crypto.SuitePublicKey{Suite: c.vk.Suite, Bytes: c.vk.PublicKey},
		Sign: func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) },
		Chip: c.chip, ChipKind: tee.ProviderSimulated, Clock: clock,
		Standby: q.holder, StandbyVerifier: tee.NewSimulatedVerifier(q.standby.PublicKey(), q.standby.Measurement()),
		Stop: q.stopList(c),
		Journal: func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
			return act(c.audit.Events(), func(kind audit_event.Kind, payload []byte) error {
				_, err := c.audit.Emit(kind, payload, "", "", "")
				return err
			})
		},
	}
	if q.chip != nil {
		cfg.Primary = tee.NewSimulatedVerifier(q.chip.PublicKey(), q.chip.Measurement())
	}
	return cfg
}

func (q *quorum) keeper(i int, clock shared_time.Clock) *Keeper {
	q.t.Helper()
	k, err := NewKeeper(q.keeperConfig(i, clock))
	must(q.t, err)
	return k
}

// keepers wires the three custodians' keepers and has the sentinel ask
// them for their words.
func (q *quorum) keepers(clock shared_time.Clock) []*Keeper {
	q.t.Helper()
	words := &keeperWords{keepers: map[string]*Keeper{}}
	out := make([]*Keeper, len(q.custodians))
	for i := range q.custodians {
		out[i] = q.keeper(i+1, clock)
		words.answer(q.pol.Custody.Custodians[i].Endpoint, out[i])
	}
	q.words = words
	return out
}

// taken waits until the sentinel has taken custodian i's word seq: its
// outbox holds it.
func (q *quorum) taken(i int, k *Keeper) {
	q.t.Helper()
	want := wordOf(q.t, k.Word()).Seq
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if heldBySentinel(q.outbox, q.sentinelKey.Public(), i, want) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	q.t.Fatalf("the sentinel did not take word %d of custodian %d", want, i)
}

// heldBySentinel says whether the sentinel whose outbox this is holds word
// want of custodian i, or a later one, by its heartbeat: the heartbeat
// says what the sentinel holds in memory, and the next generation's shares
// go by that. The word's file is no such sign. The sentinel writes the
// file first, so that a restart finds the word, and holds the word a
// moment later: a generation sealed between the two still goes to the key
// before it, and on a machine that is busy the moment is long enough.
func heldBySentinel(outbox string, key crypto.SuitePublicKey, i int, want uint64) bool {
	h, _, err := sentinel.ReadHeartbeat(outbox, key)
	if err != nil || h.Custody == nil {
		return false
	}
	for _, holder := range h.Custody.Holders {
		if holder.Index == uint32(i) {
			return holder.Word >= want
		}
	}
	return false
}

func wordOf(t *testing.T, raw []byte) sentinel.Word {
	t.Helper()
	var w sentinel.Word
	must(t, json.Unmarshal(raw, &w))
	return w
}

// next changes the model, once the sentinel has taken the custodians'
// words as they stand, and waits for the generation that seals it.
func (q *quorum) next(ks []*Keeper, n int, content string) sentinel.SealRecord {
	q.t.Helper()
	for i, k := range ks {
		if k != nil && k.Word() != nil {
			q.taken(i+1, k)
		}
	}
	writeModel(q.t, q.state, content, 1.5, -2)
	chain := q.waitChain(n)
	// A keeper takes what the sentinel's heartbeat names: wait for it.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
		if err == nil && h.Last != nil && h.Last.Generation == chain[n-1].Generation {
			return chain[n-1]
		}
		time.Sleep(5 * time.Millisecond)
	}
	q.t.Fatalf("no heartbeat names generation %d", chain[n-1].Generation)
	return sentinel.SealRecord{}
}

// showsAll is what the machine of a keeper can show of its lineage in a
// world where every re-dealing that stands for it carries the records a
// reader takes: the last that stands for it on its log (Keeper.Lineage). It
// stands in for what Replacements.Shows gives a machine wired into its
// re-dealings, for a keeper whose test writes the re-dealings' records on
// its log itself.
func showsAll(k **Keeper) func() string {
	return func() string {
		if *k == nil {
			return ""
		}
		_, ids := (*k).Lineage()
		if len(ids) == 0 {
			return ""
		}
		return ids[len(ids)-1]
	}
}

// tend is one pass of each keeper. The standby may be asked in every
// pass: the pace of asking has a test of its own.
func tend(t *testing.T, ks ...*Keeper) {
	t.Helper()
	for _, k := range ks {
		if k != nil {
			k.nextAsk = time.Time{}
			// A pass that brings the keeper down is the test's to say.
			func() {
				t.Helper()
				defer func() {
					if p := recover(); p != nil {
						t.Fatalf("a pass brought the keeper down: %v", p)
					}
				}()
				must(t, k.Tend(context.Background()))
			}()
		}
	}
}

// kindsOf counts the events of each kind on a custodian's log.
func kindsOf(c *custodian) map[audit_event.Kind]int {
	out := map[audit_event.Kind]int{}
	for _, k := range c.audit.kinds() {
		out[k]++
	}
	return out
}

func heldGenerations(w sentinel.Word) []uint64 {
	out := make([]uint64, len(w.Held))
	for i, h := range w.Held {
		out[i] = h.Generation
	}
	return out
}

func equalGenerations(a []uint64, b ...uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The whole of decisions 4 and 9, in one process. Each custodian takes
// the share of every generation, records it, and says so in a word that
// names the key of its next share; the sentinel deals by those words and
// its heartbeat says what each holds; a custodian destroys the keys the
// policy no longer has it keep, the escrow key of the policy among them,
// and after that the old envelope opens for no one. When the primary is
// lost, two custodians release their shares of the newest generation —
// dealt to keys of their words — and the standby restores it.
func TestKeeper_HoldsSaysAndDestroys(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	// Custodians one and two say a word before anything is sealed: the
	// key of their first share. Custodian three says nothing yet.
	tend(t, ks[0], ks[1])
	if w := wordOf(t, ks[0].Word()); w.Seq != 1 || len(w.Held) != 0 || w.Index != 1 || w.PolicySerial != q.pol.Serial {
		t.Fatalf("custodian one's first word %+v", w)
	}
	results := q.sentinel(context.Background())
	silent := []*Keeper{ks[0], ks[1], nil}
	gen0 := q.next(silent, 1, "weights v1")
	c1, c3 := q.custodians[0], q.custodians[2]
	if gen0.Custody.Custodians[0].EscrowKey == escrow.KeyTag(c1.escrow.PublicKey()) {
		t.Fatal("generation 0, share 1 went to the escrow key of the policy, and custodian one had said its word")
	}
	if gen0.Custody.Custodians[2].EscrowKey != escrow.KeyTag(c3.escrow.PublicKey()) {
		t.Fatal("generation 0, share 3 did not go to the escrow key of the policy")
	}

	// Everyone takes generation 0 and says so.
	tend(t, ks...)
	for i, k := range ks {
		w := wordOf(t, k.Word())
		if !equalGenerations(heldGenerations(w), 0) || w.Held[0].KeyID != gen0.KeyID || w.Held[0].Sharing != gen0.Custody.Commitments.ID() || len(w.Faults) != 0 {
			t.Fatalf("custodian %d's word after generation 0: %+v", i+1, w)
		}
		if n := kindsOf(q.custodians[i])[audit_event.KindKeyShareHeld]; n != 1 {
			t.Fatalf("custodian %d recorded %d shares held", i+1, n)
		}
	}
	// Custodian one's share went to the key of its word: the escrow key of
	// the policy, which the sentinel has moved on from, is destroyed at
	// once, and that is on its log beside the share it holds.
	if got := kindsOf(c1); got[audit_event.KindKeyShareHeld] != 1 || got[audit_event.KindKeyShareDestroyed] != 1 || len(c1.audit.Events()) != 2 {
		t.Fatalf("custodian one's log after generation 0: %v", got)
	}
	// No generation was dealt to that key, and the record says so with an
	// empty list: a reader of the log is not left to tell nothing from none.
	if payload := string(c1.audit.Events()[1].Payload); !strings.Contains(payload, `"generations":[]`) || !strings.Contains(payload, `"key_ids":[]`) {
		t.Fatalf("the record of the escrow key's destruction: %s", payload)
	}
	// A pass with nothing new records nothing and says nothing again.
	before := wordOf(t, ks[0].Word()).Seq
	tend(t, ks...)
	if wordOf(t, ks[0].Word()).Seq != before || len(c1.audit.Events()) != 2 {
		t.Fatal("a pass with nothing new said a word, or recorded an event")
	}

	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	gen2 := q.next(ks, 3, "weights v3")
	tend(t, ks...)
	h, _, err := sentinel.ReadHeartbeat(q.outbox, q.sentinelKey.Public())
	must(t, err)
	if h.Custody == nil || h.Custody.PolicySerial != q.pol.Serial {
		t.Fatalf("heartbeat custody %+v", h.Custody)
	}
	for _, holder := range h.Custody.Holders {
		if holder.Word == 0 || holder.Held == nil || *holder.Held < 1 {
			t.Fatalf("the heartbeat says of custodian %d: %+v", holder.Index, holder)
		}
	}

	// Each generation went to a key of its own for custodian one, and the
	// policy has it keep two: the key of generation 0 is destroyed, and the
	// escrow key of the policy, which no generation was dealt to, as soon
	// as the sentinel dealt to a later one.
	tags := map[string]bool{}
	for _, rec := range []sentinel.SealRecord{gen0, gen1, gen2} {
		tags[rec.Custody.Custodians[0].EscrowKey] = true
	}
	if len(tags) != 3 {
		t.Fatalf("custodian one's three shares went to %d keys", len(tags))
	}
	store := q.store(c1)
	if store.Standing().Held() {
		t.Fatal("custodian one still holds the escrow key of the policy")
	}
	if key, ok := store.Lookup(gen0.Custody.Custodians[0].EscrowKey); !ok || key.Held() {
		t.Fatalf("custodian one still holds the key of generation 0: %+v", key)
	}
	doc, err := sentinel.CheckShares(q.outbox, gen0)
	must(t, err)
	// An envelope dealt to a key the custodian destroyed is what it finds
	// against what it was dealt.
	if _, err := openShare(store, doc, 1); !errors.Is(err, sharekeys.ErrDestroyed) || !errors.As(err, new(found)) {
		t.Fatalf("the envelope of generation 0 after its key was destroyed: %v", err)
	}
	if w := wordOf(t, ks[0].Word()); !equalGenerations(heldGenerations(w), 1, 2) {
		t.Fatalf("custodian one's word holds %v", heldGenerations(w))
	}
	if got := kindsOf(c1); got[audit_event.KindKeyShareHeld] != 3 || got[audit_event.KindKeyShareDestroyed] != 2 || got[audit_event.KindCustodyFault] != 0 {
		t.Fatalf("custodian one's log: %v", got)
	}
	// Custodian three's generation 0 went to its escrow key of the policy:
	// that key is destroyed with it, and its record stands in its place.
	if q.store(c3).Standing().Held() {
		t.Fatal("custodian three still holds the escrow key generation 0 was dealt to")
	}
	var destroyed shareDestroyedPayload
	for _, e := range c3.audit.Events() {
		if e.Kind == audit_event.KindKeyShareDestroyed {
			must(t, json.Unmarshal(e.Payload, &destroyed))
		}
	}
	if destroyed.EscrowKey != escrow.KeyTag(c3.escrow.PublicKey()) || !equalGenerations(destroyed.Generations, 0) || destroyed.Index != 3 || destroyed.Sentinel == "" {
		t.Fatalf("custodian three's destruction on record: %+v", destroyed)
	}

	// A keeper started again reads back what it holds and records nothing
	// twice.
	events := len(c1.audit.Events())
	again := q.keeper(1, clock)
	must(t, again.Tend(context.Background()))
	if len(c1.audit.Events()) != events {
		t.Fatal("a keeper started again recorded what was on its log")
	}
	if w := wordOf(t, again.Word()); !equalGenerations(heldGenerations(w), 1, 2) || w.Seq <= wordOf(t, ks[0].Word()).Seq {
		t.Fatalf("the word of a keeper started again: %+v", w)
	}

	// The primary is lost, and custodian two with it.
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	reports, errs := q.run(1, 3)
	for i, err := range errs {
		if err != nil || reports[i].Status != StatusRestored {
			t.Fatalf("custodian %d: %+v %v", []int{1, 3}[i], reports[i], err)
		}
	}
	if got := q.restored(gen2.KeyID); got != "weights v3" {
		t.Fatalf("restored %q", got)
	}
}

// A primary in the attacker's hands seals many generations at once and
// dates its records as it likes. A custodian still keeps what opens the
// last generation it had before: a key goes only when the generation that
// followed it has stood on this custodian's own record for the policy's
// quarantine.
func TestKeeper_APrimarysClockDestroysNothingEarly(t *testing.T) {
	q := newQuorum(t)
	q.resign(func(p *Policy) { p.QuarantineSeconds = 3600 })
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	// The primary's clock leaps two hours after generation 1.
	var leap atomic.Int64
	q.primaryClock = func() time.Time { return time.Now().Add(time.Duration(leap.Load())) }
	own := shared_time.NewFakeClock(time.Now().UTC())
	ks := q.keepers(own)
	tend(t, ks[0])
	q.sentinel(context.Background())
	only := []*Keeper{ks[0], nil, nil}
	gen0 := q.next(only, 1, "weights v1")
	// Generation 1 is sealed two minutes after generation 0 by the
	// primary's clock: in a later segment of a quarantine of an hour (a
	// segment is its 58th part; sentinel.Retention), so that generation 0
	// is not the anchor a custodian keeps under the quarantine.
	leap.Store(int64(2 * time.Minute))
	tend(t, ks[0])
	q.next(only, 2, "weights v2")
	tend(t, ks[0])
	// Within the quarantine by everyone's clock: nothing is destroyed.
	store := q.store(q.custodians[0])
	if key, _ := store.Lookup(gen0.Custody.Custodians[0].EscrowKey); !key.Held() {
		t.Fatal("a key was destroyed within the quarantine")
	}
	leap.Store(int64(2 * time.Hour))
	q.next(only, 3, "weights v3")
	tend(t, ks[0])
	q.next(only, 4, "weights v4")
	tend(t, ks[0])
	// By the primary's records generations 0 and 1 are two hours old and
	// two newer ones stand; by this custodian's clock they came just now.
	if key, _ := store.Lookup(gen0.Custody.Custodians[0].EscrowKey); !key.Held() {
		t.Fatal("the key of generation 0 was destroyed on the primary's word alone")
	}
	if n := kindsOf(q.custodians[0])[audit_event.KindKeyShareDestroyed]; n != 0 || !store.Standing().Held() {
		t.Fatalf("%d destructions on record within the quarantine of this custodian's own clock", n)
	}
	// An hour of this custodian's own time later the keys the sentinel has
	// moved on from go: the escrow key of the policy and the key of
	// generation 0. Generation 1 is the newest older than the quarantine by
	// the primary's records, and stays.
	own.Step(time.Hour + time.Second)
	tend(t, ks[0])
	if key, _ := store.Lookup(gen0.Custody.Custodians[0].EscrowKey); key.Held() || store.Standing().Held() {
		t.Fatal("the key of generation 0 outlived the quarantine by this custodian's own clock")
	}
	if n := kindsOf(q.custodians[0])[audit_event.KindKeyShareDestroyed]; n != 2 {
		t.Fatalf("%d destructions on record, want the two keys the policy no longer has it keep", n)
	}
	if w := wordOf(t, ks[0].Word()); !equalGenerations(heldGenerations(w), 1, 2, 3) {
		t.Fatalf("after the destruction the word holds %v", heldGenerations(w))
	}
}

// Under a quarantine a custodian keeps, beside the newest, everything from
// the anchor on (sentinel.Retention.Anchor): of the generations sealed up
// to the newest by the cutoff, the first sealed in that one's segment of
// time.
func TestKeeper_UnderAQuarantineTheAnchorIsKept(t *testing.T) {
	q := newQuorum(t)
	q.resign(func(p *Policy) { p.QuarantineSeconds = 3600 })
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	// The primary's clock is set a second into a segment of the quarantine's
	// time, so that generations 0 and 1, sealed one after the other, are of
	// one run at whatever hour the test is run; it leaps two hours after
	// generation 1.
	start := aSecondIntoASegment(t, q.pol.Retention())
	var leap atomic.Int64
	leap.Store(int64(start))
	q.primaryClock = func() time.Time { return time.Now().Add(time.Duration(leap.Load())) }
	own := shared_time.NewFakeClock(time.Now().UTC())
	ks := q.keepers(own)
	tend(t, ks[0])
	q.sentinel(context.Background())
	only := []*Keeper{ks[0], nil, nil}
	gen0 := q.next(only, 1, "weights v1")
	tend(t, ks[0])
	gen1 := q.next(only, 2, "weights v2")
	tend(t, ks[0])
	// What the test stands on, by the product's own rule: the two are of
	// one run, and generation 0 is its first.
	if anchor, ok := q.pol.Retention().Anchor([]sentinel.SealRecord{gen0, gen1}, gen1.SealedAt); !ok || anchor != gen0.Generation {
		t.Fatalf("generations 0 and 1, sealed at %s and %s, are not of one run of the quarantine", gen0.SealedAt, gen1.SealedAt)
	}
	// Within the quarantine by everyone's clock: nothing is destroyed.
	store := q.store(q.custodians[0])
	if key, _ := store.Lookup(gen0.Custody.Custodians[0].EscrowKey); !key.Held() {
		t.Fatal("a key was destroyed within the quarantine")
	}
	leap.Store(int64(start + 2*time.Hour))
	q.next(only, 3, "weights v3")
	tend(t, ks[0])
	q.next(only, 4, "weights v4")
	tend(t, ks[0])
	// By the primary's records generations 0 and 1 are two hours old and
	// two newer ones stand; by this custodian's clock they came just now.
	if key, _ := store.Lookup(gen0.Custody.Custodians[0].EscrowKey); !key.Held() {
		t.Fatal("the key of generation 0 was destroyed on the primary's word alone")
	}
	if n := kindsOf(q.custodians[0])[audit_event.KindKeyShareDestroyed]; n != 0 || !store.Standing().Held() {
		t.Fatalf("%d destructions on record within the quarantine of this custodian's own clock", n)
	}
	// An hour of this custodian's own time later the keys the sentinel has
	// moved on from go: the escrow key of the policy and the key of
	// generation 0. Generation 1 is the newest older than the quarantine by
	// the primary's records, and stays.
	own.Step(time.Hour + time.Second)
	tend(t, ks[0])
	// Generations 0 and 1 are sealed in one segment of the quarantine:
	// generation 0 is the anchor, the first of the generations sealed with
	// the newest by the cutoff in its segment, and its key is kept — a
	// standby that knows an earlier last word of the sentinel names it.
	// The escrow key of the policy goes.
	if key, _ := store.Lookup(gen0.Custody.Custodians[0].EscrowKey); !key.Held() {
		t.Fatal("the key of the anchor was destroyed")
	}
	if n := kindsOf(q.custodians[0])[audit_event.KindKeyShareDestroyed]; n != 1 || store.Standing().Held() {
		t.Fatalf("%d destructions on record, want the escrow key of the policy alone", n)
	}
}

// aSecondIntoASegment is how far ahead of the system's clock a primary's
// clock is set for this moment to fall a second into a segment of the
// quarantine's time, with the rest of the segment before it. The segments
// are counted from the Unix epoch, the same for every reader
// (sentinel.Retention): whether two generations sealed one after the other
// are of one run, or the second begins a run, turns on where a boundary
// falls — on the time of day a test is run at, unless the test sets the
// primary's clock by this. The boundary is found by the product's own rule
// (Retention.Anchor), to a millisecond.
func aSecondIntoASegment(t *testing.T, r sentinel.Retention) time.Duration {
	t.Helper()
	now := time.Now()
	together := func(a, b time.Time) bool {
		anchor, ok := r.Anchor([]sentinel.SealRecord{{Generation: 0, SealedAt: a}, {Generation: 1, SealedAt: b}}, b)
		return ok && anchor == 0
	}
	// A quarantine away is another segment; the boundary of this one lies
	// between the moments that are of it and those that are not.
	in, out := time.Duration(0), r.Quarantine
	if together(now, now.Add(out)) {
		t.Fatalf("a moment a quarantine of %s away is of the same segment", r.Quarantine)
	}
	for out-in > time.Millisecond {
		if mid := in + (out-in)/2; together(now, now.Add(mid)) {
			in = mid
		} else {
			out = mid
		}
	}
	ahead := out + time.Second
	if !together(now.Add(ahead), now.Add(ahead+30*time.Second)) {
		t.Fatalf("a segment of a quarantine of %s leaves no half minute after its first second", r.Quarantine)
	}
	return ahead
}

// A share that does not check, in the file the sentinel's record names, is
// recorded and said; the sentinel seals the state anew, and the custodian
// holds the share of that generation.
func TestKeeper_AFaultIsSaidAndAnswered(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	q.sentinel(context.Background())
	gen0 := q.next(nil, 1, "weights v1")

	// Custodian two's envelope of generation 0 is damaged as the sentinel
	// dealt it: its record names the file with that envelope.
	c2 := q.custodians[1]
	c2.outbox = t.TempDir()
	copyOutbox(t, q.outbox, c2.outbox)
	dealtSpoiled(t, q.sentinelKey, nil, c2.outbox, gen0, 2)
	ks[1] = q.keeper(2, clock)
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[1].Endpoint, ks[1])
	tend(t, ks...)
	w := wordOf(t, ks[1].Word())
	if len(w.Held) != 0 || len(w.Faults) != 1 || w.Faults[0].Generation != 0 || w.Faults[0].KeyID != gen0.KeyID {
		t.Fatalf("custodian two's word after the fault: %+v", w)
	}
	if got := kindsOf(c2); got[audit_event.KindCustodyFault] != 1 || got[audit_event.KindKeyShareHeld] != 0 {
		t.Fatalf("custodian two's log: %v", got)
	}
	// The record of the fault names the sentinel that dealt the share, as
	// the record of a share taken does: the keeper has the generation of
	// that chain from then on, and so has one started again.
	_, sid := q.pol.Sentinel()
	if now, again := ks[1].ChainOf(gen0.KeyID), q.keeper(2, clock).ChainOf(gen0.KeyID); now != (replace.Chain{Sentinel: sid}) || again != (replace.Chain{Sentinel: sid}) {
		t.Fatalf("after the fault the keeper has generation 0 of the chain %+v; started again, of %+v; want %s", now, again, sid)
	}
	// The same fault at the next pass is on record already.
	tend(t, ks[1])
	if kindsOf(c2)[audit_event.KindCustodyFault] != 1 {
		t.Fatal("one fault was recorded twice")
	}

	// The sentinel takes the word and seals the state anew.
	q.taken(2, ks[1])
	chain := q.waitChain(2)
	gen1 := chain[1]
	if gen1.PayloadSHA256 != gen0.PayloadSHA256 || gen1.KeyID == gen0.KeyID {
		t.Fatalf("generation 1 is not the same state under a new key: %+v", gen1)
	}
	copyOutbox(t, q.outbox, c2.outbox)
	dealtSpoiled(t, q.sentinelKey, nil, c2.outbox, gen0, 2)
	deadline := time.Now().Add(10 * time.Second)
	for {
		copyOutbox(t, q.outbox, c2.outbox)
		dealtSpoiled(t, q.sentinelKey, nil, c2.outbox, gen0, 2)
		must(t, ks[1].Tend(context.Background()))
		if w = wordOf(t, ks[1].Word()); len(w.Held) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("custodian two never held generation 1: %+v", w)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if w.Held[0].Generation != 1 || len(w.Faults) != 1 || w.Faults[0].Generation != 0 {
		t.Fatalf("custodian two's word after the new generation: %+v", w)
	}
	if got := kindsOf(c2); got[audit_event.KindCustodyFault] != 1 || got[audit_event.KindKeyShareHeld] != 1 {
		t.Fatalf("custodian two's log: %v", got)
	}
}

// The pass that takes a share forgets the fault on record of that
// generation, as a keeper that reads the two records from the log does
// (TestKeeper_AShareTakenEndsTheFaultBeforeItOnTheLog). What is found
// against a dealing is found for good — the record names its file by its
// digest —, so one sentinel's life brings no generation both: the keeper
// holds to the rule all the same. Custodian two's log has the fault of a
// generation whose record and shares its copy then holds as they should
// have been, and a keeper started on them takes the share.
func TestKeeper_ThePassThatTakesAShareEndsTheFaultBeforeIt(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	q.sentinel(context.Background())
	gen0 := q.next(nil, 1, "weights v1")
	c2 := q.custodians[1]
	c2.outbox = t.TempDir()
	copyOutbox(t, q.outbox, c2.outbox)
	dealtSpoiled(t, q.sentinelKey, nil, c2.outbox, gen0, 2)
	ks[1] = q.keeper(2, clock)
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[1].Endpoint, ks[1])
	tend(t, ks...)
	if _, faulted := ks[1].faulted[gen0.KeyID]; !faulted {
		t.Fatalf("custodian two recorded no fault of generation 0: %v", ks[1].faulted)
	}
	copyOutbox(t, q.outbox, c2.outbox)
	again := q.keeper(2, clock)
	if _, faulted := again.faulted[gen0.KeyID]; !faulted {
		t.Fatalf("started again, custodian two's keeper has no fault of generation 0 from its log: %v", again.faulted)
	}
	tend(t, again)
	if _, held := again.held[gen0.KeyID]; !held {
		t.Fatalf("custodian two took no share of generation 0 once its envelope opened: %+v", again.held)
	}
	if reason, faulted := again.faulted[gen0.KeyID]; faulted {
		t.Fatalf("the pass that took the share of generation 0 kept the fault before it: %q", reason)
	}
}

// A shares file in a custodian's copy that is another than the file the
// sentinel's record names is no dealing of the sentinel's (ADR 0042,
// decision 1): whoever carries the copy can put an envelope in the place
// of the custodian's, to the same key. The custodian finds nothing against
// the dealing by it: no fault on its log and none in its word, so that the
// sentinel seals nothing anew for it. It says, once, that it could not
// hold its share to the record, and takes the share at the pass after its
// copy has the file as the sentinel wrote it.
func TestKeeper_AnotherFileThanTheRecordNamesIsNoFault(t *testing.T) {
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	q.sentinel(context.Background())
	gen0 := q.next(nil, 1, "weights v1")
	c2 := q.custodians[1]
	c2.outbox = t.TempDir()
	copyOutbox(t, q.outbox, c2.outbox)
	spoilShare(t, filepath.Join(c2.outbox, gen0.Custody.Shares), 2)
	var said strings.Builder
	cfg := q.keeperConfig(2, clock)
	cfg.Log = slog.New(slog.NewTextHandler(&said, nil))
	k2, err := NewKeeper(cfg)
	must(t, err)
	ks[1] = k2
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[1].Endpoint, ks[1])
	const unsure = "this custodian could not hold its share to the record: it holds it again at its next pass"
	for pass := 1; pass <= 3; pass++ {
		tend(t, ks...)
		w := wordOf(t, ks[1].Word())
		if len(w.Held) != 0 || len(w.Faults) != 0 {
			t.Fatalf("pass %d: custodian two's word of a copy that holds another file than the record names: %+v", pass, w)
		}
		if got := kindsOf(c2); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 0 {
			t.Fatalf("pass %d: custodian two's log: %v", pass, got)
		}
		if log := said.String(); strings.Count(log, unsure) != 1 || !strings.Contains(log, "not the shares file its seal record names") {
			t.Fatalf("pass %d: custodian two said it could not hold its share %d times:\n%s", pass, strings.Count(log, unsure), log)
		}
	}
	// The sentinel has its word, with no fault in it, and seals nothing anew.
	q.taken(2, ks[1])
	time.Sleep(200 * time.Millisecond)
	if chain, _, err := sentinel.ReadChain(q.outbox, q.sentinelKey.Public()); err != nil || len(chain) != 1 {
		t.Fatalf("the sentinel sealed %d generations (%v): it was told of no fault", len(chain), err)
	}
	// Its copy has the file as the sentinel wrote it.
	copyOutbox(t, q.outbox, c2.outbox)
	tend(t, ks[1])
	if w := wordOf(t, ks[1].Word()); len(w.Held) != 1 || w.Held[0].Generation != 0 || len(w.Faults) != 0 {
		t.Fatalf("with the file the record names in its copy, custodian two's word: %+v", w)
	}
	if got := kindsOf(c2); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 1 {
		t.Fatalf("custodian two's log: %v", got)
	}
}

// copyOutbox copies the sentinel's records, shares and words — not the
// bundles: a custodian needs none.
func copyOutbox(t *testing.T, from, to string) {
	t.Helper()
	entries, err := os.ReadDir(from)
	must(t, err)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".genome") || strings.HasPrefix(e.Name(), ".") || !e.Type().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			continue // replaced while it was read: the next copy has it
		}
		must(t, os.WriteFile(filepath.Join(to, e.Name()), raw, 0o644))
	}
}

// spoilShare changes the ciphertext of one custodian's share in a shares
// file: the document still reads, and that envelope no longer opens. The
// file is then another than the one its seal record names: what whoever
// carries a copy can make of it, and no dealing of the sentinel's
// (sentinel.ErrOtherShares). dealtSpoiled is the sentinel's own doing.
func spoilShare(t *testing.T, path string, index int) {
	t.Helper()
	raw, err := os.ReadFile(path)
	must(t, err)
	doc, err := escrow.ParseShares(raw)
	must(t, err)
	doc.Shares[index-1].Ciphertext[len(doc.Shares[index-1].Ciphertext)-1] ^= 1
	out, err := doc.Marshal()
	must(t, err)
	must(t, os.WriteFile(path, out, 0o644))
}

// dealtSpoiled makes the dealing of a generation in dir one its sentinel
// got wrong: one custodian's envelope does not open, and the sentinel's
// record names the file as it then is (namedByItsRecord).
func dealtSpoiled(t *testing.T, key *crypto.SigningKey, chip tee.Producer, dir string, rec sentinel.SealRecord, index int) {
	t.Helper()
	spoilShare(t, filepath.Join(dir, rec.Custody.Shares), index)
	namedByItsRecord(t, key, chip, dir, rec)
}

// namedByItsRecord has the sentinel's record of a generation, in dir, name
// the shares file as it stands there: signed again under the sentinel's
// key, with its chip's report when it had one. What is wrong with the
// file is then the sentinel's own doing, as a sentinel that dealt it so
// and signed for it would have left it; a file the record does not name is
// another file, and no dealing of the sentinel's. A keeper reads the
// record when it first reads its copy: one that read before this goes by
// the record it read.
func namedByItsRecord(t *testing.T, key *crypto.SigningKey, chip tee.Producer, dir string, rec sentinel.SealRecord) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, rec.Custody.Shares))
	must(t, err)
	custody := *rec.Custody
	custody.SharesSHA256 = sentinel.SharesDigest(raw)
	rec.Custody = &custody
	if rec.Attestation != nil {
		if chip == nil {
			t.Fatal("the record is under a chip's report, and no chip was given to report on it again")
		}
		rec, err = sentinel.AttestRecord(rec, chip, tee.Provider(rec.Attestation.Kind))
		must(t, err)
	}
	signed, err := sentinel.SignRecord(rec, key)
	must(t, err)
	out, err := json.Marshal(signed)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, sentinel.RecordName(rec.Generation)), out, 0o644))
}
