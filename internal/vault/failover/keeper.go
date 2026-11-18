// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// A custodian between failovers (ADR 0042, decisions 4 and 9). For every
// generation the sentinel deals it a share, in an envelope to a key the
// custodian named. The keeper opens each envelope, holds the share to the
// seal record's commitments and records that it holds it; it says so to
// the sentinel in a word that also names the key of its next share; and
// it destroys the keys the policy no longer has it keep.
//
// What it holds to be the sentinel's is what a failover would: records
// under the sentinel's key, no newer than the sentinel's last heartbeat
// and, when the policy pins the primary, under its chip's report. A
// record that is none of these is neither held nor counted, so whoever
// can write to this custodian's copy of the outbox moves nothing.

// CustodianKeys is what makes an executor, or a keeper, one of its
// policy's custodians: its keys, and what verifies the custodians' words.
type CustodianKeys struct {
	// Keys are this custodian's keys: key 0 is its escrow key in the
	// policy.
	Keys *sharekeys.Store
	// Verifiers verify the reports on the custodians' words, by index.
	Verifiers CustodianVerifiers
}

// KeeperConfig wires a keeper.
type KeeperConfig struct {
	Policy Policy
	// Outbox is this custodian's copy of the primary's outbox.
	Outbox string
	CustodianKeys
	// Primary verifies the primary TEE's reports on the outbox's records;
	// required when the policy pins the primary.
	Primary tee.Verifier
	// SigningKeyID, SigningKey and Sign are the key this custodian signs
	// its word under: the key the policy names for it.
	SigningKeyID ids.KeyID
	SigningKey   crypto.SuitePublicKey
	Sign         func(msg []byte) ([]byte, error)
	// Chip is this custodian's TEE: its report goes on every word.
	Chip     tee.Producer
	ChipKind tee.Provider
	Clock    shared_time.Clock
	// Journal opens this custodian's audit log, verified end to end, for
	// the time of act: act reads what is on it and appends to it.
	Journal func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error
	Log     *slog.Logger
}

// shareHeldPayload is the JSON payload of a KindKeyShareHeld audit event.
type shareHeldPayload struct {
	PolicySerial uint64    `json:"policy_serial"`
	Sentinel     string    `json:"sentinel"`
	Index        uint32    `json:"index"`
	Generation   uint64    `json:"generation"`
	KeyID        ids.KeyID `json:"key_id"`
	Sharing      string    `json:"sharing"`
	// EscrowKey is the tag of this custodian's key the share was dealt to.
	EscrowKey string    `json:"escrow_key"`
	HeldAt    time.Time `json:"held_at"`
}

// shareDestroyedPayload is the JSON payload of a KindKeyShareDestroyed
// audit event: a key of this custodian's destroyed, and with it the
// shares of the generations dealt to it.
type shareDestroyedPayload struct {
	PolicySerial uint64      `json:"policy_serial"`
	Sentinel     string      `json:"sentinel"`
	Index        uint32      `json:"index"`
	EscrowKey    string      `json:"escrow_key"`
	Generations  []uint64    `json:"generations"`
	KeyIDs       []ids.KeyID `json:"key_ids"`
	Reason       string      `json:"reason"`
	DestroyedAt  time.Time   `json:"destroyed_at"`
}

// heldShare is one generation whose share this custodian holds.
type heldShare struct {
	generation uint64
	sharing    string
	tag        string
}

// Keeper is a custodian between failovers.
type Keeper struct {
	cfg KeeperConfig
	me  Custodian
	sid string
	pub crypto.SuitePublicKey
	log *slog.Logger

	// What is on this custodian's audit log, by genome key ID: the shares
	// it holds, when it first recorded a generation — taken or refused —
	// by its own clock, and the faults and destructions already there.
	held      map[string]heldShare
	seen      map[string]time.Time
	faulted   map[string]string
	destroyed map[string]bool

	mu      sync.Mutex
	word    []byte
	content []byte
}

// NewKeeper checks the wiring, finds this custodian's place in the policy
// and reads back from its audit log what it holds.
func NewKeeper(cfg KeeperConfig) (*Keeper, error) {
	switch {
	case cfg.Outbox == "" || cfg.Keys == nil || cfg.Sign == nil || cfg.Chip == nil || cfg.ChipKind == "" || cfg.Clock == nil || cfg.Journal == nil:
		return nil, errors.New("failover: a custodian's outbox, keys, signing key, TEE, clock and audit log required")
	case cfg.Policy.Custody == nil:
		return nil, fmt.Errorf("failover: policy serial %d names no custodians", cfg.Policy.Serial)
	case cfg.Policy.PinsPrimary() && cfg.Primary == nil:
		return nil, fmt.Errorf("failover: the policy pins the primary's %s TEE, and no verifier for it was given", cfg.Policy.Primary.Kind)
	}
	me, err := cfg.Policy.custodianOf(cfg.Keys.Standing().Public, cfg.SigningKeyID)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(me.SigningPublicKey, cfg.SigningKey.Bytes) || me.SigningKey().Suite != cfg.SigningKey.Suite {
		return nil, fmt.Errorf("failover: the policy names another signing key for %s than the one this custodian signs under", me.SigningKeyID)
	}
	if err := cfg.Policy.checkWordVerifiers(cfg.Verifiers); err != nil {
		return nil, err
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	pub, sid := cfg.Policy.Sentinel()
	k := &Keeper{
		cfg: cfg, me: me, sid: sid, pub: pub,
		log:  cfg.Log.With(slog.Uint64("policy_serial", cfg.Policy.Serial), slog.Uint64("custodian", uint64(me.Index))),
		held: map[string]heldShare{}, seen: map[string]time.Time{}, faulted: map[string]string{}, destroyed: map[string]bool{},
	}
	err = cfg.Journal(func(events []audit_event.AuditEvent, _ func(audit_event.Kind, []byte) error) error {
		for _, e := range events {
			if err := k.readBack(e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return k, nil
}

// readBack takes one event of this custodian's log into what the keeper
// knows: what it holds of this sentinel's generations, and what it has
// already recorded.
func (k *Keeper) readBack(e audit_event.AuditEvent) error {
	bad := func(err error) error {
		return fmt.Errorf("failover: audit event %s does not decode: %w", e.EventID, err)
	}
	switch e.Kind {
	case audit_event.KindKeyShareHeld:
		var p shareHeldPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		if p.Sentinel == k.sid {
			k.held[string(p.KeyID)] = heldShare{generation: p.Generation, sharing: p.Sharing, tag: p.EscrowKey}
			k.first(string(p.KeyID), p.HeldAt)
		}
	case audit_event.KindCustodyFault:
		var p custodyFaultPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		if p.Sentinel == k.sid {
			k.faulted[string(p.KeyID)] = p.Reason
			k.first(string(p.KeyID), p.FoundAt)
		}
	case audit_event.KindKeyShareDestroyed:
		var p shareDestroyedPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		k.destroyed[p.EscrowKey] = true
		for _, id := range p.KeyIDs {
			delete(k.held, string(id))
		}
	}
	return nil
}

// first remembers when this custodian first recorded a generation.
func (k *Keeper) first(keyID string, at time.Time) {
	if was, ok := k.seen[keyID]; !ok || at.Before(was) {
		k.seen[keyID] = at
	}
}

// Word is the custodian's word as it stands: what the sentinel is given
// when it asks. Nil before the first.
func (k *Keeper) Word() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.word
}

// Index is this custodian's place among the policy's custodians.
func (k *Keeper) Index() uint32 { return k.me.Index }

// entry is one event to append to the custodian's log, and what the
// keeper does once it is there. An entry of no kind is one already on
// the log, whose act is still to do.
type entry struct {
	kind    audit_event.Kind
	payload any
	then    func() error
}

// Tend is one pass: take the shares the sentinel has dealt since the
// last, destroy the keys the policy no longer has this custodian keep,
// and say the word again when what it says has changed. Every taking,
// fault and destruction is on the custodian's log before the keeper acts
// on it.
func (k *Keeper) Tend() error {
	trusted, at, err := k.trusted()
	if err != nil {
		return err
	}
	now := k.cfg.Clock.Now().UTC()
	from := k.keepFrom(trusted, at)
	var entries []entry
	for _, rec := range trusted {
		if rec.Generation < from {
			continue
		}
		if _, ok := k.held[rec.KeyID]; ok {
			continue
		}
		tag, err := k.take(rec)
		switch {
		case errors.Is(err, errNotYet):
			continue
		case err != nil:
			reason := bounded(err.Error())
			if k.faulted[rec.KeyID] == reason {
				continue
			}
			entries = append(entries, entry{
				kind: audit_event.KindCustodyFault,
				payload: custodyFaultPayload{PolicySerial: k.cfg.Policy.Serial, Sentinel: k.sid, Index: k.me.Index, Generation: rec.Generation,
					KeyID: ids.KeyID(rec.KeyID), Sharing: rec.Custody.Commitments.ID(), Reason: reason, FoundAt: now},
				then: func() error {
					k.faulted[rec.KeyID] = reason
					k.first(rec.KeyID, now)
					k.log.Error("this custodian could not take its share", slog.Uint64("generation", rec.Generation), slog.String("reason", reason))
					return nil
				},
			})
		default:
			sharing := rec.Custody.Commitments.ID()
			entries = append(entries, entry{
				kind: audit_event.KindKeyShareHeld,
				payload: shareHeldPayload{PolicySerial: k.cfg.Policy.Serial, Sentinel: k.sid, Index: k.me.Index, Generation: rec.Generation,
					KeyID: ids.KeyID(rec.KeyID), Sharing: sharing, EscrowKey: tag, HeldAt: now},
				then: func() error {
					k.held[rec.KeyID] = heldShare{generation: rec.Generation, sharing: sharing, tag: tag}
					k.first(rec.KeyID, now)
					delete(k.faulted, rec.KeyID)
					k.log.Info("this custodian holds its share", slog.Uint64("generation", rec.Generation), slog.String("key_id", rec.KeyID))
					return nil
				},
			})
		}
	}
	if err := k.record(entries); err != nil {
		return err
	}
	if err := k.record(k.outlived(trusted, from, now)); err != nil {
		return err
	}
	return k.say(trusted, from, now)
}

// record appends the entries to the custodian's log, each followed by
// what the keeper does on it: an entry that is not on the log has no
// effect.
func (k *Keeper) record(entries []entry) error {
	if len(entries) == 0 {
		return nil
	}
	return k.cfg.Journal(func(_ []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		for _, e := range entries {
			var err error
			if e.kind != "" {
				var raw []byte
				if raw, err = json.Marshal(e.payload); err == nil {
					err = emit(e.kind, raw)
				}
			}
			if err == nil {
				err = e.then()
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// trusted returns the generations of this custodian's copy of the outbox
// that are the sentinel's — under its key, no newer than its last
// heartbeat, under the primary's chip when the policy pins it — and held
// in shares, oldest first, and when the sentinel last spoke, by its own
// clock. Without a heartbeat that verifies, nothing is.
func (k *Keeper) trusted() ([]sentinel.SealRecord, time.Time, error) {
	p := k.cfg.Policy
	attested := func(rec attestedRecord) bool {
		if !p.PinsPrimary() {
			return true
		}
		m, err := rec.Attested(k.cfg.Primary)
		return err == nil && p.PrimaryAllows(m)
	}
	h, _, err := sentinel.ReadHeartbeat(k.cfg.Outbox, k.pub)
	if errors.Is(err, sentinel.ErrAbsent) || (err == nil && (!attested(h) || h.Last == nil)) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, nil // a heartbeat that does not verify is no word of the sentinel's
	}
	chain, _, err := sentinel.ReadChain(k.cfg.Outbox, k.pub)
	if err != nil {
		return nil, time.Time{}, err
	}
	var out []sentinel.SealRecord
	for _, rec := range chain {
		switch {
		case rec.Generation > h.Last.Generation:
			continue
		case rec.Generation == h.Last.Generation && rec.BundleSHA256 != h.Last.BundleSHA256:
			// The outbox contradicts the sentinel: nothing in it is trusted.
			return nil, time.Time{}, nil
		case rec.Custody == nil || !attested(rec):
			continue
		}
		out = append(out, rec)
	}
	return out, h.At, nil
}

// keepFrom is the oldest generation this custodian keeps what opens its
// share of, by the sentinel's records and its clock: the policy's
// retain_generations newest, and everything since the newest generation
// older than the policy's quarantine at the sentinel's last word — the
// oldest a failover could choose.
func (k *Keeper) keepFrom(trusted []sentinel.SealRecord, at time.Time) uint64 {
	if len(trusted) == 0 {
		return 0
	}
	p := k.cfg.Policy
	from := trusted[0].Generation
	if n := len(trusted) - p.Custody.Retain(); n > 0 {
		from = trusted[n].Generation
	}
	cutoff := at.Add(-time.Duration(p.QuarantineSeconds) * time.Second)
	choosable := trusted[0].Generation
	for _, rec := range trusted {
		if !rec.SealedAt.After(cutoff) {
			choosable = rec.Generation
		}
	}
	return min(from, choosable)
}

// errNotYet says that a generation's shares have not reached this
// custodian's copy of the outbox: nothing to take yet, and no fault.
var errNotYet = errors.New("the shares have not reached this custodian's copy of the outbox")

// take opens this custodian's share of a generation and holds it to the
// record: dealt to the policy's custodians, in an envelope a key of this
// custodian's opens, and valid against the record's commitments. It
// returns the tag of the key the share was dealt to.
func (k *Keeper) take(rec sentinel.SealRecord) (string, error) {
	doc, err := sentinel.CheckShares(k.cfg.Outbox, rec)
	if errors.Is(err, fs.ErrNotExist) {
		return "", errNotYet
	}
	if err != nil {
		return "", err
	}
	if err := k.cfg.Policy.custodyMatches(rec.Custody, doc, k.sid, k.cfg.Verifiers); err != nil {
		return "", fmt.Errorf("generation %d: %w", rec.Generation, err)
	}
	// The share is opened and checked, and not kept: what this custodian
	// holds is the key that opens its envelope.
	if _, err := openShare(k.cfg.Keys, doc, k.me.Index); err != nil {
		return "", err
	}
	return doc.Shares[k.me.Index-1].Custodian, nil
}

// openShare opens the share of the custodian with that index with the
// key of the store its envelope was dealt to.
func openShare(keys *sharekeys.Store, doc escrow.Shares, index uint32) (keyshare.Share, error) {
	tag := doc.Shares[index-1].Custodian
	priv, err := keys.Private(tag)
	switch {
	case errors.Is(err, sharekeys.ErrDestroyed):
		return keyshare.Share{}, fmt.Errorf("share %d of %s is dealt to a key this custodian has destroyed: %w", index, doc.KeyID, err)
	case errors.Is(err, sharekeys.ErrNotHeld):
		return keyshare.Share{}, fmt.Errorf("share %d of %s is dealt to the key %s, which this custodian has no record of: not a key of its own, or one it destroyed long ago", index, doc.KeyID, tag)
	case err != nil:
		return keyshare.Share{}, err
	}
	defer priv.Clear()
	return doc.Open(priv)
}

// outlived returns the destructions due: every key of this custodian's
// that the sentinel has moved on from — a later generation is dealt to a
// later key — and whose shares the policy no longer has it keep, by the
// sentinel's records (from) and by this custodian's own clock: the
// generation that followed the key's last was first recorded here at
// least the policy's quarantine ago. The second is what a primary in the
// attacker's hands cannot move: it can seal many generations at once and
// date them as it likes, and it cannot make this custodian have seen
// them earlier than it did.
func (k *Keeper) outlived(trusted []sentinel.SealRecord, from uint64, now time.Time) []entry {
	p := k.cfg.Policy
	quarantine := time.Duration(p.QuarantineSeconds) * time.Second
	keys := k.cfg.Keys.Keys()
	seq := map[string]uint64{}
	for _, key := range keys {
		seq[key.Tag] = key.Seq
	}
	mine := func(rec sentinel.SealRecord) (uint64, bool) {
		s, ok := seq[rec.Custody.Custodians[k.me.Index-1].EscrowKey]
		return s, ok
	}
	var entries []entry
	for i, key := range keys {
		if !key.Held() || i == len(keys)-1 {
			continue // destroyed already, or the key this custodian's word offers
		}
		// The generations dealt to this key: none, for a key the sentinel
		// never dealt to — written as an empty list, not as nothing.
		var (
			generations = []uint64{}
			keyIDs      = []ids.KeyID{}
			after       *sentinel.SealRecord // the first generation dealt to a later key
		)
		for j := range trusted {
			rec := trusted[j]
			s, ok := mine(rec)
			switch {
			case ok && s == key.Seq:
				generations, keyIDs = append(generations, rec.Generation), append(keyIDs, ids.KeyID(rec.KeyID))
				after = nil // a later dealing to this key: what followed before does not count
			case ok && s > key.Seq && after == nil:
				after = &trusted[j]
			}
		}
		if after == nil || (len(generations) > 0 && generations[len(generations)-1] >= from) {
			continue
		}
		if first, ok := k.seen[after.KeyID]; !ok || now.Sub(first) < quarantine {
			continue
		}
		tag := key.Tag
		reason := fmt.Sprintf("the policy has this custodian keep its shares of %d generations, and the sentinel deals to a later key of its since generation %d", p.Custody.Retain(), after.Generation)
		e := entry{
			kind: audit_event.KindKeyShareDestroyed,
			payload: shareDestroyedPayload{PolicySerial: p.Serial, Sentinel: k.sid, Index: k.me.Index, EscrowKey: tag,
				Generations: generations, KeyIDs: keyIDs, Reason: reason, DestroyedAt: now},
			then: func() error {
				k.destroyed[tag] = true
				if err := k.cfg.Keys.Destroy(tag, now); err != nil {
					return err
				}
				for _, id := range keyIDs {
					delete(k.held, string(id))
				}
				k.log.Info("this custodian destroyed a key", slog.String("escrow_key", tag), slog.Any("generations", generations))
				return nil
			},
		}
		if k.destroyed[tag] {
			// On the log already: a destruction the last run recorded and
			// did not finish.
			e.kind, e.payload = "", nil
		}
		entries = append(entries, e)
	}
	return entries
}

// say gives the sentinel the custodian's word again when what it says has
// changed: the shares it holds, the faults on what it is to keep, and the
// key of its next share — the newest key of its store, a new one once the
// sentinel has dealt to that.
func (k *Keeper) say(trusted []sentinel.SealRecord, from uint64, now time.Time) error {
	keys := k.cfg.Keys.Keys()
	next := keys[len(keys)-1]
	used := next.Seq == 0
	for _, rec := range trusted {
		used = used || rec.Custody.Custodians[k.me.Index-1].EscrowKey == next.Tag
	}
	if used {
		var err error
		if next, err = k.cfg.Keys.Make(k.cfg.Keys.Standing().Public.Suite()); err != nil {
			return err
		}
	}
	pemBytes, err := escrow.PublicPEM(next.Public)
	w := sentinel.Word{
		PolicySerial: k.cfg.Policy.Serial, PolicySHA256: hex.EncodeToString(k.cfg.Policy.Digest()), Sentinel: k.sid,
		Custodian: k.me.SigningKeyID, SigningKey: sentinel.SigningKeyDigest(k.cfg.SigningKey), Index: k.me.Index,
		NextKeyPEM: string(pemBytes),
	}
	for _, rec := range trusted {
		if h, ok := k.held[rec.KeyID]; ok {
			// What it holds is what it can open still: the store has the last
			// word on that.
			if key, ok := k.cfg.Keys.Lookup(h.tag); ok && key.Held() {
				w.Held = append(w.Held, sentinel.HeldShare{Generation: rec.Generation, KeyID: rec.KeyID, Sharing: h.sharing})
			}
		} else if reason, ok := k.faulted[rec.KeyID]; ok && rec.Generation >= from {
			w.Faults = append(w.Faults, sentinel.ShareFault{Generation: rec.Generation, KeyID: rec.KeyID, Reason: reason})
		}
	}
	w.Held = w.Held[max(0, len(w.Held)-sentinel.MaxWordHeld):]
	w.Faults = w.Faults[max(0, len(w.Faults)-sentinel.MaxWordFaults):]
	// What the word says, without its number and its time: said again
	// only when that has changed.
	var content []byte
	if err == nil {
		content, err = json.Marshal(w)
	}
	k.mu.Lock()
	same := err == nil && bytes.Equal(content, k.content)
	k.mu.Unlock()
	if same {
		return nil
	}
	if err == nil {
		w.Seq, err = k.cfg.Keys.NextWordSeq()
	}
	w.At = now
	if err == nil {
		w, err = sentinel.AttestWord(w, k.cfg.Chip, k.cfg.ChipKind)
	}
	if err == nil {
		w, err = sentinel.SignWord(w, k.cfg.SigningKey, k.cfg.Sign)
	}
	var raw []byte
	if err == nil {
		raw, err = sentinel.EncodeWord(w)
	}
	if err != nil {
		return fmt.Errorf("failover: custodian %d's word: %w", k.me.Index, err)
	}
	k.mu.Lock()
	k.word, k.content = raw, content
	k.mu.Unlock()
	k.log.Info("this custodian's word", slog.Uint64("seq", w.Seq), slog.Int("held", len(w.Held)), slog.Int("faults", len(w.Faults)), slog.String("next_key", next.Tag))
	return nil
}

// bounded cuts a reason to what a word may carry.
func bounded(reason string) string {
	if len(reason) > sentinel.MaxWordFaultReason {
		return reason[:sentinel.MaxWordFaultReason]
	}
	return reason
}
