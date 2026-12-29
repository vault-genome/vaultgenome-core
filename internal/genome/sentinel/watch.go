// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Source is the state a sentinel keeps sealed.
type Source interface {
	Kind() string
	Ref() string
	// Fingerprint is cheap and changes whenever the content may have
	// changed; the sentinel reads it every tick.
	Fingerprint() (string, error)
	// Capture streams the payload (see bundle.Capture).
	Capture() bundle.Capture
}

// Config configures a sentinel.
type Config struct {
	Source Source
	// Outbox is the directory everything is written to.
	Outbox string
	// Escrow is the release authority's escrow public key, under its KEM
	// suite (ADR 0029): every genome's key is encapsulated to it and
	// nothing else keeps it. Either Escrow or Custody is set.
	Escrow escrow.PublicKey
	// Custody, in Escrow's place, names the custodians of the keys as the
	// operator's policy names them (ADR 0042): every genome's key is
	// split into shares, one encapsulated to a key of each custodian's —
	// the key its newest word offers, or its escrow key in the policy
	// while the sentinel holds no word of it — and nothing keeps the key.
	Custody *CustodyConfig
	// Rand is the source of a sharing's randomness; crypto/rand when nil.
	Rand io.Reader
	// Key signs every record.
	Key *crypto.SigningKey
	// Attestor, when set, is the primary's TEE: every record also carries
	// its report, bound to the record's content, and AttestorKind names
	// it (ADR 0017). A policy that pins the primary's measurement accepts
	// nothing without one.
	Attestor     tee.Producer
	AttestorKind tee.Provider
	// Parent, for an empty outbox, is the genome this state was restored
	// from: the first generation sealed here follows it.
	Parent *bundle.Identity
	Wires  []Wire
	// Arming, for an outbox the sentinel has not run in, is the signed
	// arming record it stands on there in place of arming its tripwires on
	// what it finds: a fleet server's sentinel is armed once, before the
	// policy names its arming, and stands on that one record in the outbox
	// of every turn of the ring (ADR 0044, decision 1). The tripwires are
	// held to it as a start holds them to the record it finds; an outbox
	// that holds an arming record is held to this one: on another the
	// start does not go on — the policy names this one, and a sentinel on
	// another reports what the custodians do not count.
	Arming []byte
	// Interval is the time between ticks; Settle is how long the state must
	// stay unchanged before it is sealed, so a file being written is never
	// sealed half-way.
	Interval time.Duration
	Settle   time.Duration
	Clock    func() time.Time
	Log      *slog.Logger
}

// Outcome is how a sentinel's run ended.
type Outcome string

const (
	OutcomeStopped     Outcome = "stopped"
	OutcomeCompromised Outcome = "compromised"
)

// Result describes a finished run.
type Result struct {
	Outcome     Outcome
	Generations int // sealed during this run
	Last        *Link
	Compromise  *Compromise
}

// Sentinel keeps one state sealed and watches its wires.
type Sentinel struct {
	cfg Config
	id  string
	log *slog.Logger

	started time.Time
	seq     uint64
	last    *SealRecord
	parent  *bundle.Identity
	// restored is, for a sentinel that goes on after a failover
	// (CustodyConfig.Continues), the generation its chain goes on from: the
	// words it takes name it.
	restored  *RestoredGeneration
	sealedFP  string // fingerprint of the state last sealed (or found already sealed)
	seenFP    string // fingerprint seen at the last tick
	seenSince time.Time
	sealed    int
	// arming is the digest of the arming record the sentinel stands on.
	arming string
	// custody is what the sentinel knows of its custodians; nil when the
	// keys go to one release authority.
	custody *custodyState
	// continues: that the sentinel was started in an outbox that holds
	// generations of its own — it continues a chain —, and saidAsking: that
	// it has said that it asks its custodians before it seals (awaitsAsking).
	continues  bool
	saidAsking bool
	// saidAwaiting: that the first generation waits for the custodians'
	// words has been said.
	saidAwaiting bool
	// stopped is why the sentinel writes nothing more in its outbox: a
	// file it did not write stands where its next record goes (stood). It
	// is said once, and the run ends on it.
	stopped error
	// beat is when the last heartbeat was written, in Unix nanoseconds by
	// the sentinel's clock; zero before the first (LastHeartbeat).
	beat atomic.Int64
	// went is that the outbox holds a generation the sentinel sealed: it
	// has gone on in its turn (Went).
	went atomic.Bool
	// ring is what the sentinel of a fleet's ring keeps of the operator's
	// stop, of its lease and of its custodians' turns; nil for a sentinel of
	// a policy that names no fleet. halt is why it is halted now (Halted),
	// nil while it goes on; haltSealed, that the state of the halt is
	// sealed, or needs no seal.
	ring       *ringState
	halt       atomic.Pointer[Halt]
	haltSealed bool
	// haltUnder is the serial of the operator's stop list the last tick
	// found it halted under; 0 where it was halted for another reason.
	haltUnder uint64
}

// New checks cfg and reads the outbox: a sentinel resumes the chain it
// finds there, and refuses an outbox a compromise report closed or whose
// newest genome does not check out. Its tripwires it arms once: in an
// outbox it has not run in, on what it finds, and it puts that on record
// (the arming record); started again, it holds them to that record and
// not to what is there now, so that what was changed while it was down
// fires at its first tick (ADR 0043). It does not start in an outbox it
// has run in whose arming record is gone, or with other tripwires than
// those of the record.
//
// A start is held to the sentinel's own last word in the outbox — its
// newest heartbeat and its newest record, under its signature — and takes
// nothing that is gone since for the state (ADR 0043, decision 6): not a
// closed outbox whose report is gone, not a chain behind the generation
// the heartbeat names, not a lineage that shows an earlier set, not an
// arming the operator replaced, and not an outbox whose heartbeat is gone
// or another's.
func New(cfg Config) (*Sentinel, error) {
	switch {
	case cfg.Source == nil || cfg.Outbox == "" || cfg.Key == nil || !cfg.Key.Suite().Valid():
		return nil, errors.New("sentinel: source, outbox and sentinel key required")
	case cfg.Escrow.IsZero() == (cfg.Custody == nil):
		return nil, errors.New("sentinel: either the release authority's escrow key or the custodians of the keys, and not both")
	case cfg.Interval <= 0:
		return nil, errors.New("sentinel: interval must be positive")
	case cfg.Settle < 0:
		return nil, errors.New("sentinel: settle must not be negative")
	case (cfg.Attestor == nil) != (cfg.AttestorKind == ""):
		return nil, errors.New("sentinel: attestor and attestor kind go together")
	}
	if cfg.Custody != nil {
		if err := cfg.Custody.validate(); err != nil {
			return nil, err
		}
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	pub := cfg.Key.Public()
	s := &Sentinel{cfg: cfg, id: KeyID(pub), log: cfg.Log.With(slog.String("sentinel", KeyID(pub))), started: cfg.Clock().UTC()}
	if c := cfg.Custody; c != nil && c.Turn != nil {
		if err := CheckPace(cfg.Interval, c.AskEvery, c.Lease); err != nil {
			return nil, err
		}
		s.ring = &ringState{refused: map[string]bool{}, listed: make(chan struct{}, 1), beats: map[string]time.Time{}, moved: make([]RingPlace, len(c.Custodians))}
	}

	if err := os.MkdirAll(cfg.Outbox, 0o755); err != nil {
		return nil, err
	}
	if _, _, err := ReadCompromise(cfg.Outbox, pub); !errors.Is(err, ErrAbsent) {
		return nil, fmt.Errorf("sentinel: %s holds a compromise report (%v): this outbox is closed; start a new one once the incident is handled", cfg.Outbox, err)
	}
	chain, rejected, err := ReadChain(cfg.Outbox, pub)
	if err != nil {
		return nil, err
	}
	if len(rejected) > 0 {
		return nil, fmt.Errorf("sentinel: %s holds records that are not this sentinel's chain (%s: %s): refusing to add to it", cfg.Outbox, rejected[0].File, rejected[0].Reason)
	}
	if n := len(chain); n > 0 {
		last := chain[n-1]
		if c := cfg.Custody; c != nil {
			if err := c.heldToChain(cfg.Outbox, last.Turn()); err != nil {
				return nil, err
			}
		}
		// A chain may pass from one authority's escrow to custody and
		// back: the newest genome is held to what its own record says.
		var err error
		if last.Custody != nil {
			_, _, err = CheckGenomeShares(cfg.Outbox, last)
		} else {
			_, _, err = CheckGenome(cfg.Outbox, last)
		}
		if err != nil {
			return nil, fmt.Errorf("sentinel: the newest genome in %s does not check out: %w", cfg.Outbox, err)
		}
		s.setLast(&last)
		if cfg.Parent != nil {
			return nil, errors.New("sentinel: a parent is only for an empty outbox; this one continues its own chain")
		}
	}
	s.parent = cfg.Parent
	if c := cfg.Custody; c != nil && c.Continues {
		// What its chain goes on from: the bundle it is given on an empty
		// outbox, or what its own first record names as its parent.
		switch {
		case s.parent != nil:
			s.restored = &RestoredGeneration{Generation: s.parent.Header.Generation, BundleSHA256: s.parent.SHA256}
		case len(chain) > 0 && chain[0].Generation > 0:
			s.restored = &RestoredGeneration{Generation: chain[0].Generation - 1, BundleSHA256: chain[0].ParentBundleSHA256}
		default:
			return nil, errors.New("sentinel: a sentinel that goes on after a failover goes on from a generation restored: on an empty outbox it is given the bundle (Parent), and its own first record names it")
		}
	}
	// The sentinel's last heartbeat in this outbox, under its own key: its
	// number, which rises across restarts, the words and the lineage it
	// names, and what the sentinel said of its outbox last. A start is held
	// to it. An outbox that holds generations of the sentinel holds its
	// heartbeat — nothing is sealed before the first one (maybeSeal) —, so
	// one whose heartbeat is gone has lost the sentinel's last word, and
	// one whose heartbeat is another's is not this sentinel's to write in.
	var was *Heartbeat
	switch h, _, err := ReadHeartbeat(cfg.Outbox, pub); {
	case err == nil:
		s.seq, was = h.Seq, &h
	case !errors.Is(err, ErrAbsent):
		return nil, fmt.Errorf("sentinel: %s holds a heartbeat that is not this sentinel's (%w): it does not start where it cannot read its own last word, and writes no heartbeat over another's", cfg.Outbox, err)
	case len(chain) > 0:
		return nil, fmt.Errorf("sentinel: %s holds generations of this sentinel and no heartbeat of its own: what it said there last is gone, and nobody counts a heartbeat whose number starts over. Look at what changed; what runs here next starts an outbox of its own", cfg.Outbox)
	}
	if was != nil {
		if c := cfg.Custody; c != nil {
			if err := c.heldToChain(cfg.Outbox, was.Turn()); err != nil {
				return nil, err
			}
		}
		if err := heldToLast(cfg.Outbox, *was, chain); err != nil {
			return nil, err
		}
	}
	if c := cfg.Custody; c != nil && c.goesOn() && len(chain) == 0 {
		return nil, fmt.Errorf("sentinel: policy serial %d goes on with the ring in turn %d, and %s holds no generation this sentinel sealed in that turn: the ring is not here. Sign the policy with the turn the custodians say the ring is in, and its primary; where the ring never sealed a generation, sign one that begins it", c.PolicySerial, c.From, cfg.Outbox)
	}
	if cfg.Custody != nil {
		s.continues = len(chain) > 0
		if err := s.loadCustody(chain, was); err != nil {
			return nil, err
		}
	}
	if s.ring != nil {
		if err := s.loadStop(was); err != nil {
			return nil, err
		}
	}
	arming, err := cfg.armer().arm()
	if err != nil {
		return nil, err
	}
	// The arming is replaced by the operator's rearm alone, and the one a
	// rearm replaced is not stood on again: an arming that is neither the
	// one the last heartbeat names nor one that replaces it, and that is
	// older than that heartbeat, was put back.
	if was != nil && was.Arming != "" && arming.Digest() != was.Arming && arming.Replaces != was.Arming && arming.ArmedAt.Before(was.At) {
		return nil, fmt.Errorf("sentinel: the arming record in %s (armed %s) is older than its last heartbeat, which names another (%.12s, at %s): an arming the operator replaced is not stood on again. Look at what changed; then `acpctl sentinel rearm`, and a policy that names the new arming",
			cfg.Outbox, arming.ArmedAt.Format(time.RFC3339), was.Arming, was.At.Format(time.RFC3339))
	}
	s.arming = arming.Digest()
	return s, nil
}

// heldToLast holds an outbox to the last heartbeat its sentinel wrote
// there, under its own signature: a file that is gone from the outbox
// since is not taken for the state. A heartbeat that says a tripwire fired
// closes the outbox as the compromise report does. And the generation the
// heartbeat names is in the outbox, as the record it names: with the newest
// records gone the sentinel would seal the next state under a number it has
// used — a second record of that generation under its signature. A chain
// that is ahead of the heartbeat is no loss: the sentinel stopped between a
// seal and the heartbeat that names it.
func heldToLast(outbox string, was Heartbeat, chain []SealRecord) error {
	if was.Status == StatusCompromised {
		return fmt.Errorf("sentinel: %s holds no compromise report, and its last heartbeat says that a tripwire fired: this outbox is closed; start a new one once the incident is handled", outbox)
	}
	if was.Last == nil {
		return nil
	}
	named := was.Last.Generation
	again := "records were taken out of it, and the sentinel does not seal a generation a second time. Look at what changed; what runs here next starts an outbox of its own"
	if len(chain) == 0 {
		return fmt.Errorf("sentinel: its last heartbeat names generation %d, and %s holds no generation: %s", named, outbox, again)
	}
	if newest := chain[len(chain)-1].Generation; newest < named {
		return fmt.Errorf("sentinel: its last heartbeat names generation %d, and %s holds generations up to %d: %s", named, outbox, newest, again)
	}
	for _, rec := range chain {
		if rec.Generation == named && (rec.BundleSHA256 != was.Last.BundleSHA256 || !rec.SealedAt.Equal(was.Last.SealedAt)) {
			return fmt.Errorf("sentinel: its last heartbeat names generation %d as the bundle %.12s, and the record of that generation in %s names %.12s: the sentinel does not seal a generation a second time, and does not go on from another record than its own", named, was.Last.BundleSHA256, outbox, rec.BundleSHA256)
		}
	}
	return nil
}

// LastHeartbeat is when, by its own clock, the sentinel last wrote a
// heartbeat, and false before its first. A heartbeat the chip will not
// vouch for is not written (heartbeat): this is the sentinel as its
// custodians hear it. The ring's hand holds a sentinel it has not heard
// from for longer than the policy's heartbeat timeout as one that cannot
// be heard, and stops the model (ADR 0045, decision 1).
func (s *Sentinel) LastHeartbeat() (time.Time, bool) {
	n := s.beat.Load()
	if n == 0 {
		return time.Time{}, false
	}
	return time.Unix(0, n).UTC(), true
}

// Arming is the digest of the arming record the sentinel stands on: what
// the operator's policy names for its heartbeats to count.
func (s *Sentinel) Arming() string { return s.arming }

// Went is the turn of the ring the sentinel went on in, and the words of
// as many of its custodians as give a key back that it holds there, as the
// custodians said them, in the order of their places in the set: what a
// fleet server shows when it says it is the primary of that turn (ADR 0044,
// decision 3). A sentinel goes on with the first generation it seals in
// its turn — under a policy that names a fleet, once it holds the words of
// as many custodians as give a key back (CustodyConfig.WordsBeforeFirstSeal)
// —, and one started again in the outbox of a turn it sealed in has gone on
// there. ok is false before that, and for a sentinel of a policy that
// names no fleet. The words are fewer when it holds fewer, and a statement
// then says nothing. They are copies, the caller's to keep.
func (s *Sentinel) Went() (turn uint64, words [][]byte, ok bool) {
	c := s.cfg.Custody
	if c == nil || c.Turn == nil || !s.went.Load() {
		return 0, nil, false
	}
	st := s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, w := range st.words {
		if w.ok && len(words) < c.Threshold {
			words = append(words, bytes.Clone(w.raw))
		}
	}
	return *c.Turn, words, true
}

// ID is the sentinel's key ID.
func (s *Sentinel) ID() string { return s.id }

// Run ticks until ctx ends (outcome stopped) or a wire fires (outcome
// compromised). It returns an error only when it cannot write to the
// outbox; a seal that fails is logged and tried again.
func (s *Sentinel) Run(ctx context.Context) (Result, error) {
	// One sentinel runs in an outbox at a time: two would write over each
	// other's records and heartbeats. One started while the one before it
	// is still writing its last heartbeat waits for it a while.
	release, err := lockOutbox(s.cfg.Outbox, outboxLockWait)
	if err != nil {
		return Result{}, err
	}
	defer release()
	s.log.Info("sentinel started", slog.String("outbox", s.cfg.Outbox), slog.Int("wires", len(s.cfg.Wires)), slog.String("arming", s.arming))
	if s.cfg.Custody != nil {
		// The custodians are asked beside the ticks, so that one that is
		// slow to answer delays no seal and no heartbeat; and no longer
		// than the run, so that nothing is written once it has ended.
		actx, stop := context.WithCancel(ctx)
		asked := make(chan struct{})
		go func() { defer close(asked); s.askLoop(actx) }()
		defer func() { stop(); <-asked }()
	}
	var listed chan struct{} // none, where there is no ring to stop
	if s.ring != nil {
		listed = s.ring.listed
	}
	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()
	for {
		if res, done, err := s.tick(); err != nil || done {
			return res, err
		}
		select {
		case <-listed:
		case <-ctx.Done():
			err := s.heartbeat(StatusStopped)
			s.log.Info("sentinel stopped", slog.Int("sealed", s.sealed))
			return Result{Outcome: OutcomeStopped, Generations: s.sealed, Last: s.lastLink()}, err
		case <-ticker.C:
		}
	}
}

func (s *Sentinel) now() time.Time { return s.cfg.Clock().UTC() }

// tick checks the wires first — nothing is sealed on a machine whose wires
// fired, halted or not — then, for the sentinel of a fleet's ring, whether
// the ring moved on (the run ends), whether it halts, and whether its
// custodians hear it; then seals the state if it settled into something
// new or into what the turn begins with (maybeSeal), then writes a
// heartbeat.
func (s *Sentinel) tick() (Result, bool, error) {
	var trips []Trip
	for _, w := range s.cfg.Wires {
		if t := w.Check(); t != nil {
			trips = append(trips, *t)
		}
	}
	if len(trips) > 0 {
		c, err := s.compromised(trips)
		return Result{Outcome: OutcomeCompromised, Generations: s.sealed, Last: s.lastLink(), Compromise: &c}, true, err
	}
	if s.ring != nil {
		res, done, halted, sealing, err := s.ringTick()
		switch {
		case done || err != nil:
			return res, done, err
		case halted:
			return s.heartbeatUnlessStopped(StatusStopped, s.halt.Load())
		case !sealing:
			// Not heard in this run yet: nothing is sealed (ADR 0045,
			// decision 5). The state is watched all the same, so that what
			// settled before the custodians hear the sentinel — what was
			// restored, before the model runs — is sealed as soon as they do.
			_, _ = s.settled()
			return s.heartbeatUnlessStopped(StatusWatching, nil)
		}
	}
	s.maybeSeal()
	s.maybeReseal()
	s.maybeResealForTheSet()
	return s.heartbeatUnlessStopped(StatusWatching, nil)
}

// heartbeatUnlessStopped writes a heartbeat that says status, and halt
// (heartbeatOf), unless the sentinel writes nothing more in its outbox: no
// heartbeat after that, and to whoever counts them the sentinel is silent
// from its last word, as one that does not start is.
func (s *Sentinel) heartbeatUnlessStopped(status string, halt *Halt) (Result, bool, error) {
	if s.stopped != nil {
		return Result{}, false, s.stopped
	}
	return Result{}, false, s.heartbeatOf(status, halt)
}

func (s *Sentinel) maybeSeal() {
	fp, ready := s.settled()
	if !ready {
		return
	}
	if s.seq == 0 {
		// No heartbeat of this sentinel is in its outbox yet; the first is
		// written at the end of this tick. Nothing is sealed before it: an
		// outbox that holds a generation holds a heartbeat, which is what
		// a start is held to (New).
		return
	}
	if s.awaitsWords() || s.awaitsAsking() || s.awaitsRest() {
		return
	}
	// The sentinel of a turn of the ring begins the turn with what was
	// restored, whether or not the model has changed it since: the first
	// generation of the turn is what everybody else knows the move by, and
	// its key is the turn's own, dealt to the custodians in force (ADR 0044,
	// decision 2). Waited for, a model that only answers would never give it,
	// and its server would close at the end of the decision what runs there.
	s.sealAt(fp, s.ring != nil && s.last == nil)
}

// settled reads the state and says whether it has settled — unchanged for
// Settle — into something the sentinel has not sealed.
func (s *Sentinel) settled() (string, bool) {
	now := s.now()
	fp, err := s.cfg.Source.Fingerprint()
	if err != nil {
		s.log.Warn("state unreadable; not sealing", slog.String("err", err.Error()))
		return "", false
	}
	if fp != s.seenFP {
		s.seenFP, s.seenSince = fp, now
	}
	return fp, fp != s.sealedFP && now.Sub(s.seenSince) >= s.cfg.Settle
}

// sealAt seals the state the fingerprint fp names, and says whether it
// did; anew as in seal. A seal that fails is tried again once the state
// settles again: most often the state changed while it was read.
func (s *Sentinel) sealAt(fp string, anew bool) bool {
	if err := s.seal(fp, anew); err != nil {
		s.seenSince = s.now()
		s.log.Warn("seal failed; will try again", slog.String("err", err.Error()))
		return false
	}
	return true
}

// sealOnce is the seal of a halt (ADR 0045, decision 3): the state as it is
// once it has settled — the model stopped —, if it is not what was last
// sealed. It says whether that is done: sealed, the state the one sealed,
// or no model ran here — the first generation waits for the custodians'
// words, and so does the model —; false while the state settles, which it
// does from the halt: what was quiet before it says nothing of what the
// model writes as it stops; and false while a custodian whose word is
// missing is waited for before the first generation (awaitsRest). A halt
// begins no turn: what was restored and is as it was is not sealed, the
// generation it was restored from holds it.
func (s *Sentinel) sealOnce() bool {
	fp, _ := s.settled()
	switch {
	case fp == "" || s.now().Sub(s.seenSince) < s.cfg.Settle:
		// Settling since the halt (halting): the model is stopping, and
		// what it writes as it stops is the halt's state.
		return false
	case fp == s.sealedFP:
		return true
	case s.seq == 0 || s.awaitsAsking():
		return false
	case s.awaitsWords():
		return true
	case s.awaitsRest():
		return false
	}
	return s.sealAt(fp, false)
}

// seal describes the state and, if it is not what was last sealed, seals
// it as the next generation: bundle, then the key's escrow envelope or,
// under custody, its shares, then — the commit point — the signed record.
// With anew, the state is sealed though it is what was last sealed, or what
// was restored: a generation of the same content under a new key
// (maybeReseal, maybeSeal).
func (s *Sentinel) seal(fp string, anew bool) error {
	src := s.cfg.Source
	h, err := bundle.Describe(src.Kind(), src.Ref(), src.Capture())
	if err != nil {
		return err
	}
	if !anew && s.last != nil && s.last.PayloadSHA256 == h.PayloadSHA256 {
		s.sealedFP = fp // the same content as the newest genome
		return nil
	}
	if !anew && s.last == nil && s.parent != nil && s.parent.Header.PayloadSHA256 == h.PayloadSHA256 {
		// The state as it was restored: the parent holds it. The sentinel of
		// a turn of the ring that halted seals it once it goes on (maybeSeal).
		if s.ring == nil {
			s.sealedFP = fp
		}
		return nil
	}
	switch {
	case s.last != nil:
		h.Generation = s.last.Generation + 1
		h.ParentBundleSHA256 = s.last.BundleSHA256
		h.ParentPayloadSHA256 = strings.TrimPrefix(s.last.PayloadSHA256, "sha256:")
		h.ParentGeneration = s.last.Generation
	case s.parent != nil:
		h.Generation = s.parent.Header.Generation + 1
		h.ParentBundleSHA256 = s.parent.SHA256
		h.ParentPayloadSHA256 = strings.TrimPrefix(s.parent.Header.PayloadSHA256, "sha256:")
		h.ParentGeneration = s.parent.Header.Generation
	}
	gen := h.Generation
	if done, err := s.stood(gen); err != nil || done {
		return err
	}
	h.SealedAt = s.now()
	staged := filepath.Join(s.cfg.Outbox, "."+BundleName(gen)+".partial")
	out, err := bundle.SealFile(staged, h, src.Capture())
	if err != nil {
		return err
	}
	rec := SealRecord{
		Sentinel:           s.id,
		Generation:         gen,
		Bundle:             BundleName(gen),
		BundleSHA256:       out.SHA256,
		BundleBytes:        out.Size,
		KeyID:              out.Header.KeyID,
		PayloadSHA256:      out.Header.PayloadSHA256,
		ParentBundleSHA256: out.Header.ParentBundleSHA256,
		SealedAt:           out.Header.SealedAt,
	}
	// keyFile is where the key went: the escrow envelope, or the shares.
	var keyFile string
	var keyRaw []byte
	if c := s.cfg.Custody; c != nil {
		var doc escrow.Shares
		to, machines, by := s.recipients()
		doc, err = escrow.SealSharesTo(out.DEK, out.Header.KeyID, c.Threshold, to, s.cfg.Rand)
		if err == nil {
			keyRaw, err = doc.Marshal()
		}
		keyFile = SharesName(gen)
		if err == nil {
			// The file as it is written, which the record names by its digest.
			keyRaw = append(keyRaw, '\n')
			rec.Custody = CustodyOf(doc, keyFile, keyRaw, by, machines, c.PolicySerial, c.PolicySHA256, c.Turn)
		}
	} else {
		var env escrow.Envelope
		env, err = escrow.Seal(out.DEK, out.Header.KeyID, s.cfg.Escrow)
		if err == nil {
			keyRaw, err = env.Marshal()
		}
		keyRaw = append(keyRaw, '\n')
		keyFile = EscrowName(gen)
		rec.Escrow, rec.EscrowKey = keyFile, env.EscrowKey
	}
	clear(out.DEK)
	if err == nil {
		err = writeAtomic(s.cfg.Outbox, keyFile, keyRaw, false)
	}
	if err == nil {
		err = os.Rename(staged, filepath.Join(s.cfg.Outbox, BundleName(gen)))
	}
	if err != nil {
		_ = os.Remove(staged)
		return err
	}
	if s.cfg.Attestor != nil {
		// The chip's word over the record, before the key's: a seal the
		// chip will not vouch for is not committed.
		if rec, err = AttestRecord(rec, s.cfg.Attestor, s.cfg.AttestorKind); err != nil {
			_ = os.Remove(filepath.Join(s.cfg.Outbox, BundleName(gen)))
			_ = os.Remove(filepath.Join(s.cfg.Outbox, keyFile))
			return err
		}
	}
	rec, err = SignRecord(rec, s.cfg.Key)
	var raw []byte
	if err == nil {
		raw, err = encode(rec)
	}
	if err == nil {
		err = writeAtomic(s.cfg.Outbox, RecordName(gen), raw, true)
	}
	if err != nil {
		return err
	}
	s.setLast(&rec)
	s.parent, s.sealedFP = nil, fp
	s.sealed++
	if rec.Custody != nil {
		s.dealtUnder(rec)
	}
	s.log.Info("genome sealed",
		slog.Uint64("generation", gen),
		slog.String("key_id", rec.KeyID),
		slog.String("bundle_sha256", rec.BundleSHA256),
		slog.Int64("bundle_bytes", rec.BundleBytes),
		slog.String("payload_sha256", rec.PayloadSHA256))
	return nil
}

// stood looks at the name the record of generation gen is written under
// before anything of that generation is. Nothing there: the sentinel seals
// it. This sentinel's own record of that generation, after the one it goes
// on from, with its genome whole in the outbox: a seal of its own whose
// record stood though writing it said an error — the record renamed into
// place, the directory not synced —; it is the generation sealed, and
// nothing of it is written again: its bundle and its key's file are what
// the record names, and what whoever copies the outbox may have taken.
// Anything else there is no record of this sentinel's chain: it does not
// write over it, and does not add to an outbox that holds it, as it does
// not start in one (New). It stops (Sentinel.stopped), and the run ends.
func (s *Sentinel) stood(gen uint64) (bool, error) {
	name := RecordName(gen)
	raw, err := readRecord(s.cfg.Outbox, name)
	if errors.Is(err, ErrAbsent) {
		return false, nil
	}
	parent := ""
	switch {
	case s.last != nil:
		parent = s.last.BundleSHA256
	case s.parent != nil:
		parent = s.parent.SHA256
	}
	var rec SealRecord
	if err == nil {
		rec, err = ParseRecord(raw, s.cfg.Key.Public())
	}
	switch {
	case err != nil:
	case rec.Generation != gen:
		err = fmt.Errorf("it is the record of generation %d", rec.Generation)
	case rec.ParentBundleSHA256 != parent:
		err = errors.New("it does not follow the generation the sentinel goes on from")
	case rec.Custody != nil:
		_, _, err = CheckGenomeShares(s.cfg.Outbox, rec)
	default:
		_, _, err = CheckGenome(s.cfg.Outbox, rec)
	}
	if err != nil {
		s.stopped = fmt.Errorf("sentinel: %s stands in %s, where this sentinel writes the record of generation %d, and is not that record of its own (%v): it writes nothing over it and nothing more in this outbox. Look at what changed; what runs here next starts an outbox of its own", name, s.cfg.Outbox, gen, err)
		s.log.Error("the sentinel stops: a file it did not write stands where its next record goes", slog.String("file", name), slog.String("err", err.Error()))
		return true, s.stopped
	}
	s.setLast(&rec)
	s.parent = nil
	s.sealed++
	if rec.Custody != nil {
		s.dealtUnder(rec)
	}
	s.log.Warn("a seal whose record stood though its writing said an error is taken as sealed; nothing of it is written again",
		slog.Uint64("generation", gen), slog.String("bundle_sha256", rec.BundleSHA256))
	return true, nil
}

// setLast makes rec the newest generation of the sentinel's chain: from
// then on it has gone on in its outbox's turn (Went).
func (s *Sentinel) setLast(rec *SealRecord) {
	s.last = rec
	s.went.Store(true)
}

func (s *Sentinel) lastLink() *Link {
	if s.last == nil {
		return nil
	}
	l := s.last.Link()
	return &l
}

// heartbeat writes the next heartbeat. With an attestor, a heartbeat the
// chip will not vouch for is not written: the sequence does not move, the
// authority sees silence, and a primary whose chip stops answering times
// out like a dead one.
func (s *Sentinel) heartbeat(status string) error { return s.heartbeatOf(status, nil) }

// heartbeatOf is heartbeat for a sentinel of a fleet's ring, which says why
// it is stopped (ADR 0045): halt, while it halted by itself and runs on,
// and when it ends because the ring moved on. A sentinel whose process is
// stopped says it stopped and names no halt: that is the stop its
// custodians stand down for, and one its tripwires are armed again after
// (Heartbeat.Ended).
func (s *Sentinel) heartbeatOf(status string, halt *Halt) error {
	h := Heartbeat{
		Sentinel:  s.id,
		Seq:       s.seq + 1,
		At:        s.now(),
		StartedAt: s.started,
		Status:    status,
		Last:      s.lastLink(),
		Wires:     len(s.cfg.Wires),
		Arming:    s.arming,
	}
	if s.cfg.Custody != nil {
		h.Custody = s.holders()
	}
	if s.ring != nil {
		// A number drawn at random, which the sentinel has not used — none of
		// the lease's is drawn again, and the rest are as far apart as
		// HeartbeatNonceBytes of randomness make them: the words of its
		// custodians answer it (ADR 0045, decision 5). The serial of the stop
		// list it holds, and the halt it names (heartbeatOf).
		h.Nonce = make([]byte, HeartbeatNonceBytes)
		for {
			if _, err := rand.Read(h.Nonce); err != nil {
				return err
			}
			if !s.used(h.Nonce) {
				break
			}
		}
		h.StopSerial = s.stopNamed()
		if halt != nil && halt.Reason == HaltOperator {
			// The tick has sealed a state since it looked at the list, and a
			// later one may have come: that one is acted on by the next.
			h.StopSerial = s.haltUnder
		}
		h.Halt = halt
	}
	if s.cfg.Attestor != nil {
		var err error
		if h, err = AttestHeartbeat(h, s.cfg.Attestor, s.cfg.AttestorKind); err != nil {
			s.log.Warn("heartbeat not attested by the TEE; not written", slog.String("err", err.Error()))
			return nil
		}
	}
	h, err := SignHeartbeat(h, s.cfg.Key)
	var raw []byte
	if err == nil {
		raw, err = encode(h)
	}
	if err == nil {
		err = writeAtomic(s.cfg.Outbox, HeartbeatFile, raw, false)
	}
	if err == nil {
		s.seq = h.Seq
		s.beat.Store(h.At.UnixNano())
		if s.ring != nil {
			s.wrote(h.Nonce, h.At)
		}
	}
	return err
}

// compromised writes the compromise report, then a last heartbeat that
// says so. Sealing has already stopped: tick never reaches maybeSeal once
// a wire fires.
func (s *Sentinel) compromised(trips []Trip) (Compromise, error) {
	c := Compromise{
		Sentinel:   s.id,
		DetectedAt: s.now(),
		Tripped:    trips,
		Last:       s.lastLink(),
		Arming:     s.arming,
	}
	if cc := s.cfg.Custody; cc != nil {
		c.Ring = ringTurn(cc.PolicySerial, cc.PolicySHA256, cc.Turn)
	}
	if s.cfg.Attestor != nil {
		// The report is written even if the chip will not vouch for it:
		// a pinning authority ignores it and times out on the silence
		// that follows, which is the same failover, later.
		var err error
		if c, err = AttestCompromise(c, s.cfg.Attestor, s.cfg.AttestorKind); err != nil {
			s.log.Warn("compromise report not attested by the TEE; written unattested", slog.String("err", err.Error()))
			c.Attestation = nil
		}
	}
	c, err := SignCompromise(c, s.cfg.Key)
	var raw []byte
	if err == nil {
		raw, err = encode(c)
	}
	if err == nil {
		err = writeAtomic(s.cfg.Outbox, CompromiseFile, raw, false)
	}
	if err != nil {
		return c, err
	}
	for _, t := range trips {
		s.log.Error("tripwire fired", slog.String("wire", t.Wire), slog.String("target", t.Target), slog.String("got", t.Got))
	}
	// The compromise report is the artifact that matters and it is written.
	// The closing "compromised" heartbeat is a courtesy for a watcher that
	// reads heartbeats rather than the report; if it cannot be written, the
	// compromise still stands — do not turn a detected-and-reported
	// compromise into an error (which would read as "the sentinel failed").
	if err := s.heartbeat(StatusCompromised); err != nil {
		s.log.Warn("closing heartbeat after compromise not written", slog.String("err", err.Error()))
	}
	return c, nil
}
