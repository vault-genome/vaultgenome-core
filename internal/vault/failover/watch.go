// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// TriggerKind names a sign of failure.
type TriggerKind string

const (
	// TriggerCompromise: the sentinel reported that a tripwire fired.
	TriggerCompromise TriggerKind = "compromise-report"
	// TriggerHeartbeatTimeout: the sentinel's heartbeat stopped rising.
	TriggerHeartbeatTimeout TriggerKind = "heartbeat-timeout"
	// TriggerStoppedOverdue: the sentinel said it was stopped and did not
	// come back within the policy's grace.
	TriggerStoppedOverdue TriggerKind = "stopped-overdue"
)

// Trigger is a sign of failure the policy acts on.
type Trigger struct {
	Kind TriggerKind
	// At is when the primary failed, by the primary's own clock: when the
	// sentinel detected the compromise, or when it wrote its last
	// heartbeat. Genomes are chosen against it.
	At time.Time
	// ObservedAt is when the executor saw the trigger fire, by the release
	// authority's clock.
	ObservedAt time.Time
	// AliveObservedAt is when the executor last saw the heartbeat rise, by
	// the release authority's clock; zero if it never saw one.
	AliveObservedAt time.Time
	// Kept says that the heartbeat the trigger stands on is one the
	// authority counted before it was started again and took up from its
	// own record (Watcher.Keep): in this run it saw no heartbeat rise, and
	// AliveObservedAt is zero.
	Kept bool
	// Evidence is the signed record that fired it, as read.
	Evidence   []byte
	Compromise *sentinel.Compromise
	Heartbeat  *sentinel.Heartbeat
	// PrimaryMeasurement is what the record's TEE report attests, when
	// the policy pins the primary.
	PrimaryMeasurement tee.Measurement
	// Ignored lists the outbox records seen before the trigger that did not
	// count: unsigned, signed by another key, or put back out of order.
	Ignored []string
}

// reportedLast is the newest generation the primary said it sealed.
func (t Trigger) reportedLast() *sentinel.Link {
	if t.Compromise != nil {
		return t.Compromise.Last
	}
	if t.Heartbeat != nil {
		return t.Heartbeat.Last
	}
	return nil
}

// Watcher turns what the outbox of the sentinel in force holds into a
// trigger. It trusts only what verifies under that sentinel's key as the
// policy pins it (SentinelPin); everything else it notes, once, as
// ignored.
type Watcher struct {
	policy Policy
	outbox string
	// pin is the sentinel watched, and verifier what verifies its TEE's
	// reports when the policy pins that TEE.
	pin      SentinelPin
	verifier tee.Verifier
	now      func() time.Time
	// turn is, under a policy that names a fleet, the turn of the ring the
	// watch is of (ADR 0044, decision 2): a heartbeat and a compromise
	// report count only when they name it. before is what the sentinel may
	// still name in turn 0 of a policy: the turn it was in under the policy
	// before (CountsBefore). Both nil under a policy that names one standby,
	// where a word counts whatever it names.
	turn   *sentinel.RingTurn
	before *said

	hb    *sentinel.Heartbeat
	hbRaw []byte
	hbAt  tee.Measurement
	// aliveAt is when this watcher last saw the heartbeat rise: zero while
	// it has seen none, which is so too while the heartbeat it holds is
	// the one it took up from its record. quietFrom is the moment the
	// silence is counted from: the last rise, or the moment the heartbeat
	// kept was taken up.
	aliveAt   time.Time
	quietFrom time.Time
	stoppedAt time.Time // when the executor first saw the sentinel say its operator stopped it
	seen      map[string]bool
	// subject is the machine watched, as the states and notes name it:
	// the primary — or the standby, once it is the one that goes on.
	subject string

	// What Keep set up. kept is where the last heartbeat counted is kept,
	// empty when it is kept nowhere; keptSeq is the sequence number of the
	// heartbeat that stands there, once this watcher has read or written
	// one (keptOK); keptErr is why the heartbeat held now could not be
	// written there, when it could not.
	kept    string
	keptSeq uint64
	keptOK  bool
	keptErr error
	// unheld is the heartbeat read from kept that is not held to its chip
	// yet: the chip's maker had not answered, and unheldErr is what was
	// last heard. recalled says that the heartbeat held is the one taken
	// up from kept, and that no heartbeat has been seen to rise since.
	unheld    *keptHeartbeat
	unheldErr error
	recalled  bool
	log       *slog.Logger
	// heard is what the watch of a turn held at its last look (Heard).
	heard atomic.Pointer[Heard]
	// declined is the alarm Watch holds back (Declined); nil for none.
	declined *declinedAlarm

	// Ignored lists the records that were present but did not count.
	Ignored []string
	// State says what the watcher is waiting for.
	State string
}

// NewWatcher watches outbox under p. primary verifies the records' TEE
// reports when p pins the primary; it is ignored otherwise.
func NewWatcher(p Policy, outbox string, now func() time.Time, primary tee.Verifier) *Watcher {
	return newWatcher(p, p.primarySentinel(), "primary", outbox, now, primary)
}

// newWatcher watches the outbox of the sentinel pin names, under p's
// triggers; subject is the machine it runs on, as states and notes name it.
func newWatcher(p Policy, pin SentinelPin, subject, outbox string, now func() time.Time, verifier tee.Verifier) *Watcher {
	return &Watcher{policy: p, outbox: outbox, pin: pin, verifier: verifier, now: now, seen: map[string]bool{}, subject: subject,
		log: slog.New(slog.DiscardHandler)}
}

// NewRingWatcher watches, under a policy that names a fleet, the outbox of
// the primary of the turn the ring is in (ADR 0044, decision 2): the
// sentinel of that fleet server, as the policy pins it — its key, its
// measurements, and the chip or the provider the server is pinned to
// (Policy.FleetVerifiers), with the anchors of whoever watches. A heartbeat
// and a compromise report count only when they name this policy and this
// turn.
//
// A server may be the primary of more than one turn, under one sentinel
// key, and its sentinel numbers its heartbeats from the start in the
// outbox of each. Counted by its key alone, a heartbeat of a turn before
// would stand in the way of every one of this turn until their numbers
// passed it — the watch would read silence, and move a genome from a server
// that is at work —, and a word of a turn before that says the sentinel was
// stopped by its operator would stand the watch down while the primary is
// lost. So what the sentinel said in another turn is no word of this one:
// it is noted, once, and the watch goes on from what it holds.
func NewRingWatcher(p Policy, ring Ring, outbox string, now func() time.Time, anchor func(kind tee.Provider) *tee.VerifierSpec) (*Watcher, error) {
	if !p.NamesFleet() {
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: its primary is watched by NewWatcher", p.Serial)
	}
	pin, err := p.sentinelOf(ring.Primary)
	if err != nil {
		return nil, err
	}
	// The sentinel's reports are held to the server as the policy pins it:
	// its sentinel's measurements, on its own chip (Policy.FleetVerifiers).
	_, verifier, err := p.FleetVerifiers(ring.Primary, anchor)
	if err != nil {
		return nil, err
	}
	w := newWatcher(p, pin, "primary", outbox, now, verifier)
	w.turn = &sentinel.RingTurn{PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()), Turn: ring.Turn}
	return w, nil
}

// CountsBefore has a watch of turn 0 also count what the sentinel says under
// the operator's policy before this one: of that serial and digest, and in
// that turn of its ring — nil when the policy before named no fleet, and
// its sentinel names no turn. Under the operator's next policy the ring
// begins again at turn 0 where the sentinel is, and the custodians are
// given the policy one after another, as the sentinel is: until the
// sentinel is started under it, it speaks under the policy before, in the
// turn it was in. A custodian knows that turn from its own log, and counts
// that one: no other word of an earlier policy is a word of this watch.
func (w *Watcher) CountsBefore(serial uint64, digest []byte, turn *uint64) error {
	switch {
	case w.turn == nil:
		return errors.New("failover: a watch under a policy that names one standby counts a sentinel's word whatever policy it names")
	case w.turn.Turn != 0:
		return fmt.Errorf("failover: a sentinel speaks under the policy before only until it is started under this one, in turn 0; this watch is of turn %d", w.turn.Turn)
	case serial == 0 || serial >= w.turn.PolicySerial || len(digest) != sha256.Size:
		return fmt.Errorf("failover: the policy before policy serial %d is named by a lower serial and its digest", w.turn.PolicySerial)
	}
	b := said{named: true, serial: serial, digest: hex.EncodeToString(digest)}
	if turn != nil {
		t := *turn
		b.turn = &t
	}
	w.before = &b
	return nil
}

// said is what a word of the sentinel's — a heartbeat, a compromise report
// — names itself under: the operator's policy, by serial and digest, and
// the turn of its ring. named is false for a word that names no policy.
type said struct {
	named  bool
	serial uint64
	digest string
	turn   *uint64
}

// saidBy is what a heartbeat names itself under: the policy its custodians
// are under, and its turn.
func saidBy(h sentinel.Heartbeat) said {
	if h.Custody == nil {
		return said{}
	}
	return said{named: true, serial: h.Custody.PolicySerial, digest: h.Custody.PolicySHA256, turn: h.Custody.Turn}
}

// saidIn is what a compromise report names itself under.
func saidIn(c sentinel.Compromise) said {
	if c.Ring == nil {
		return said{}
	}
	turn := c.Ring.Turn
	return said{named: true, serial: c.Ring.PolicySerial, digest: c.Ring.PolicySHA256, turn: &turn}
}

func (s said) String() string {
	of := "no turn"
	if s.turn != nil {
		of = fmt.Sprintf("turn %d", *s.turn)
	}
	if !s.named {
		return of + ", under no policy it names"
	}
	digest := s.digest
	if len(digest) > 12 {
		digest = digest[:12] + "…"
	}
	return fmt.Sprintf("%s under policy serial %d (%s)", of, s.serial, digest)
}

// is reports whether a word names itself under that policy and that turn.
func (s said) is(serial uint64, digest string, turn uint64) bool {
	return s.named && s.turn != nil && s.serial == serial && s.digest == digest && *s.turn == turn
}

// ofTheTurn says whether a word of the sentinel's counts by what it names
// itself under: under a policy that names a fleet, this policy and the
// turn the watch is of — or, in turn 0, what the sentinel named under the
// policy before (CountsBefore). Under a policy that names one standby
// every word counts, as it always did.
func (w *Watcher) ofTheTurn(s said) error {
	if w.turn == nil {
		return nil
	}
	if s.is(w.turn.PolicySerial, w.turn.PolicySHA256, w.turn.Turn) {
		return nil
	}
	if b := w.before; b != nil {
		switch {
		case b.turn != nil && s.is(b.serial, b.digest, *b.turn):
			return nil
		case b.turn == nil && s.turn == nil && (!s.named || (s.serial == b.serial && s.digest == b.digest)):
			// The policy before named no fleet: its sentinel names no turn,
			// and its report of a compromise names no policy.
			return nil
		}
	}
	return fmt.Errorf("it is of %s; this watch is of turn %d under policy serial %d", s, w.turn.Turn, w.turn.PolicySerial)
}

// keptHeartbeat is a heartbeat as it was read from where a watcher keeps
// the last one it counted.
type keptHeartbeat struct {
	h   sentinel.Heartbeat
	raw []byte
}

// keptRecord names, in a note, the heartbeat a watcher read from its own
// record, as the outbox's files are named there.
const keptRecord = "this authority's record of the last heartbeat it counted"

// Keep has the watcher keep the last heartbeat it counts under dir, and
// take the watch up from the one kept there (ADR 0012, as step 9g of ADR
// 0042 amends it). dir is the authority's own, beside its audit log; the
// heartbeat is kept there as the sentinel signed it, in a directory named
// after the sentinel's key, and is no secret.
//
// A release authority decides by silence: the sentinel has said nothing
// new for longer than the policy allows. It counts the silence from the
// last heartbeat it counted. Held in its memory alone, that heartbeat is
// gone when the authority is started again; and if what then stands in
// its copy of the outbox does not count — a word on an arming the policy
// does not name, a word of another chip, a file spoiled by whoever can
// write to the copy — it waits for a first heartbeat without a term, and
// an older heartbeat put back is that first heartbeat. So the heartbeat is
// written here each time one is counted, and read here at the start:
//
//   - it is held to the policy as any heartbeat is — the sentinel's key,
//     the arming, the chip — and one that does not count under the policy
//     the authority is started with is not taken: the watcher waits for a
//     first heartbeat, as an authority that has seen none, and says so —
//     in the log, and in the notes a trigger carries;
//   - one that counts is taken, under the next policy too: an authority is
//     started again to be given its next policy;
//   - the silence is counted from this moment, and so is the grace of a
//     sentinel that said `stopped`: the sentinel has the whole of the
//     policy's time to say something new;
//   - nothing older counts: a heartbeat of a lower sequence number is one
//     that was put back.
//
// A heartbeat kept whose chip's report cannot be verified now, because
// the chip's maker does not answer (tee.ErrUnreachable), is neither taken
// nor set aside. The watcher asks again at every look, and until it knows
// it counts no heartbeat of the outbox: one there could be an older one.
//
// An error is of the place: it cannot be made, or what stands in it
// cannot be read. An authority that cannot read its own record does not
// watch as if it had none. log is told what was done with the heartbeat
// kept, and of a heartbeat that cannot be written; nil for no log.
func (w *Watcher) Keep(dir string, log *slog.Logger) error {
	if log != nil {
		w.log = log
	}
	place := filepath.Join(dir, w.pin.ID)
	if err := os.MkdirAll(place, 0o700); err != nil {
		return fmt.Errorf("failover: where the last heartbeat of the %s's sentinel is kept: %w", w.subject, err)
	}
	w.kept = place
	h, raw, err := sentinel.ReadHeartbeat(place, w.pin.Key)
	var unread *fs.PathError
	switch {
	case errors.Is(err, sentinel.ErrAbsent):
		w.log.Info("this authority has kept no heartbeat of the sentinel yet", slog.String("watching", "the "+w.subject), slog.String("place", place))
		return nil
	case errors.As(err, &unread):
		return fmt.Errorf("failover: the last heartbeat of the %s's sentinel, as this authority kept it: %w", w.subject, err)
	case err != nil:
		w.notTaken(err)
		return nil
	}
	w.unheld = &keptHeartbeat{h: h, raw: raw}
	w.recall(w.now().UTC())
	return nil
}

// recall holds the heartbeat read from the record to what the policy pins
// — the arming, and the chip — and takes it, or sets it aside for good.
// It is false while the chip's maker has not answered: nothing is known
// of the heartbeat then, and it is asked again.
func (w *Watcher) recall(now time.Time) bool {
	k := w.unheld
	// A heartbeat kept in another turn is no word of this one: the watch
	// waits for a first heartbeat of its own turn.
	if err := w.ofTheTurn(saidBy(k.h)); err != nil {
		w.unheld, w.unheldErr = nil, nil
		w.notTaken(err)
		return true
	}
	m, err := w.attested(k.h, k.h.Arming)
	switch {
	case errors.Is(err, tee.ErrUnreachable):
		if w.unheldErr == nil {
			w.log.Warn("the heartbeat this authority kept cannot be held to its chip yet: nothing is counted until it is", slog.String("watching", "the "+w.subject), slog.String("reason", err.Error()))
		}
		w.unheldErr = err
		return false
	case err != nil:
		w.unheld, w.unheldErr = nil, nil
		w.notTaken(err)
		return true
	}
	h := k.h
	w.unheld, w.unheldErr = nil, nil
	w.hb, w.hbRaw, w.hbAt, w.quietFrom, w.recalled = &h, k.raw, m, now, true
	w.keptSeq, w.keptOK = h.Seq, true
	if h.ProcessStopped() {
		w.stoppedAt = now
	}
	w.log.Info("the sentinel's last word is taken up from this authority's record", slog.String("watching", "the "+w.subject),
		slog.Uint64("seq", h.Seq), slog.Time("at", h.At), slog.String("status", h.Status))
	return true
}

// notTaken notes, once, why the heartbeat on the record is not the one
// the watch goes on from.
func (w *Watcher) notTaken(err error) {
	w.ignore(keptRecord, err)
	w.log.Warn("the heartbeat on this authority's record is not taken: it waits for a first heartbeat, as an authority that has seen none",
		slog.String("watching", "the "+w.subject), slog.String("reason", err.Error()))
}

// keep writes the heartbeat the watcher holds where it keeps the last one
// it counted, unless that one stands there already. A write that fails
// leaves the heartbeat counted — the watch does not stop for it: the
// failure is said once, and the write is tried again at every look.
func (w *Watcher) keep() {
	if w.kept == "" || w.hb == nil || (w.keptOK && w.keptSeq == w.hb.Seq) {
		return
	}
	if err := sentinel.KeepHeartbeat(w.kept, w.hbRaw); err != nil {
		if w.keptErr == nil || w.keptErr.Error() != err.Error() {
			w.log.Error("the sentinel's last word could not be written to this authority's record: started again now, it would go on from the word kept before",
				slog.String("watching", "the "+w.subject), slog.Uint64("seq", w.hb.Seq), slog.String("err", err.Error()))
		}
		w.keptErr, w.keptOK = err, false
		return
	}
	if w.keptErr != nil {
		w.log.Info("the sentinel's last word is on this authority's record again", slog.String("watching", "the "+w.subject), slog.Uint64("seq", w.hb.Seq))
	}
	w.keptErr, w.keptOK, w.keptSeq = nil, true, w.hb.Seq
}

// attestedRecord is a record that can show its TEE report.
type attestedRecord interface {
	Attested(tee.Verifier) (tee.Measurement, error)
}

// attested checks a word of the sentinel's — a heartbeat, a compromise
// report — against what the policy pins for it: the arming it says it
// stands on (ADR 0043), and its TEE report against the pinned TEE. It
// returns the measurement the report attests; nil when the policy pins no
// TEE.
func (w *Watcher) attested(rec attestedRecord, arming string) (tee.Measurement, error) {
	if err := w.pin.CountsArming(arming); err != nil {
		return nil, err
	}
	if !w.pin.Pinned {
		return nil, nil
	}
	m, err := rec.Attested(w.verifier)
	if err != nil {
		return nil, err
	}
	if !w.pin.Allows(m) {
		return nil, fmt.Errorf("attested by %s measurement %x, which the policy does not pin as the %s", w.pin.Kind, m, w.subject)
	}
	return m, nil
}

func (w *Watcher) ignore(file string, err error) {
	note := fmt.Sprintf("%s: %v", file, err)
	if !w.seen[note] {
		w.seen[note] = true
		w.Ignored = append(w.Ignored, note)
	}
}

// declinedAlarm is an alarm that was declined: the kind of its trigger, and
// what says that what it was declined for is over.
type declinedAlarm struct {
	kind TriggerKind
	over func() bool
}

// Declined has Watch hold back an alarm that whoever watches has declined:
// a trigger of that kind fires again once over says that what it was
// declined for is over. over is asked at every look at which the alarm
// stands. The watch goes on meanwhile as it did — the silence is counted
// from the last word it heard, and a new word ends the alarm —, and what is
// another alarm fires at once: a trigger of another kind, and one of this
// kind after a look at which there was none.
func (w *Watcher) Declined(kind TriggerKind, over func() bool) {
	w.declined = &declinedAlarm{kind: kind, over: over}
}

// heldBack says whether t, what the watch saw at this look, is the alarm
// that was declined, and what it was declined for is not over (Declined).
func (w *Watcher) heldBack(t *Trigger) bool {
	if d := w.declined; d != nil && t != nil && t.Kind == d.kind && !d.over() {
		w.State = fmt.Sprintf("the alarm stands (%s) and was declined: it is decided anew once what it was declined for is over", t.Kind)
		return true
	}
	w.declined = nil
	return false
}

// Watch polls the outbox every poll until a trigger fires or ctx ends. An
// alarm that was declined is held back (Declined).
func (w *Watcher) Watch(ctx context.Context, poll time.Duration, log *slog.Logger) (*Trigger, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	state := ""
	for {
		if t := w.Observe(); !w.heldBack(t) && t != nil {
			log.Warn("failover triggered", slog.String("trigger", string(t.Kind)), slog.Time("at", t.At))
			return t, nil
		}
		if w.State != state {
			state = w.State
			log.Info("failover watch", slog.String("state", state))
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// Observe reads the outbox once and returns the trigger that fired, if
// any. The heartbeat timeout runs on the release authority's clock, from
// the moment it last saw the heartbeat's sequence number rise — or, for
// an authority started again, from the moment it took up the heartbeat it
// had kept (Keep) — so no clock skew between the machines moves it.
func (w *Watcher) Observe() *Trigger {
	t := w.observe()
	if w.turn != nil && w.hb != nil {
		w.heard.Store(&Heard{Turn: w.turn.Turn, Sentinel: w.pin.ID, Heartbeat: w.hbRaw, Since: w.quietFrom})
	}
	if t != nil {
		t.Ignored = append([]string(nil), w.Ignored...)
	}
	return t
}

// Heard is what the watch of a turn holds of the turn's primary, as it
// stood at the watch's last look: for what is told of it beside the watch
// (Board.Seen).
type Heard struct {
	// Turn is the turn the watch is of, and Sentinel the key ID of the
	// sentinel it watches.
	Turn     uint64
	Sentinel string
	// Heartbeat is the last heartbeat it counted, as the sentinel signed it,
	// and Since the moment it counts the silence from, by the authority's
	// clock (Observe).
	Heartbeat []byte
	Since     time.Time
}

// Heard is what a ring's watch held at its last look; nil before it has
// counted a heartbeat, and for a watch of no turn. It may be asked while
// the watch goes on.
func (w *Watcher) Heard() *Heard { return w.heard.Load() }

func (w *Watcher) observe() *Trigger {
	now := w.now().UTC()
	if w.policy.Triggers.CompromiseReport {
		c, raw, err := sentinel.ReadCompromise(w.outbox, w.pin.Key)
		var m tee.Measurement
		if err == nil {
			err = w.ofTheTurn(saidIn(c))
		}
		if err == nil {
			m, err = w.attested(c, c.Arming)
		}
		switch {
		case err == nil:
			return &Trigger{Kind: TriggerCompromise, At: c.DetectedAt, ObservedAt: now, AliveObservedAt: w.aliveAt, Evidence: raw, Compromise: &c, Heartbeat: w.hb, PrimaryMeasurement: m}
		case !errors.Is(err, sentinel.ErrAbsent):
			w.ignore(sentinel.CompromiseFile, err)
		}
	}
	if w.unheld != nil && !w.recall(now) {
		// The heartbeat this authority kept is not held to its chip yet. A
		// heartbeat of the outbox counted now would be counted as the
		// first, whatever its number: none is.
		w.State = fmt.Sprintf("holding the heartbeat this authority kept to the %s's chip: %v", w.subject, w.unheldErr)
		return nil
	}
	h, raw, err := sentinel.ReadHeartbeat(w.outbox, w.pin.Key)
	var m tee.Measurement
	if err == nil && (w.hb == nil || h.Seq > w.hb.Seq) {
		if err = w.ofTheTurn(saidBy(h)); err == nil {
			m, err = w.attested(h, h.Arming)
		}
	}
	switch {
	case err == nil && (w.hb == nil || h.Seq > w.hb.Seq):
		alive, quiet := now, now
		if h.Status == sentinel.StatusStopped && !h.StoppedByOperator() {
			// A sentinel of a ring that halted because its custodians do not
			// hear it, or because the ring moved on, speaks on and is silent
			// all the same: the silence, and the last sign of life, are
			// counted from its last heartbeat that was not so (ADR 0045,
			// decision 5) — from now, for the first this watch takes.
			alive, quiet = w.aliveAt, w.quietFrom
			if quiet.IsZero() {
				quiet = now
			}
		}
		w.hb, w.hbRaw, w.hbAt, w.aliveAt, w.quietFrom, w.recalled = &h, raw, m, alive, quiet, false
		if !h.ProcessStopped() {
			w.stoppedAt = time.Time{}
		} else if w.stoppedAt.IsZero() {
			w.stoppedAt = now
		}
	case err == nil && h.Seq < w.hb.Seq:
		w.ignore(sentinel.HeartbeatFile, fmt.Errorf("sequence %d after %d: an older heartbeat was put back", h.Seq, w.hb.Seq))
	case err != nil && !errors.Is(err, sentinel.ErrAbsent):
		w.ignore(sentinel.HeartbeatFile, err)
	}
	w.keep()
	if w.hb == nil {
		w.State = fmt.Sprintf("waiting for the %s's first heartbeat", w.subject)
		return nil
	}
	trigger := func(kind TriggerKind) *Trigger {
		return &Trigger{Kind: kind, At: w.hb.At, ObservedAt: now, AliveObservedAt: w.aliveAt, Kept: w.recalled, Evidence: w.hbRaw, Heartbeat: w.hb, PrimaryMeasurement: w.hbAt}
	}
	switch {
	case w.hb.Status == sentinel.StatusCompromised:
		if w.policy.Triggers.CompromiseReport {
			return trigger(TriggerCompromise)
		}
	case w.hb.ProcessStopped():
		grace := time.Duration(w.policy.Triggers.StoppedGraceSeconds) * time.Second
		if grace <= 0 {
			w.State = fmt.Sprintf("the %s's sentinel was stopped by its operator: standing down", w.subject)
			return nil
		}
		if now.Sub(w.stoppedAt) >= grace {
			return trigger(TriggerStoppedOverdue)
		}
		w.State = fmt.Sprintf("the %s's sentinel was stopped by its operator: standing down for %s more", w.subject, (grace - now.Sub(w.stoppedAt)).Round(time.Second))
		return nil
	}
	if t := w.policy.Triggers.HeartbeatTimeoutSeconds; t > 0 && now.Sub(w.quietFrom) >= time.Duration(t)*time.Second {
		return trigger(TriggerHeartbeatTimeout)
	}
	switch h := w.hb.Halt; {
	case h != nil && h.Reason == sentinel.HaltOperator:
		// Halted under the operator's stop list, it speaks on: every
		// heartbeat it writes is a sign of life, and its silence is counted
		// as a working sentinel's. One lost under the stop is a trigger its
		// custodians record as not acted on, and decide anew after the lift
		// (ADR 0045, decisions 3 and 7).
		w.State = fmt.Sprintf("the %s's sentinel is halted under the operator's stop list serial %d: it speaks on, and its silence is counted", w.subject, w.hb.StopSerial)
		return nil
	case h != nil:
		// Halted by itself, and not by its operator: the count runs on.
		w.State = fmt.Sprintf("the %s's sentinel halted (%s): its silence is counted from its last heartbeat that was not so", w.subject, h.Reason)
		return nil
	}
	w.State = "watching"
	return nil
}
