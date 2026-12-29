// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The sentinel of a fleet's ring halts under the operator's stop, and when
// its custodians are not heard, and its run ends when the ring has moved on
// (ADR 0045, decisions 3 to 6). Halted, it is alive: it watches its wires,
// asks its custodians for their words and writes its heartbeats, so that a
// lift, or the words coming again, have it go on; it seals the state once,
// when it has settled, and nothing after.

// StopListFile is the outbox file of the operator's stop list the sentinel
// of a fleet's ring holds: the one of the highest serial its custodians'
// answers brought it, under the operator's signature (ADR 0045, decision 3).
const StopListFile = "stop-list.json"

// OutcomeMoved: the ring moved on to a later turn, or to another server in
// the sentinel's own turn (ADR 0045, decision 6). The server stands by.
const OutcomeMoved Outcome = "moved"

// ringState is what the sentinel of a fleet's ring keeps of the operator's
// stop, of its lease and of the turns its custodians are in.
type ringState struct {
	// taking is held while a stop list is taken, and the outbox waited for;
	// under mu nothing is waited for, so that whoever asks whether the
	// sentinel is halted is answered at once (Halted). It is taken before mu.
	taking sync.Mutex
	mu     sync.Mutex
	// stop is the operator's stop list in force here, nil while there is
	// none, and kept says that the outbox holds it: both are changed under
	// taking and mu together. floor is the serial the sentinel's own last
	// heartbeat named when it started: no list of a lower serial is taken.
	// refused are the reasons a list was not taken, or not kept, each said
	// once.
	stop    *revocation.List
	kept    bool
	floor   uint64
	refused map[string]bool
	// listed tells the run that a stop list was taken (takeStop): it acts on
	// it at once, and not at its next tick.
	listed chan struct{}
	// beats are the heartbeats the sentinel wrote within the lease, by their
	// numbers: when each was written, by its own clock.
	beats map[string]time.Time
	// heardAt is when, in this run, the sentinel first held the words of as
	// many custodians as give a key back that answer a heartbeat it wrote
	// within the lease: from then on, fewer halt it. Zero before that.
	heardAt time.Time
	// moved is, by the place of a custodian in the set, the turn of the ring
	// its last word of a later turn names and that turn's primary; zero for
	// none. standDown is the turn and the server the ring's hand saw the
	// ring on (StandDown).
	moved     []RingPlace
	standDown *RingPlace
}

// RingPlace is a turn of a fleet's ring and the index of its primary.
type RingPlace struct {
	Turn   uint64
	Server uint32
}

// CheckPace holds the sentinel of a fleet's ring to the pace its lease asks
// (ADR 0045, decision 5): it writes a heartbeat, and asks its custodians for
// their words, at least four times a lease. askEvery zero is interval, as a
// sentinel reads it (CustodyConfig.AskEvery).
func CheckPace(interval, askEvery, lease time.Duration) error {
	if askEvery == 0 {
		askEvery = interval
	}
	switch {
	case lease <= 0:
		return fmt.Errorf("sentinel: a lease of %s: the sentinel of a fleet's ring goes on under the policy's lease, a time", lease)
	case 4*interval > lease:
		return fmt.Errorf("sentinel: a heartbeat every %s under a lease of %s: the sentinel of a fleet's ring writes one at least four times a lease, every %s at the most", interval, lease, lease/4)
	case 4*askEvery > lease:
		return fmt.Errorf("sentinel: the custodians asked every %s under a lease of %s: the sentinel of a fleet's ring asks at least four times a lease, every %s at the most", askEvery, lease, lease/4)
	}
	return nil
}

// loadStop reads, at a start, the operator's stop list the sentinel kept in
// its outbox, held to the serial its own last heartbeat named: a list that
// does not verify under the operator's key, one below that serial, or none
// where the heartbeat named one, is ground lost since, and the sentinel
// does not start on it (ADR 0043, decision 6).
func (s *Sentinel) loadStop(was *Heartbeat) error {
	c, r := s.cfg.Custody, s.ring
	if was != nil {
		r.floor = was.StopSerial
	}
	path := filepath.Join(s.cfg.Outbox, StopListFile)
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && r.floor == 0:
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("sentinel: its last heartbeat names the operator's stop list of serial %d, and %s holds no stop list: what it held is gone, and a stop is not undone by taking a file away. Look at what changed; what runs here next starts an outbox of its own", r.floor, s.cfg.Outbox)
	case err != nil:
		return err
	}
	l, err := revocation.Parse(raw, c.Operator, c.OperatorKey)
	switch {
	case err != nil:
		return fmt.Errorf("sentinel: %s holds a stop list that does not verify under the operator's key (%w): it does not start on a list it cannot hold to the operator", path, err)
	case l.Serial < r.floor:
		return fmt.Errorf("sentinel: its last heartbeat names the operator's stop list of serial %d, and %s holds the list of serial %d: a stop is not undone by putting an earlier list back", r.floor, path, l.Serial)
	}
	r.stop, r.kept = &l, true
	return nil
}

// stopIn takes the operator's stop list a custodian's answer carries, when
// it carries one, whether or not the word is taken: the list is held to the
// operator's signature, and to nothing the custodian says (ADR 0045,
// decision 3).
func (s *Sentinel) stopIn(raw []byte, place int) {
	var w Word
	if decode(raw, &w) != nil || w.Stop == nil {
		return
	}
	s.takeStop(*w.Stop, place)
}

// takeStop holds a list to the operator's key — the key the policy is
// signed with — and takes it when its serial is above the one the sentinel
// holds. A list of a lower serial is refused, and so is another list of the
// serial held: a stop is not rolled back, and a serial names one list.
//
// A list that stops this server is in force first and in the outbox after: a
// stop waits for no disk, and one the outbox did not take is written again
// with the next answer that brings it. Any other goes into the outbox first
// and is in force once it is there, so that a restart holds it: a sentinel
// does not start on less than its last heartbeat named (loadStop).
func (s *Sentinel) takeStop(l revocation.List, place int) {
	c, r := s.cfg.Custody, s.ring
	err := l.Verify(c.Operator, c.OperatorKey)
	r.taking.Lock()
	defer r.taking.Unlock()
	held, again := r.floor, false
	if r.stop != nil {
		held = max(held, r.stop.Serial)
		again = err == nil && l.Serial == r.stop.Serial && bytes.Equal(l.Digest(), r.stop.Digest())
	}
	switch {
	case again && r.kept:
		return
	case err != nil || again:
	case l.Serial < held:
		err = fmt.Errorf("sentinel: a stop list of serial %d; the sentinel holds serial %d, and a stop is not rolled back", l.Serial, held)
	case l.Serial == held:
		err = fmt.Errorf("sentinel: another stop list of serial %d than the one the sentinel holds: a serial names one list", l.Serial)
	}
	if err != nil {
		s.refuse("an operator's stop list a custodian brought was not taken", place, err)
		return
	}
	stops := s.denied(&l)
	if stops && !again {
		s.inForceList(&l, false, place)
	}
	raw, err := encode(l)
	if err == nil {
		// A later list replaces the one kept: the serial, not the file, says
		// which stands.
		err = writeAtomic(s.cfg.Outbox, StopListFile, raw, false)
	}
	switch {
	case err != nil && stops:
		s.refuse("the operator's stop is in force, and the outbox did not take its list: it is written again with the next answer that brings it", place, err)
	case err != nil:
		s.refuse("an operator's stop list a custodian brought was not taken", place, err)
	case stops:
		r.mu.Lock()
		r.kept = true
		r.mu.Unlock()
	default:
		s.inForceList(&l, true, place)
	}
}

// inForceList puts the operator's list l in force, kept saying whether the
// outbox holds it, and has the run act on it at once. The caller holds
// taking.
func (s *Sentinel) inForceList(l *revocation.List, kept bool, place int) {
	r := s.ring
	r.mu.Lock()
	r.stop, r.kept = l, kept
	r.mu.Unlock()
	select {
	case r.listed <- struct{}{}:
	default:
	}
	s.log.Warn("the operator's stop list taken", slog.Int("custodian", place), slog.Uint64("serial", l.Serial), slog.Bool("stop_all", l.StopAll))
}

// refuse says what of a list custodian place brought was not done, and why,
// once for a reason. The caller holds taking.
func (s *Sentinel) refuse(what string, place int, err error) {
	if reason := err.Error(); !s.ring.refused[reason] {
		s.ring.refused[reason] = true
		s.log.Warn(what, slog.Int("custodian", place), slog.String("err", reason))
	}
}

// StopSerial is the serial of the operator's stop list the sentinel of a
// fleet's ring holds: what a fleet server's statement says (ADR 0044,
// decision 3). Zero while it holds none, and for a sentinel of a policy
// that names no fleet.
func (s *Sentinel) StopSerial() uint64 {
	if s.ring == nil {
		return 0
	}
	r := s.ring
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stop == nil {
		return r.floor
	}
	return max(r.floor, r.stop.Serial)
}

// stopNamed is the serial a heartbeat names: StopSerial, once the list being
// taken, while one is, is in the outbox or was not taken by it. A heartbeat
// that named a list still on its way there would hold a start to a list the
// outbox may not have.
func (s *Sentinel) stopNamed() uint64 {
	s.ring.taking.Lock()
	defer s.ring.taking.Unlock()
	return s.StopSerial()
}

// stops is the serial of the operator's stop list in force here, where that
// list stops this server; 0 where it does not, and where there is none.
func (s *Sentinel) stops() uint64 {
	r := s.ring
	r.mu.Lock()
	l := r.stop
	r.mu.Unlock()
	if l == nil || !s.denied(l) {
		return 0
	}
	return l.Serial
}

// denied says whether a list of the operator's stops this server: it stops
// everything, or revokes the server's measurement as its chip reports it.
func (s *Sentinel) denied(l *revocation.List) bool {
	switch {
	case l.StopAll:
		return true
	case s.cfg.Attestor == nil:
		return false
	}
	stopped, _ := l.Denies(s.cfg.AttestorKind, s.cfg.Attestor.Measurement())
	return stopped
}

// wrote keeps the number of a heartbeat the sentinel wrote at at, and lets
// go of those the lease no longer counts.
func (s *Sentinel) wrote(nonce []byte, at time.Time) {
	r, lease := s.ring, s.cfg.Custody.Lease
	r.mu.Lock()
	defer r.mu.Unlock()
	r.beats[string(nonce)] = at
	for n, t := range r.beats {
		if at.Sub(t) > lease {
			delete(r.beats, n)
		}
	}
}

// used says whether the sentinel wrote a heartbeat of that number within
// the lease.
func (s *Sentinel) used(nonce []byte) bool {
	r := s.ring
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.beats[string(nonce)]
	return ok
}

// fresh is how many custodians of the set in force the sentinel holds a
// word of that answers a heartbeat it wrote no longer than the lease ago,
// at now (ADR 0045, decision 5). A word counts from the heartbeat it names,
// not from when it came: one kept back on the way, or given for an earlier
// heartbeat, extends nothing.
func (s *Sentinel) fresh(now time.Time) int {
	st := s.custody
	st.mu.Lock()
	answers := make([][]byte, 0, len(st.words))
	for _, w := range st.words {
		// A word counts when it names this server the primary of the turn:
		// one that names another says its custodian answers that server.
		if w.ok && len(w.word.Answers) > 0 && w.word.Primary == s.cfg.Custody.Server {
			answers = append(answers, w.word.Answers)
		}
	}
	st.mu.Unlock()
	r, lease := s.ring, s.cfg.Custody.Lease
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, a := range answers {
		if at, ok := r.beats[string(a)]; ok && now.Sub(at) <= lease {
			n++
		}
	}
	return n
}

// laterWord takes the answer of custodian m, in place i of the set, as a
// word of a later turn than the sentinel's, when it is one: held to its
// custodian's signature and chip (ParseMovedWord), it says that the
// custodian has moved on with the ring, and names the turn and its primary.
// It reports whether the answer was of a later turn; one that does not hold
// is said, as a word not taken is.
func (s *Sentinel) laterWord(i int, m CustodianConfig, raw []byte) (bool, error) {
	var w Word
	if decode(raw, &w) != nil || w.Turn == nil || *w.Turn <= *s.cfg.Custody.Turn {
		return false, nil
	}
	place, err := ParseMovedWord(raw, s.check(i, m))
	if err != nil {
		return true, err
	}
	st, r := s.custody, s.ring
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.has(i, m) {
		return true, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.moved[i] != place {
		r.moved[i] = place
		s.log.Warn("a custodian is in a later turn of the ring", slog.Int("custodian", i+1), slog.Uint64("turn", place.Turn), slog.Uint64("primary", uint64(place.Server)))
	}
	return true, nil
}

// StandDown has the sentinel of a fleet's ring end its run as one the ring
// moved on from (ADR 0045, decision 6), at its next tick: the ring's hand
// saw, in another fleet server's statement, the words of as many custodians
// as give a key back given to that server for a later turn, or for the
// sentinel's own turn when that server's index is lower. It changes nothing
// for a turn earlier than the sentinel's own.
func (s *Sentinel) StandDown(on RingPlace) {
	if s.ring == nil || on.Turn < *s.cfg.Custody.Turn || on.Server == 0 {
		return
	}
	r := s.ring
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.standDown == nil {
		r.standDown = &on
	}
}

// movedOn says where the ring is when it has moved on from the sentinel:
// the place its hand saw it on, or the turn as many custodians as give a key
// back are in at least, by their words, and that turn's primary.
func (s *Sentinel) movedOn() (RingPlace, bool) {
	r, c := s.ring, s.cfg.Custody
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.standDown != nil {
		return *r.standDown, true
	}
	var later []RingPlace
	for _, p := range r.moved {
		if p.Turn > 0 {
			later = append(later, p)
		}
	}
	if len(later) < c.Threshold {
		return RingPlace{}, false
	}
	slices.SortFunc(later, func(a, b RingPlace) int { return cmp.Compare(a.Turn, b.Turn) })
	return later[len(later)-c.Threshold], true
}

// Halted says why the sentinel of a fleet's ring is halted (ADR 0045,
// decisions 3 and 5), and false while it goes on: while it is halted, the
// ring's hand keeps the model stopped. It says so as soon as it is so,
// whatever the run is at: the run may be sealing a state, or wait for a disk
// or a chip that does not answer, and meanwhile the lease runs out by the
// clock, and the operator stops the ring. That the sentinel goes on again is
// the run's to say. When its run has ended by itself it says why it ended.
func (s *Sentinel) Halted() (Halt, bool) {
	if h := s.halt.Load(); h != nil {
		return *h, true
	}
	if s.ring != nil {
		if why, _ := s.halts(s.hears(s.now())); why != "" {
			return Halt{Reason: why}, true
		}
	}
	return Halt{}, false
}

// hears says whether the sentinel holds, at now, words that count from as
// many custodians as give a key back (fresh).
func (s *Sentinel) hears(now time.Time) bool { return s.fresh(now) >= s.cfg.Custody.Threshold }

// halts says why the sentinel of a fleet's ring is to be halted, and ""
// when it is not: under the operator's stop, whose serial it gives with it,
// or not heard once it was.
func (s *Sentinel) halts(heard bool) (why string, under uint64) {
	r := s.ring
	r.mu.Lock()
	wasHeard := !r.heardAt.IsZero()
	r.mu.Unlock()
	under = s.stops()
	switch {
	case under != 0:
		return HaltOperator, under
	case wasHeard && !heard:
		return HaltNotHeard, 0
	}
	return "", 0
}

// ringTick is the part of a tick that is the ring's: whether the ring moved
// on (the run ends), whether the sentinel halts — under the operator's stop,
// or not heard once it was —, and whether it may seal (heard).
func (s *Sentinel) ringTick() (res Result, done bool, halted bool, sealing bool, err error) {
	if on, moved := s.movedOn(); moved {
		res, err = s.moveOn(on)
		return res, true, false, false, err
	}
	now := s.now()
	heard := s.hears(now)
	r := s.ring
	r.mu.Lock()
	first := heard && r.heardAt.IsZero()
	if first {
		r.heardAt = now
	}
	r.mu.Unlock()
	if first {
		s.log.Info("the custodians hear the sentinel: it goes on under the lease", slog.Duration("lease", s.cfg.Custody.Lease))
	}
	if why, under := s.halts(heard); why != "" {
		s.halting(Halt{Reason: why}, under)
		return Result{}, false, true, false, nil
	}
	if prev := s.halt.Swap(nil); prev != nil {
		s.haltSealed = false
		s.log.Warn("the sentinel watches again: the model goes on from the last state sealed", slog.String("was", prev.Reason))
	}
	return Result{}, false, false, heard, nil
}

// halting halts the sentinel for h, under the operator's stop list of serial
// under where that is why, saying so once, and seals the state as it is once
// it has settled — the model stopped by the hand — if it is not what was last
// sealed (ADR 0045, decision 3); nothing more is sealed while it is halted.
func (s *Sentinel) halting(h Halt, under uint64) {
	s.haltUnder = under
	if prev := s.halt.Load(); prev == nil || prev.Reason != h.Reason {
		s.halt.Store(&h)
		// The state settles anew from the halt: the hand stops the model
		// on it, and the model may write as it stops.
		s.haltSealed, s.seenSince = false, s.now()
		s.log.Warn("the sentinel halts: the model stops; the state is sealed once it settles, and nothing after", slog.String("reason", h.Reason), slog.Uint64("stop_serial", cmp.Or(under, s.StopSerial())))
	}
	if !s.haltSealed {
		s.haltSealed = s.sealOnce()
	}
}

// moveOn ends the run of a sentinel the ring moved on from: nothing is
// sealed, and the last heartbeat says where the ring is.
func (s *Sentinel) moveOn(on RingPlace) (Result, error) {
	turn := on.Turn
	s.halt.Store(&Halt{Reason: HaltTurnMoved, Turn: &turn, Server: on.Server})
	s.log.Warn("the ring moved on from this sentinel: it ends, and the server stands by", slog.Uint64("turn", on.Turn), slog.Uint64("primary", uint64(on.Server)))
	err := s.heartbeatOf(StatusStopped, s.halt.Load())
	return Result{Outcome: OutcomeMoved, Generations: s.sealed, Last: s.lastLink()}, err
}
