// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/copies"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// fleetDir is where in crosscloud.custody.keys_dir a custodian of a ring
// keeps its copies of the fleet's outboxes (ADR 0044, decision 7): one
// directory for each chain — what a server's sentinel sealed in a turn —,
// by the chain's name (sentinel.RingChain.Name), which it has under every
// policy the ring goes round under. Records, shares, heartbeats and
// lineages as the sentinels signed them, none of them secret; a custodian
// takes no bundle.
const fleetDir = "fleet"

// ringSide is what a custodian's host is beside its keepers under a policy
// that names a fleet (ADR 0044): what it verifies a fleet server's report
// with, its way to the fleet's servers, where it keeps its copies of their
// outboxes — carried by a copier of its own (decision 7) —, and its board
// of the fleet (decision 4), which it chooses the server of a move by and
// gives the other custodians. The board and the copier ask from the place
// this machine holds in the set: a custodian the policy names from the
// start, a machine of the reserve once a re-dealing has brought it in
// (seat).
type ringSide struct {
	anchors   func(tee.Provider) *tee.VerifierSpec
	transport *kms.HTTPTransport
	dir       string
	digest    string
	// chains are the chains of the fleet's servers as this custodian copies
	// them, by the server's index, in whichever turn (fleetChains).
	chains map[uint32]copies.Chain
	// every is the time between two questions of the board to one server,
	// and to one custodian (failover.BoardConfig.Every): a third of the
	// rule's fresh_seconds. A custodian with no server for a move to go to
	// looks for one as often (failoverRun.over). poll is the copier's pace.
	every, poll time.Duration

	mu     sync.Mutex
	board  *failover.Board
	said   map[string]string
	cancel context.CancelFunc
	// last is the ring as the copier read it last on this custodian's log
	// (fleetChains).
	last *failover.Ring
	runs sync.WaitGroup

	// console is this machine's console, where its configuration has one
	// (openConsole), and watch the watch of the turn's primary the run keeps
	// (failoverRun.turns), whose last look the console tells of.
	console *custodianConsole
	watch   atomic.Pointer[failover.Watcher]
}

// errLogTaken is what takes this custodian's log beside the acts that change
// it (besideTheActs) is told when the log is another's for longer than a
// moment, and not open through a handle it may take it by.
var errLogTaken = errors.New("failover: this custodian's audit log is held by an act on it for longer than a moment; it is read again at the next count")

// errNoPlaceYet is why a person is told nothing of the fleet by a custodian that
// has just started.
var errNoPlaceYet = errors.New("failover: this custodian has not taken its place in the ring yet")

// levelOf is how loud a log says that something came to nothing for that
// reason. Two pass by themselves: a log that is taken is free again once the act
// that has it is over, and a custodian that starts takes its place.
func levelOf(err error) slog.Level {
	if errors.Is(err, errLogTaken) || errors.Is(err, errNoPlaceYet) {
		return slog.LevelWarn
	}
	return slog.LevelError
}

// openLog is the log as what holds the floor has it open, for what takes it
// beside (besideTheActs): a failover, for as long as it is carried out. It
// is read, and one event is put on it, through the one handle.
type openLog struct {
	events func() ([]audit_event.AuditEvent, error)
	record func(kind audit_event.Kind, payload []byte) error
}

// lentLog is the handle the log is open by, as what holds the floor lends it.
// Nobody is at the log through a handle that was taken back.
type lentLog struct {
	mu   sync.RWMutex
	open *openLog
}

// lend has the log taken through open. With nil it takes back what it lent:
// it returns once whoever is at the log through that is done.
func (l *lentLog) lend(open *openLog) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open = open
}

// with runs by on the log through the handle that is lent, and says whether
// there is one.
func (l *lentLog) with(by func(open *openLog) error) (lent bool, err error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.open == nil {
		return false, nil
	}
	return true, by(l.open)
}

// openRing makes this host a custodian of a ring's: what verifies a fleet
// server's report — this authority's verifier registry, an entry of every
// server's kind, said now and not when a move would go there —, its way to
// the fleet's servers — the transport its releases go by —, and where it
// keeps its copies of their outboxes. Nothing is asked of anybody yet
// (seat).
func (h *custodianHost) openRing(poll time.Duration) error {
	anchors, err := verifierAnchors(h.cfg)
	if err != nil {
		return err
	}
	chains := map[uint32]copies.Chain{}
	for _, s := range h.pol.Fleet.Servers {
		if chains[s.Index], err = h.pol.CopyChain(s.Index, h.pol.RingFrom(), anchors); err != nil {
			return fmt.Errorf("%w (a custodian of the ring verifies the report of every server of the fleet: this authority's verifier registry needs an entry of each server's kind)", err)
		}
	}
	// Its releases go by the transport the command holds (crossCloudKeys).
	h.ring = &ringSide{anchors: anchors, chains: chains, transport: h.mat.crossCloud.transport, dir: filepath.Join(h.cfg.CrossCloud.Custody.KeysDir, fleetDir),
		digest: hex.EncodeToString(h.pol.Digest()), every: h.pol.Fleet.Rule.Fresh() / 3, poll: poll, said: map[string]string{}}
	return nil
}

// seat has this machine ask the fleet from the place it holds in the set
// (ADR 0044, decisions 4 and 7): its board, kept by it there and given to
// the other custodians at its listener, and its copier of the fleet's
// outboxes. A custodian the policy names holds its own place from the
// start; a machine of the reserve, the place a re-dealing gave it, once one
// has (comeIn). Both run until the host is closed.
func (h *custodianHost) seat() error {
	rs := h.ring
	index := h.place
	if index == 0 {
		me, err := h.pol.CustodianFor(h.mat.EscrowPublic, h.mat.AuthoritySigningKeyID)
		if err != nil {
			return err
		}
		index = me.Index
	}
	kc := h.keeperConfig()
	asker := sentinel.Asker{Custodian: string(h.mat.AuthoritySigningKeyID), Index: index}
	client, err := peerClient(h.cfg.CrossCloud.Custody)
	if err != nil {
		return err
	}
	board, err := failover.NewBoard(failover.BoardConfig{
		Ask: failover.StatementAsk{Policy: h.pol, Asker: asker, Key: kc.SigningKey, Sign: kc.Sign, Anchors: rs.anchors, Via: rs.transport,
			Clock: h.clock, Set: h.inForceSet},
		Fleet: h.fleetCopy, Events: h.readLog, Stop: failover.StopList(h.stops), Boards: failover.HTTPCarrier{Client: client},
		Place: h.place, Every: rs.every, Logger: h.logger, Unserved: h.unserved,
	})
	if err != nil {
		return err
	}
	copier, err := copies.New(copies.Config{
		PolicySerial: h.pol.Serial, PolicySHA256: rs.digest, Asker: asker, SigningKey: kc.SigningKey, Sign: kc.Sign,
		Chains: h.fleetChains, Open: rs.transport, Clock: h.clock.Now, Every: rs.poll, Silent: h.pol.Fleet.Rule.Lease(), Logger: h.logger,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	rs.mu.Lock()
	rs.board, rs.cancel = board, cancel
	rs.mu.Unlock()
	rs.runs.Add(2)
	go func() {
		defer rs.runs.Done()
		_ = copier.Run(ctx)
	}()
	go func() {
		defer rs.runs.Done()
		h.keepBoard(ctx, board)
	}()
	return nil
}

// keepBoard keeps this custodian's board until ctx ends: at every poll it
// asks each server and each custodian whose question is due (failover.
// Board.Tend), and once ctx has ended it waits for the questions on their
// way.
func (h *custodianHost) keepBoard(ctx context.Context, board *failover.Board) {
	defer board.Wait()
	for {
		board.Tend(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(h.ring.poll):
		}
	}
}

// boardNow is the board this machine keeps; nil before it holds a place in
// the set.
func (rs *ringSide) boardNow() *failover.Board {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.board
}

// close stops the console, the board's questions and the copier, and waits
// for them.
func (rs *ringSide) close() {
	if rs.console != nil {
		rs.console.close()
	}
	rs.mu.Lock()
	cancel := rs.cancel
	rs.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	rs.runs.Wait()
}

// serveBoard gives this custodian's board to the custodian that asks
// (failover.Board.ServeBoard): 503 before it keeps one — a machine of the
// reserve that no re-dealing has brought in.
func (h *custodianHost) serveBoard(w http.ResponseWriter, r *http.Request) {
	board := h.ring.boardNow()
	if board == nil {
		http.Error(w, "this machine keeps no board yet: it holds no place in the custodians' set", http.StatusServiceUnavailable)
		return
	}
	board.ServeBoard(w, r)
}

// inForceSet is the set in force for this machine, as the keeper it answers
// with holds it (failover.Keeper.InForce): what its board holds a primary's
// words to. The policy's own before there is a keeper.
func (h *custodianHost) inForceSet() ([]failover.Custodian, failover.CustodianVerifiers) {
	if t := h.tendingNow(); t != nil {
		return t.keeper.InForce()
	}
	return h.pol.Custody.Custodians, h.keys.Verifiers
}

// fleetCopy is where this custodian keeps its copy of the outbox a fleet
// server has in a turn of the ring (failover.Config.Fleet): by the name of
// the chain, in its fleet directory. Empty for an index the fleet has not.
func (h *custodianHost) fleetCopy(server uint32, turn uint64) string {
	s, ok := h.pol.FleetServer(server)
	if !ok {
		return ""
	}
	_, id := s.SentinelKey()
	return filepath.Join(h.ring.dir, h.pol.RingChain(turn).Name(id))
}

// ringChain is the chain of a fleet server's sentinel in a turn of the
// ring.
type ringChain struct {
	server uint32
	turn   uint64
}

// chainsOf are the chains of the ring a custodian copies, as its log has the
// ring (ADR 0044, decision 7): of each turn whose move is done under this
// policy its primary's, which its closed keepers tend — the chains of the
// turns before, which nothing is sealed in any more, they tend from its own
// copy (custodianHost.chainsBefore) —; the primary's of the turn
// the ring is in; and every other server's of the turn after — the move
// may go to any of them, and what the custodian decides, follows and
// records of it it reads there.
func chainsOf(p failover.Policy, ring failover.Ring) []ringChain {
	out := make([]ringChain, 0, len(ring.Moves)+len(p.Fleet.Servers))
	for _, m := range ring.Moves {
		out = append(out, ringChain{server: m.From, turn: m.Turn})
	}
	out = append(out, ringChain{server: ring.Primary, turn: ring.Turn})
	for _, s := range p.Fleet.Servers {
		if s.Index != ring.Primary {
			out = append(out, ringChain{server: s.Index, turn: ring.Turn + 1})
		}
	}
	return out
}

// fleetChains are what the copier of this custodian copies, by its log as
// it stands (chainsOf), without the bundles. While another act has the log
// for longer than a moment they are the chains as the copier read the log
// last: it brings the heartbeats the custodian's word answers, and stands
// in no line for the log; what it copies decides nothing, and a move done
// meanwhile is read at the next pass. A log it cannot read is said, and
// nothing is copied that pass.
func (h *custodianHost) fleetChains() []copies.Chain {
	pr, err := h.ringProgress()
	h.ring.mu.Lock()
	switch {
	case err == nil:
		h.ring.last = pr.Ring
	case errors.Is(err, errLogTaken) && h.ring.last != nil:
		pr.Ring, err = h.ring.last, nil
	}
	h.ring.mu.Unlock()
	if err != nil {
		h.sayRing("copies", "this custodian copies nothing of the fleet this pass: its log could not be read", err)
		return nil
	}
	h.sayRing("copies", "", nil)
	var out []copies.Chain
	for _, c := range chainsOf(h.pol, *pr.Ring) {
		ch := h.ring.chains[c.server]
		ch.Of, ch.Dir = h.pol.RingChain(c.turn), h.fleetCopy(c.server, c.turn)
		out = append(out, ch)
	}
	return out
}

// copiesOf makes the places of this custodian's copies of the chains of
// the ring as its log has it (chainsOf): what reads one before its first
// file is copied there reads nothing, not an error. The copier makes them
// too, at its first pass over each.
func (h *custodianHost) copiesOf(ring failover.Ring) error {
	for _, c := range chainsOf(h.pol, ring) {
		if err := os.MkdirAll(h.fleetCopy(c.server, c.turn), 0o700); err != nil {
			return fmt.Errorf("failover: crosscloud.custody.keys_dir: the copy of the outbox fleet server %d has in turn %d: %w", c.server, c.turn, err)
		}
	}
	return nil
}

// sayRing says what the ring's side of this host could not do, and why, under
// a head: once each time the reason changes, as loud as that is (levelOf). Said
// of no error, it is forgotten.
func (h *custodianHost) sayRing(head, msg string, err error) {
	what := ""
	if err != nil {
		what = err.Error()
	}
	rs := h.ring
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.said[head] == what {
		return
	}
	rs.said[head] = what
	if err != nil {
		h.logger.Log(context.Background(), levelOf(err), msg, slog.String("why", logSafe(what)))
	}
}

// besideTheActs takes this custodian's log for a moment beside the acts that
// change it. The log is one handle's at a time. What holds the floor with
// the log open — a failover, for as long as it is carried out — has it taken
// through that handle (logOpen). With the floor free, by is given no handle
// and has the floor. Held by an act that has not opened it, or has closed
// it, it is looked at again in a moment — for no longer than the hearing
// waits for the floor (floorWait).
func (h *custodianHost) besideTheActs(by func(open *openLog) error) error {
	const look = 2 * time.Millisecond
	for waited, wait := time.Duration(0), h.floorWait(); ; waited += look {
		if lent, err := h.logOpen.with(by); lent {
			return err
		}
		if h.floor.TryLock() {
			defer h.floor.Unlock()
			return by(nil)
		}
		if waited >= wait {
			return errLogTaken
		}
		time.Sleep(look)
	}
}

// readLog is this custodian's log as it stands, for what reads it beside
// the acts that change it: its board, its copier and its console. With the
// floor free it is opened for the read alone. A board that cannot read the
// log counts nothing until it can (failover.BoardConfig.Events).
func (h *custodianHost) readLog() (events []audit_event.AuditEvent, err error) {
	err = h.besideTheActs(func(open *openLog) error {
		if open != nil {
			events, err = open.events()
		} else {
			events, err = readAuditEvents(h.cfg.CrossCloud, h.auditKeys)
		}
		return err
	})
	return events, err
}

// recordBeside puts one event on this custodian's log beside the acts that
// change it — what a person did at its console —, through the handle of a
// failover that has the log open, or with the log opened for it. The
// keepers of the tending are told, as they are of what a run records beside
// them (recordedBeside). While an act has the log for longer than a moment
// nothing is put there, and that is said (errLogTaken).
func (h *custodianHost) recordBeside(kind audit_event.Kind, payload []byte) error {
	err := h.besideTheActs(func(open *openLog) error {
		if open != nil {
			return open.record(kind, payload)
		}
		return h.onItsLog(func(_ []audit_event.AuditEvent, record func(audit_event.Kind, []byte) error) error {
			return record(kind, payload)
		})
	})
	if err == nil {
		h.recordedBeside()
	}
	return err
}

// ringProgress is how far this custodian's log has the ring (failover.
// ReadProgress), read beside the acts that change it (readLog).
func (h *custodianHost) ringProgress() (failover.Progress, error) {
	events, err := h.readLog()
	if err != nil {
		return failover.Progress{}, err
	}
	return failover.ReadProgress(h.pol, events)
}

// ringNow is how far this custodian's log has the ring, read once no other
// act on the log holds it for longer than a moment: what the custodian
// does next stands on it (failoverRun.turns, come), where its board and
// its copier count nothing that pass (readLog). Held, the log is looked at
// again at every poll, the wait said once; the wait ends with ctx.
func (h *custodianHost) ringNow(ctx context.Context, poll time.Duration) (failover.Progress, error) {
	for {
		pr, err := h.ringProgress()
		if !errors.Is(err, errLogTaken) {
			h.sayRing("progress", "", nil)
			return pr, err
		}
		h.sayRing("progress", "this custodian waits for its log: another act on it holds it; it reads the log again at the next poll", err)
		select {
		case <-ctx.Done():
			return failover.Progress{}, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// come is this machine taking its place in the set (seat), and keeping the
// turn the ring is in by its log (tendTurn), read once no other act holds
// the log (ringNow): as a custodian the policy names starts, and as a
// machine of the reserve comes in (startRing).
func (h *custodianHost) come(ctx context.Context, poll time.Duration) error {
	if err := h.seat(); err != nil {
		return err
	}
	pr, err := h.ringNow(ctx, poll)
	if err != nil {
		return err
	}
	return h.tendTurn(*pr.Ring)
}

// turnKeeper is the keeper of the chain of a turn of the ring as this host
// makes it (ADR 0044, decision 2): on the fleet server that is the primary
// in that turn, over this custodian's copy of the outbox the server's
// sentinel has in it, the sentinel's reports held to the server as the
// policy pins it.
func (h *custodianHost) turnKeeper(turn uint64, server uint32) failover.KeeperConfig {
	kc := h.keeperConfig()
	kc.Turn, kc.Server, kc.Outbox, kc.Anchors = &turn, server, h.fleetCopy(server, turn), h.ring.anchors
	return kc
}

// tendTurn makes this host the keeper of the turn the ring is in, as its
// log has the ring (ADR 0044, decisions 2 and 8): the keeper of that turn's
// chain, which gives the turn's primary this custodian's word and counts
// what the fleet holds whole by this machine's board (Held); and beside it,
// closed, the keeper of each turn whose move is done under this policy, and
// of each before the one the policy took the ring up in (chainsBefore),
// which count nothing — the keeper of the turn counts their keys with its
// own. Every keeper
// reads the one log, with the re-dealings on it; a machine of the reserve
// tends its place in every turn.
func (h *custodianHost) tendTurn(ring failover.Ring) error {
	board := h.ring.boardNow()
	if board == nil {
		return errors.New("failover: this machine keeps no board: it holds no place in the custodians' set")
	}
	if err := h.copiesOf(ring); err != nil {
		return err
	}
	kc := h.turnKeeper(ring.Turn, ring.Primary)
	kc.Held = board.HeldWhole
	closed := make([]failover.KeeperConfig, 0, len(ring.Moves))
	for _, m := range ring.Moves {
		cc := h.turnKeeper(m.Turn, m.From)
		cc.Closed = true
		closed = append(closed, cc)
	}
	before, err := h.chainsBefore(kc.Stop)
	if err != nil {
		return err
	}
	if err := h.take(kc, append(closed, before...)...); err != nil {
		return err
	}
	// What a failover of the turn holds the generation the server names to
	// is a keeper of the turn's chain of its own (holding).
	h.mu.Lock()
	h.primary, h.tendsPrimary = kc, true
	h.mu.Unlock()
	return nil
}

// tendAfter makes this host, while the move of the turn the ring is in is
// under way — this custodian's decision open, the restore on the server it
// went to confirmed —, the keeper of the turn after on that server (ADR
// 0044, decision 2): the server's sentinel seals its first generation under
// the words of as many custodians as give a key, and this keeper's word is
// the one this custodian answers with (word) until the move is on its log.
// The sentinel of the turn's primary is given it and takes none: the
// decision was taken against that primary. Nothing else is tended
// meanwhile — no key goes while a decision is open — and no round of a
// re-dealing is taken: this keeper holds a part of what the machine holds.
func (h *custodianHost) tendAfter(ring failover.Ring, to uint32) error {
	if err := h.copiesOf(ring); err != nil {
		return err
	}
	kc := h.turnKeeper(ring.Turn+1, to)
	t := &tending{host: h, after: true}
	kc.Acts, kc.Renews = t.acts, t.renews
	keeper, err := failover.NewKeeper(kc)
	if err != nil {
		return err
	}
	t.keeper = keeper
	h.mu.Lock()
	h.current = t
	h.mu.Unlock()
	return nil
}
