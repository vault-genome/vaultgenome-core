// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The console of a machine that keeps a fleet's keys: a custodian of the
// ring, or a machine of its reserve (ADR 0046). A person's console asks each
// of them what it knows of the fleet, and brings each the operator's stop
// list. It has an address of its own, beside the one the sentinels and the
// other custodians ask at, and answers for as long as the host does: through
// a move, and on a machine of the reserve before it has a place.
//
// The operator is an owner here with no invitation: the policy the machine
// stands under and the stop list are signed by that one key. Whoever else
// comes in was invited, as at the daemon's door.
//
// The console takes no part in what the custodian decides. What it tells it
// reads beside the custodian's acts, and it changes two things: its people,
// and the stop list the custodian goes by.

// custodianConsole is a custodian's host behind the door of its console.
type custodianConsole struct {
	*consoleDoor
	host *custodianHost
	// me is this machine as the policy names it: a custodian in its own
	// place, or a machine of the reserve in none.
	me failover.Custodian

	// last is what the console counted last of the ring, counted when it last
	// tried to, and uncounted why that try failed (tell).
	countMu   sync.Mutex
	last      ringTold
	triedAt   time.Time
	uncounted error

	// stopMu is held while the stop list is changed here. unrecorded are the
	// stops in force that are not on the record yet, in their order: kept in
	// a file beside (note) until they are. untaken is what the log was told of
	// why the record does not take them, and unnoted of why the disk does not
	// take the note.
	stopMu           sync.Mutex
	unrecorded       []console.ActionPayload
	untaken, unnoted trouble.Said
	// recorded is the number of a list that the record names, and no stop above
	// that one is known to be there: notRecorded is why. Whoever tells of it
	// waits for nobody who holds stopMu.
	recorded    atomic.Uint64
	notRecorded atomic.Pointer[string]

	ended context.CancelFunc
	runs  sync.WaitGroup
}

// ringTold is what a machine tells of its ring: as it counted it at a
// moment, by the board it kept then. A machine that has no place tells of
// none, and has no board.
type ringTold struct {
	at    time.Time
	board *failover.Board
	ring  failover.RingSeen
}

// consoleLogEvery is the least time between two readings of the log for the
// console, whoever asks: each verifies the log end to end. It is the time
// between two tries to record a stop, too. consoleOldest is how old a count
// the console tells while the log is another act's: from then on it says
// that it cannot tell.
const (
	consoleLogEvery = time.Second
	consoleOldest   = 15 * time.Second
)

// inItsFileAlone is why a stop is not on the record that nobody has taken up
// yet: it was put in its place by hand, or the disk took no more of it.
const inItsFileAlone = "nothing but its file has it"

// openConsole opens this machine's console, where its configuration has one.
func (h *custodianHost) openConsole() error {
	if !h.cfg.CrossCloud.Custody.Console.Enabled() {
		return nil
	}
	c, err := newCustodianConsole(h)
	if err != nil {
		return fmt.Errorf("failover: crosscloud.custody.console: %w", err)
	}
	if err := c.start(); err != nil {
		return fmt.Errorf("failover: crosscloud.custody.console: %w", err)
	}
	h.ring.console = c
	return nil
}

// newCustodianConsole is the console of a host that answers nobody yet. A
// stop that is in force here, or was, and did not get on the record is taken
// up, and is there before anybody is answered, where the disk takes it.
func newCustodianConsole(h *custodianHost) (*custodianConsole, error) {
	c := &custodianConsole{host: h}
	spare, inReserve := h.pol.ReserveFor(h.mat.EscrowPublic, h.mat.AuthoritySigningKeyID)
	if inReserve {
		c.me = spare
	} else {
		me, err := h.pol.CustodianFor(h.mat.EscrowPublic, h.mat.AuthoritySigningKeyID)
		if err != nil {
			return nil, err
		}
		c.me = *me
	}
	operator, _, err := h.stop.operator()
	if err != nil {
		return nil, err
	}
	if suite := operator.Key.Suite; suite != crypto.SuiteEd25519 {
		return nil, fmt.Errorf("the operator's key is of suite %s, and whoever comes to a console shows an Ed25519 key (ADR 0039): nobody could come in as the operator", suite)
	}
	if c.consoleDoor, err = newConsoleDoor(h.cfg.CrossCloud.Custody.Console, c, h.clock, h.logger); err != nil {
		return nil, err
	}
	if c.cert, err = c.certificate(); err != nil {
		return nil, err
	}
	c.recorded.Store(h.stop.recorded)
	c.waits(inItsFileAlone)
	if err := c.takeUpNoted(); err != nil {
		return nil, err
	}
	c.recordInForce()
	return c, nil
}

// certificate is what this console's listener shows. Its key is made anew at
// each start, and is nowhere but in this process. The machine issues the
// certificate itself, under the key the operator's policy names for it: by
// that key a person's console knows that it speaks to this machine, with
// nobody between, before it sends anything (failover.Policy.ConsoleIssuer).
func (c *custodianConsole) certificate() (tls.Certificate, error) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	der, err := failover.ConsoleCertificate(console.ServerName, public, c.me, c.host.sign)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// start opens the door, and has the custodian behind it.
func (c *custodianConsole) start() error {
	mux := c.entrance()
	mux.HandleFunc("POST "+console.FleetPath, c.listed(console.RoleViewer, c.handleFleet))
	mux.HandleFunc("PUT /v1/console/stop", c.listed(console.RoleOwner, c.takesStop(c.takeStop)))
	if err := c.serve(mux); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.ended = cancel
	c.runs.Add(1)
	go func() {
		defer c.runs.Done()
		c.keepRecording(ctx)
	}()
	return nil
}

// close stops answering, and waits for what is on its way, for two seconds at
// most.
func (c *custodianConsole) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = c.Close(ctx)
	c.ended()
	c.runs.Wait()
}

// record implements consoleHouse: on this custodian's own audit log, beside
// the acts that change it.
func (c *custodianConsole) record(p console.ActionPayload) error {
	raw, err := json.Marshal(c.host.stop.under(p))
	if err != nil {
		return err
	}
	return c.host.recordBeside(audit_event.KindConsoleAction, raw)
}

// knows implements consoleHouse: the holder of the operator's key is an
// owner, by the name the policy and the stop list are signed under.
func (c *custodianConsole) knows(keyHex string) (console.Person, bool) {
	operator, err := c.stopHolder()
	if err != nil || keyHex != operator {
		return console.Person{}, false
	}
	return console.Person{Name: c.host.stop.cfg.KeyID, Role: console.RoleOwner, PublicKeyHex: keyHex}, true
}

// stopHolder implements consoleHouse: the operator.
func (c *custodianConsole) stopHolder() (string, error) { return c.host.stop.holder() }

// stopFor implements consoleHouse: a custodian does not start without the
// operator's key, so there is no stop to give.
func (c *custodianConsole) stopFor(ed25519.PublicKey) func() { return nil }

// handleFleet is what this machine knows of the fleet, given to one
// person's question (failover.FleetView).
func (c *custodianConsole) handleFleet(w http.ResponseWriter, r *http.Request, p console.Person) {
	nonce, ok := decodeChallenge(w, r)
	if !ok {
		return
	}
	view, err := c.view(failover.ConsoleAsk{Asker: p.PublicKeyHex, Nonce: nonce})
	if err != nil {
		c.host.sayRing("console", "this machine could not tell a person of the fleet", err)
		consoleError(w, http.StatusServiceUnavailable, "fleet_untold", "this machine cannot tell of the fleet now: "+shared_errors.ForPeer(err))
		return
	}
	c.host.sayRing("console", "", nil)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(view)
}

// view is what this machine knows, signed for one question: the ring as the
// console counted it last (tell), and as they stand now the heartbeat its
// watch holds and the stop list the machine goes by.
func (c *custodianConsole) view(ask failover.ConsoleAsk) ([]byte, error) {
	told, err := c.tell()
	if err != nil {
		return nil, err
	}
	me, ring := c.me, (*failover.RingSeen)(nil)
	if told.board != nil {
		seen := told.board.Hears(told.ring, c.heard())
		me.Index, ring = told.board.Place(), &seen
	}
	var stop failover.StopSeen
	if now, err := c.host.stop.read(); err != nil {
		stop.Error = shared_errors.ForPeer(err)
	} else {
		stop.List, stop.NotRecorded = now.signed, c.lacks(now.list)
	}
	v, err := failover.SignFleetView(c.host.pol, ring, stop, ask, c.clock.Now(), me, c.host.sign)
	if err != nil {
		return nil, err
	}
	return failover.EncodeFleetView(v)
}

// tell is what this machine tells of its ring. It counts it anew once in
// consoleLogEvery at the most, whoever asks and however the last count
// ended. While an act has the log for longer than a moment the machine tells
// what it counted before that act, as of then, for no longer than
// consoleOldest.
func (c *custodianConsole) tell() (ringTold, error) {
	c.countMu.Lock()
	defer c.countMu.Unlock()
	if within(c.clock.Now(), c.triedAt, consoleLogEvery) {
		return c.told()
	}
	last, err := c.count()
	if err == nil {
		c.last = last
	}
	c.uncounted, c.triedAt = err, c.clock.Now()
	return c.told()
}

// told is the last count, while it may be told.
func (c *custodianConsole) told() (ringTold, error) {
	if c.uncounted == nil || errors.Is(c.uncounted, errLogTaken) && within(c.clock.Now(), c.last.at, consoleOldest) {
		return c.last, nil
	}
	return ringTold{}, c.uncounted
}

// within says whether now is less than that long after then: never before
// it, where the machine's clock was set back in between.
func within(now, then time.Time, less time.Duration) bool {
	ago := now.Sub(then)
	return ago >= 0 && ago < less
}

// heard is what this machine's watch held at its last look; nil while it
// watches nobody.
func (c *custodianConsole) heard() *failover.Heard {
	if w := c.host.ring.watch.Load(); w != nil {
		return w.Heard()
	}
	return nil
}

// count is the ring as this machine has it now: by its log, by its own
// board, and by what its watch holds of the turn's primary. A machine of the
// reserve that has no place among the custodians knows of no ring.
func (c *custodianConsole) count() (ringTold, error) {
	board := c.host.ring.boardNow()
	if board == nil {
		if c.me.Index != 0 {
			return ringTold{}, errNoPlaceYet
		}
		return ringTold{at: c.clock.Now()}, nil
	}
	events, err := c.host.readLog()
	if err != nil {
		return ringTold{}, err
	}
	seen, err := board.Seen(events, c.heard())
	if err != nil {
		return ringTold{}, err
	}
	return ringTold{at: c.clock.Now(), board: board, ring: seen}, nil
}

// takeStop takes a stop list from the operator (operatorStop.bring), and puts
// it where everything on this host reads it: its releases, its keepers, its
// hearing, and the words that carry it to the fleet's sentinels. The list in
// force, brought again, is taken as what it is: a console sends a list until
// every machine has it.
//
// In force it is from then on, whatever the disk takes of it. Whoever brought
// it is told what keeps it: that it is not on the record yet, though the note
// beside has it, and that it is not kept where neither does. A stop that its
// file alone has is undone by whoever puts the file before it back.
func (c *custodianConsole) takeStop(p console.Person, raw []byte) (now console.StopState, refused *stopRefused) {
	c.stopMu.Lock()
	defer c.stopMu.Unlock()
	c.takeUpInForce()
	list, again, refused := c.host.stop.bring(p, raw, c.beforeItIsInForce)
	if refused != nil {
		return now, refused
	}
	if !again {
		c.log.Info("sagvd console: the stop list changed", "person", logSafe(p.Name), "serial", list.Serial, "stop_all", list.StopAll)
	}
	unwritten := c.host.stop.putBack()
	kept, unrecorded := c.keepStops()
	why := errors.Join(unwritten, unrecorded)
	switch {
	case !kept && unwritten != nil:
		return now, &stopRefused{http.StatusInternalServerError, "stop_not_kept",
			"the stop is in force on this machine for as long as its custodian runs, and no longer: the disk took neither its file, nor its record, nor a note of it. The custodian goes on trying: bring the list again to see whether it is kept", why}
	case !kept:
		return now, &stopRefused{http.StatusInternalServerError, "stop_not_kept",
			"the stop is in force on this machine, and nothing but its file has it: the disk took neither its record nor a note of it. The custodian goes on trying: bring the list again to see whether it is kept", why}
	case unwritten != nil && unrecorded != nil:
		return now, &stopRefused{http.StatusInternalServerError, "list_not_written", "the stop is in force on this machine, its file could not be written, and it is not on the record yet", why}
	case unwritten != nil:
		return now, &stopRefused{http.StatusInternalServerError, "list_not_written", "the list is in force on this machine, and its file could not be written", why}
	}
	now = c.host.stop.state()
	now.NotRecorded = c.lacks(list)
	return now, nil
}

// lacks is why the record lacks the list in force, where that one is a stop;
// empty where it does not. Whoever puts the file before it back undoes a stop
// that the record lacks.
func (c *custodianConsole) lacks(inForce revocation.List) string {
	if !inForce.StopAll || inForce.Serial <= c.recorded.Load() {
		return ""
	}
	return *c.notRecorded.Load()
}

// beforeItIsInForce has a list on the record that a person brought: after the
// stops that it lifts, as everything else a person changes is. But for a stop,
// which is on the record after it is in force: the log may be another act's
// for longer than a moment, and nothing keeps a stop back. That one is noted
// beside, so that a process that ends in between leaves the console after it
// what to put in force and on the record (takeUpNoted).
func (c *custodianConsole) beforeItIsInForce(done console.ActionPayload) error {
	if !done.StopAll {
		if err := c.recordStops(); err != nil {
			return err
		}
		return c.record(done)
	}
	c.unrecorded = append(slices.Clone(c.unrecorded), done)
	c.waits("it came into force at this moment")
	_ = c.noteStops(false) // nor does the disk
	return nil
}

// waits says why the stops that are not on the record yet are not, and
// isRecorded that the record names the list of that number. stopMu is held.
func (c *custodianConsole) waits(why string) { c.notRecorded.Store(&why) }
func (c *custodianConsole) isRecorded(serial uint64) {
	c.recorded.Store(max(c.recorded.Load(), serial))
}

func (c *custodianConsole) unrecordedPath() string {
	return filepath.Join(c.cfg.Dir, "stops-unrecorded.json")
}

// note keeps the stops that are not on the record yet beside the people list,
// so that a console after this one records them: the lists alone, as the
// operator signed them.
func (c *custodianConsole) note(stops []console.ActionPayload) error {
	if len(stops) == 0 {
		if err := os.Remove(c.unrecordedPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	var lists [][]byte
	for _, s := range stops {
		lists = append(lists, s.List)
	}
	raw, err := json.Marshal(lists)
	if err != nil {
		return err
	}
	return inPlace(writeConsoleFile(c.unrecordedPath(), append(raw, '\n'), 0o600), c.log)
}

// recordStops puts the stops noted on the record, in their order, and takes
// each off the notes once it is there. Where the record does not take one, the
// log says why, once for as long as it is so, and once that it is over.
func (c *custodianConsole) recordStops() error {
	for len(c.unrecorded) > 0 {
		if err := c.record(c.unrecorded[0]); err != nil {
			c.waits(shared_errors.ForPeer(err))
			if c.untaken.New(err.Error(), c.clock.Now()) {
				c.log.Log(context.Background(), levelOf(err), "sagvd console: a stop is in force and not on the record yet: it is put there once the log takes it", "stops", len(c.unrecorded), "why", err.Error())
			}
			return err
		}
		c.isRecorded(c.unrecorded[0].Serial)
		c.unrecorded = c.unrecorded[1:]
		if err := c.note(c.unrecorded); err != nil {
			c.log.Error("sagvd console: a stop is on the record, and its note is still beside", "err", err.Error())
		}
	}
	c.waits(inItsFileAlone)
	if record, note := c.untaken.Over(), c.unnoted.Over(); record || note {
		c.log.Info("sagvd console: the stops in force are on the record")
	}
	return nil
}

// noteStops has the note beside have the stops in force that are not on the
// record yet. Where the disk does not take it the log says so, once for as long
// as that stands. Where it was missing, or is there again, it says that. stopMu
// is held.
func (c *custodianConsole) noteStops(missing bool) error {
	err := c.note(c.unrecorded)
	switch {
	case err != nil && c.unnoted.New(err.Error(), c.clock.Now()):
		c.log.Error("sagvd console: a stop in force has no note beside it: it is on the record only if this process puts it there", "err", err.Error())
	case err == nil && (c.unnoted.Over() || missing):
		c.log.Warn("sagvd console: the note of a stop that is not on the record yet is beside again: it was gone, or the disk had not taken it", "stops", len(c.unrecorded))
	}
	return err
}

// keepStops is recordStops for the stops in force. Where the log does not
// take them now the note beside keeps them: one that the disk did not take,
// or that somebody took away, is written again. kept says that the one or the
// other has them all, and err why the log has not: and why the note has not
// either, where neither does.
func (c *custodianConsole) keepStops() (kept bool, err error) {
	if err = c.recordStops(); c.noted() {
		return true, err
	}
	if failed := c.noteStops(true); failed != nil {
		return false, fmt.Errorf("%v; the note of it: %w", err, failed)
	}
	return true, err
}

// noted says whether the note beside has every stop that is not on the record
// yet.
func (c *custodianConsole) noted() bool {
	in, _ := c.readNote() // one that does not read has none
	return !slices.ContainsFunc(c.unrecorded, func(s console.ActionPayload) bool {
		return !slices.ContainsFunc(in, func(list []byte) bool { return bytes.Equal(list, s.List) })
	})
}

// readNote is the lists that the note has: none where there is no note.
func (c *custodianConsole) readNote() (lists [][]byte, err error) {
	raw, err := os.ReadFile(c.unrecordedPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &lists)
	}
	if err != nil {
		return nil, fmt.Errorf("the stops that are not on the record yet: %s: %w", c.unrecordedPath(), err)
	}
	return lists, nil
}

// keepRecording has the stops in force on the record until ctx ends, each once
// the disk takes it (recordInForce).
func (c *custodianConsole) keepRecording(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(consoleLogEvery):
		}
		c.recordInForce()
	}
}

// recordInForce puts the stops in force on the record that are not there:
// those that could not be recorded when they came into force, and one that is
// in its place and nowhere else.
func (c *custodianConsole) recordInForce() {
	c.stopMu.Lock()
	defer c.stopMu.Unlock()
	c.takeUpInForce()
	_, _ = c.keepStops() // what keeps one off the record, and its note off the disk, is in the log
}

// takeUpNoted takes up what a console before this one noted of the stops that
// it took and did not get on the record. The note goes with the last of them
// (recordStops), or here where it has none. A custodian starts whether or not
// the disk lets it go.
func (c *custodianConsole) takeUpNoted() error {
	noted, err := c.readNote()
	if noted == nil {
		return err
	}
	dropped, err := c.takeUp(false, noted...)
	if err != nil {
		return err
	}
	for _, why := range dropped {
		c.log.Warn("sagvd console: what was noted as a stop that is not on the record yet is none, and is dropped", "why", why.Error())
	}
	if len(c.unrecorded) == 0 {
		if err := c.note(nil); err != nil {
			c.log.Error("sagvd console: a note that has no stop to be recorded is still beside", "err", err.Error())
		}
	}
	return nil
}

// takeUpInForce takes up the stop that is in force here by its file alone. Where
// the log is another act's for now, the next look does it. stopMu is held.
func (c *custodianConsole) takeUpInForce() {
	now, _ := c.host.stop.read() // where that is no list, none is in force
	if c.lacks(now.list) == "" || slices.ContainsFunc(c.unrecorded, func(s console.ActionPayload) bool { return s.Serial >= now.list.Serial }) {
		return
	}
	dropped, err := c.takeUp(true, now.signed)
	c.host.sayRing("stop", "sagvd console: a stop is in force that nothing but its file has, and it could not be taken up yet", errors.Join(append(dropped, err)...))
}

// takeUp has the stops of those lists put in force and on their way to the
// record: those that were brought before this start, or one that was found in
// its place. A file is no more than whoever can write one here says: what goes
// on the record is what the operator signed, and only a stop that is newer
// than the newest list that is there, or on its way there. dropped is why each
// of the others is none.
func (c *custodianConsole) takeUp(found bool, lists ...[]byte) (dropped []error, err error) {
	says := "a stop that was brought before this start is taken up"
	if found {
		says = "a stop is in force that nothing but its file has, and is taken up"
	}
	holder, err := c.stopHolder()
	if err != nil {
		return nil, err
	}
	operator, _ := c.knows(holder)
	events, err := c.host.readLog()
	if err != nil {
		return nil, err
	}
	var before revocation.Newest // of those that the record holds whole
	for _, e := range events {
		if n := revocation.Named(e); n.Signed != nil {
			before.Take(n)
		}
	}
	c.isRecorded(before.Serial)
	for _, s := range c.unrecorded {
		before.Take(revocation.Newest{Serial: s.Serial, Signed: s.List})
	}
	stop := c.host.stop
	for _, raw := range lists {
		done, err := stop.takeUp(operator, raw, before)
		if err != nil {
			dropped = append(dropped, err)
			continue
		}
		before.Take(revocation.Newest{Serial: done.Serial, Signed: done.List})
		if err := stop.putBack(); err != nil {
			c.log.Error("sagvd console: the stop list in force was not written where it is kept", "err", err.Error())
		}
		c.log.Warn("sagvd console: "+says, "serial", done.Serial, "serial_in_force", stop.goesBy().Serial)
		done.Found = found
		c.unrecorded = append(c.unrecorded, done)
	}
	return dropped, nil
}
