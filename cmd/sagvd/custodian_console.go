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
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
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
	// a file beside (unrecordedPath) until they are.
	stopMu     sync.Mutex
	unrecorded []console.ActionPayload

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
// stop a console before it put in force and did not get on the record is
// taken up.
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
	operator, err := operatorKey(h.stop.cfg, h.stop.pol)
	if err != nil {
		return nil, err
	}
	if operator.Suite != crypto.SuiteEd25519 {
		return nil, fmt.Errorf("the operator's key is of suite %s, and whoever comes to a console shows an Ed25519 key (ADR 0039): nobody could come in as the operator", operator.Suite)
	}
	if c.consoleDoor, err = newConsoleDoor(h.cfg.CrossCloud.Custody.Console, c, h.clock, h.logger); err != nil {
		return nil, err
	}
	if c.cert, err = c.certificate(); err != nil {
		return nil, err
	}
	if err := c.takeUp(); err != nil {
		return nil, err
	}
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
	mux.HandleFunc("PUT /v1/console/stop", c.listed(console.RoleOwner, c.handleStop))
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
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return c.host.recordBeside(audit_event.KindConsoleAction, raw)
}

// knows implements consoleHouse: the holder of the operator's key is an
// owner, by the name the policy and the stop list are signed under.
func (c *custodianConsole) knows(keyHex string) (console.Person, bool) {
	if keyHex != c.stopHolder() {
		return console.Person{}, false
	}
	return console.Person{Name: c.host.stop.cfg.KeyID, Role: console.RoleOwner, PublicKeyHex: keyHex}, true
}

// stopHolder implements consoleHouse: the operator.
func (c *custodianConsole) stopHolder() string { return stopHolderOf(c.host.stop.cfg) }

// stopFor implements consoleHouse: a custodian does not start without the
// operator's key, so there is no stop to give.
func (c *custodianConsole) stopFor(ed25519.PublicKey) func() error { return nil }

// handleFleet is what this machine knows of the fleet, given to one
// person's question (failover.FleetView).
func (c *custodianConsole) handleFleet(w http.ResponseWriter, r *http.Request, p console.Person) {
	nonce, ok := decodeChallenge(w, r)
	if !ok {
		return
	}
	view, err := c.view(failover.ConsoleAsk{Asker: p.PublicKeyHex, Nonce: nonce})
	if err != nil {
		c.host.sayRing("console", "this machine could not tell a person of the fleet", err.Error())
		consoleError(w, http.StatusServiceUnavailable, "fleet_untold", "this machine cannot tell of the fleet now: "+err.Error())
		return
	}
	c.host.sayRing("console", "", "")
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
	if _, raw, err := c.host.stop.read(); err != nil {
		stop.Error = err.Error()
	} else {
		stop.List = raw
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
			return ringTold{}, errors.New("failover: this custodian has not taken its place in the ring yet")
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

// handleStop takes a stop list the operator signed on their own computer,
// and puts it where everything on this host reads it: its releases, its
// keepers, its hearing, and the words that carry it to the fleet's
// sentinels. The machine cannot make such a list itself (ADR 0010).
//
// A stop is in force first, and on the record after (takeStop): the log may
// be another act's for longer than a moment, and nothing keeps a stop back.
// Any other list is on the record first, as everything else a person changes
// is (takeNext). The list in force, brought again, is taken as what it is: a
// console sends a list until every machine has it.
func (c *custodianConsole) handleStop(w http.ResponseWriter, r *http.Request, p console.Person) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, consoleMaxBody))
	if err != nil {
		consoleError(w, http.StatusBadRequest, "decode_body", "the list is too long")
		return
	}
	c.stopMu.Lock()
	defer c.stopMu.Unlock()
	stop := c.host.stop
	list, err := stop.verify(raw)
	if err != nil {
		consoleError(w, http.StatusForbidden, "list_refused", "this list is not signed by the operator of this fleet")
		return
	}
	cur, _, err := stop.read()
	switch {
	case err != nil:
		// Nothing is released while the list in force cannot be read (ADR
		// 0010); one taken over it could be older than one this host went
		// by, and would leave out what it revokes and removes.
		consoleError(w, http.StatusConflict, "list_unreadable", fmt.Sprintf("the stop list in force cannot be read, and nothing is released while it cannot: restore it on the machine (%v)", err))
		return
	case list.Serial == cur.Serial && bytes.Equal(list.Digest(), cur.Digest()):
		c.answerStop(w)
		return
	case list.Serial <= cur.Serial:
		consoleError(w, http.StatusConflict, "list_old", fmt.Sprintf("this list's number %d is not newer than the one in force (%d)", list.Serial, cur.Serial))
		return
	}
	take := c.takeNext
	if list.StopAll {
		take = c.takeStop
	}
	if !take(w, stopAction(p, list, raw), raw) {
		return
	}
	now := c.answerStop(w)
	c.log.Info("sagvd console: the stop list changed", "person", logSafe(p.Name), "serial", now.Serial, "stop_all", now.StopAll)
}

// takeStop puts a stop in force, and on the record after. It is noted
// beside before it is in force (note), so that a process that ends between
// the two leaves the console after it what to record (takeUp).
func (c *custodianConsole) takeStop(w http.ResponseWriter, done console.ActionPayload, raw []byte) bool {
	done.Schema = console.ActionSchema
	noted := append(slices.Clone(c.unrecorded), done)
	if err := c.note(noted); err != nil {
		c.log.Error("sagvd console: a stop goes into force with no note beside it: it is on the record only if this process puts it there", "err", err.Error())
	}
	if !c.putInForce(w, raw) {
		_ = c.note(c.unrecorded)
		return false
	}
	c.unrecorded = noted
	if err := c.recordStops(); err != nil {
		c.log.Warn("sagvd console: a stop is in force and not on the record yet: it is put there once the log is free", "stops", len(c.unrecorded), "why", err.Error())
	}
	return true
}

// takeNext puts any other list on the record — after the stops it lifts —,
// and in force after.
func (c *custodianConsole) takeNext(w http.ResponseWriter, done console.ActionPayload, raw []byte) bool {
	if err := c.recordStops(); err != nil {
		consoleError(w, http.StatusServiceUnavailable, "audit_unavailable", "the record could not be written, so nothing was changed")
		return false
	}
	return c.onRecord(w, done) && c.putInForce(w, raw)
}

// putInForce writes a list where this host reads the one in force.
func (c *custodianConsole) putInForce(w http.ResponseWriter, raw []byte) bool {
	if err := writeConsoleFile(c.host.stop.cfg.ListPath, raw, 0o644); err != nil {
		c.log.Error("sagvd console: a stop list was not written", "err", err.Error())
		consoleError(w, http.StatusInternalServerError, "list_not_written", "the list could not be written")
		return false
	}
	return true
}

// answerStop answers with the list in force as this host reads it now, and
// returns what it answered: nothing when the list does not read back.
func (c *custodianConsole) answerStop(w http.ResponseWriter) console.StopState {
	list, raw, err := c.host.stop.read()
	if err != nil {
		consoleError(w, http.StatusInternalServerError, "list_unreadable", "the list was written and does not read back")
		return console.StopState{}
	}
	now := console.StopState{HolderPublicKeyHex: c.stopHolder(), KeyID: c.host.stop.cfg.KeyID,
		Serial: list.Serial, StopAll: list.StopAll, Reason: list.Reason, IssuedAt: list.IssuedAt, List: raw}
	writeJSON(w, http.StatusOK, now)
	return now
}

func (c *custodianConsole) unrecordedPath() string {
	return filepath.Join(c.cfg.Dir, "stops-unrecorded.json")
}

// note keeps the stops that are not on the record yet beside the people
// list, so that a console after this one records them.
func (c *custodianConsole) note(stops []console.ActionPayload) error {
	if len(stops) == 0 {
		if err := os.Remove(c.unrecordedPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(stops)
	if err != nil {
		return err
	}
	return writeConsoleFile(c.unrecordedPath(), append(raw, '\n'), 0o600)
}

// recordStops puts the stops noted on the record, in their order, and takes
// each off the notes once it is there.
func (c *custodianConsole) recordStops() error {
	for len(c.unrecorded) > 0 {
		if err := c.record(c.unrecorded[0]); err != nil {
			return err
		}
		c.unrecorded = c.unrecorded[1:]
		if err := c.note(c.unrecorded); err != nil {
			c.log.Error("sagvd console: a stop is on the record, and its note is still beside", "err", err.Error())
		}
	}
	return nil
}

// keepRecording records the stops that could not be recorded when they came
// into force, until ctx ends.
func (c *custodianConsole) keepRecording(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(consoleLogEvery):
		}
		c.stopMu.Lock()
		if n := len(c.unrecorded); n > 0 && c.recordStops() == nil {
			c.log.Info("sagvd console: the stops in force are on the record", "stops", n)
		}
		c.stopMu.Unlock()
	}
}

// takeUp reads the notes a console before this one left: the stops it put in
// force and did not get on the record. One the log has is not recorded
// again, and one that never came into force — the process ended between its
// note and its list — is forgotten.
func (c *custodianConsole) takeUp() error {
	raw, err := os.ReadFile(c.unrecordedPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var noted []console.ActionPayload
	if err == nil {
		err = json.Unmarshal(raw, &noted)
	}
	if err != nil {
		return fmt.Errorf("the stops that are not on the record yet: %w", err)
	}
	inForce, listRaw, err := c.host.stop.read()
	if err != nil {
		return err
	}
	events, err := c.host.readLog()
	if err != nil {
		return err
	}
	onRecord := map[string]bool{}
	for _, e := range events {
		var p console.ActionPayload
		if e.Kind == audit_event.KindConsoleAction && json.Unmarshal(e.Payload, &p) == nil && p.ListSHA256 != "" {
			onRecord[p.ListSHA256] = true
		}
	}
	in := stopAction(console.Person{}, inForce, listRaw).ListSHA256
	for _, s := range noted {
		switch {
		case onRecord[s.ListSHA256]:
		case s.Serial < inForce.Serial || s.ListSHA256 == in:
			c.unrecorded = append(c.unrecorded, s)
		default:
			c.log.Warn("sagvd console: a stop was brought and never came into force", "person", logSafe(s.Person), "serial", s.Serial)
		}
	}
	return c.note(c.unrecorded)
}
