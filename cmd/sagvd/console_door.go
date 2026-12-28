// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
)

// The door of a console's listener (ADR 0039, ADR 0046): the certificate it
// shows, the people who may come in, and their invitations. Two houses have
// one — the authority's daemon (consoleServer), and a machine that keeps a
// fleet's keys (custodianConsole) —, and what a person finds behind the
// door is each house's own. Whoever comes shows an Ed25519 key of their own
// in the handshake, and is let in as who that key is: by the people list,
// or by the house, which may know somebody without it.

// ConsoleConfig is a console's listener. Empty ListenAddress: no listener.
type ConsoleConfig struct {
	// ListenAddress is where consoles connect. It may be off loopback:
	// the listener admits only keys on the people list and what an
	// invite's single-use code adds to it.
	ListenAddress string `json:"listen_address,omitempty"`
	// Dir holds people.json and the invites/ the operator made; and at the
	// daemon the listener's certificate and sealed key.
	Dir string `json:"dir,omitempty"`
}

// Enabled reports whether the listener is configured.
func (c ConsoleConfig) Enabled() bool { return c.ListenAddress != "" }

const (
	consoleMaxBody     = 64 << 10
	consoleInviteHours = 72
)

var consoleNameRE = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._'()-]{0,63}$`)

// consoleHouse is what a door asks of its house. It is asked with the
// door's lock held: what a house changes of its own under that lock, a
// person who joins at that moment waits for. Only knows is asked without it,
// of everybody who comes to the door.
type consoleHouse interface {
	// record puts what a person changes on the house's audit log. The
	// change takes effect once it is there.
	record(p console.ActionPayload) error
	// knows is the person the house lets in by their key, in hex, without
	// an invitation and without the people list.
	knows(keyHex string) (console.Person, bool)
	// stopHolder is the key, in hex, that signs the house's stop list;
	// empty while nobody holds it. Whoever holds it is not taken off the
	// people list, and nobody is while it cannot be told who does.
	stopHolder() (string, error)
	// stopFor gives the emergency stop to the owner who joins with that
	// key, while nobody holds it; nil where there is none to give. It is
	// theirs once the record says so, whatever comes of their joining.
	stopFor(owner ed25519.PublicKey) (give func())
}

// consoleDoor is the door of one house.
type consoleDoor struct {
	cfg   ConsoleConfig
	house consoleHouse
	clock shared_time.Clock
	log   *slog.Logger

	// mu is held by whoever changes the people list, the invites, or the
	// daemon's stop list, until the change is on the record and in its file.
	mu sync.Mutex
	// people is the people list in force: nobody changes it, and another takes
	// its place, under mu. Whoever comes to the door is looked up in it and
	// waits for nobody: a stop does not stand behind the changes of others
	// that wait for a custodian's log.
	people atomic.Pointer[[]console.Person]

	// joining has whose joining this run of the program has put on the record, by
	// the pass, where the person is not on the list yet: they come again for as
	// long as the disk does not take it, and are recorded once. mu is held.
	joining map[string]string

	// faults is what the log was told of what this machine could not do, by
	// the code of the answer (fault).
	faults trouble.Kinds

	// cert is what the listener shows, and what a person's console knows the
	// house by. The house gives it before it opens the door.
	cert     tls.Certificate
	listener net.Listener
	server   *http.Server
}

// newConsoleDoor is the door of that house, with the people list in its
// directory. A house does not start on a door it cannot open.
func newConsoleDoor(cfg ConsoleConfig, house consoleHouse, clock shared_time.Clock, logger *slog.Logger) (*consoleDoor, error) {
	if err := os.MkdirAll(filepath.Join(cfg.Dir, "invites"), 0o700); err != nil {
		return nil, fmt.Errorf("sagvd: console.dir: %w", err)
	}
	people, err := peopleOf(cfg)
	if err != nil {
		return nil, err
	}
	d := &consoleDoor{cfg: cfg, house: house, clock: clock, log: logger, joining: map[string]string{}}
	d.people.Store(&people)
	return d, nil
}

// peopleOf is the people list that a console keeps in its directory: empty
// before anybody has joined.
func peopleOf(cfg ConsoleConfig) (people []console.Person, err error) {
	raw, err := os.ReadFile(peoplePath(cfg))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &people)
	}
	if err != nil {
		return nil, fmt.Errorf("sagvd: console people list: %w", err)
	}
	return people, nil
}

func peoplePath(cfg ConsoleConfig) string { return filepath.Join(cfg.Dir, "people.json") }

func (d *consoleDoor) invitePath(code string) string {
	return filepath.Join(d.cfg.Dir, "invites", console.InviteKey(code)+".json")
}

// writeConsoleFile writes a file whole or not at all.
func writeConsoleFile(path string, data []byte, mode os.FileMode) error {
	if err := durable.Replace(path, data, mode); err != nil {
		return fmt.Errorf("sagvd: console: write %s: %w", path, err)
	}
	return nil
}

// inPlace is the error of writeConsoleFile to whoever goes by what stands under
// the name: a file that is there is written, though the disk did not say that it
// keeps it. The log is told that a power cut may bring back the one before.
func inPlace(err error, log *slog.Logger) error {
	var unsynced *durable.Unsynced
	if !errors.As(err, &unsynced) {
		return err
	}
	log.Warn("sagvd console: a power cut may undo what was written", "err", err.Error())
	return nil
}

// entrance is the door's own addresses: the way in, and what an owner does
// with the people list. The house adds what is behind it, and serves both.
func (d *consoleDoor) entrance() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/console/join", d.handleJoin)
	mux.HandleFunc("GET /v1/console/people", d.listed(console.RoleOwner, d.handlePeople))
	mux.HandleFunc("POST /v1/console/invites", d.listed(console.RoleOwner, d.handleInvite))
	mux.HandleFunc("POST /v1/console/people/remove", d.listed(console.RoleOwner, d.handleRemove))
	return mux
}

// serve binds the listener and answers by mux.
func (d *consoleDoor) serve(mux *http.ServeMux) error {
	ln, err := net.Listen("tcp", d.cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("sagvd: console listen %q: %w", d.cfg.ListenAddress, err)
	}
	d.listener = tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{d.cert},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS13,
	})
	d.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: idle.Server}
	go func() {
		if err := d.server.Serve(d.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.log.Error("sagvd console listener stopped", "err", err.Error())
		}
	}()
	d.log.Info("sagvd console listener", "address", d.listener.Addr().String(), "people", len(*d.people.Load()))
	return nil
}

// Addr is the bound address.
func (d *consoleDoor) Addr() string {
	if d.listener == nil {
		return ""
	}
	return d.listener.Addr().String()
}

// Close stops the listener.
func (d *consoleDoor) Close(ctx context.Context) error {
	if d.server == nil {
		return nil
	}
	return d.server.Shutdown(ctx)
}

func consoleError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, console.ErrorBody{Code: code, Message: message})
}

// fault answers for what this machine could not do, for a reason of its own.
// Whoever asked is told what, and to have the machine looked at: the reason is
// in its log. A program may ask again every second for as long as it stands:
// it is said the first few times, and then once a minute (trouble.Kinds).
func (d *consoleDoor) fault(w http.ResponseWriter, status int, code, message string, err error) {
	consoleError(w, status, code, message)
	if d.faults.New(code, err.Error(), d.clock.Now()) {
		say := d.log.Error
		if errors.Is(err, errLogTaken) { // it is free again once the act that has it is over
			say = d.log.Warn
		}
		say("sagvd console: this machine could not do what it was asked", "code", code, "err", err.Error())
	}
}

// refuse tells a person why nothing was done with their stop list, or why
// nothing is done that rests on one.
func (d *consoleDoor) refuse(w http.ResponseWriter, r *stopRefused) {
	if r.why != nil {
		d.fault(w, r.status, r.code, r.message, r.why)
		return
	}
	consoleError(w, r.status, r.code, r.message)
}

// callerKey is the Ed25519 key the caller proved it holds in the handshake.
func callerKey(r *http.Request) (ed25519.PublicKey, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, false
	}
	pub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return pub, ok
}

// letsIn is the person the house, or the people list, lets in by that key
// now: one whose time on the list has run out is let in no more.
func (d *consoleDoor) letsIn(keyHex string) (console.Person, bool) {
	if p, ok := d.house.knows(keyHex); ok {
		return p, true
	}
	now := d.clock.Now()
	for _, p := range *d.people.Load() {
		if p.PublicKeyHex == keyHex && (p.ExpiresAt == nil || !now.After(*p.ExpiresAt)) {
			return p, true
		}
	}
	return console.Person{}, false
}

// admits says whether the door lets in whoever has that key now, with at least
// min, and tells them where it does not. Whoever has sent all that they ask for,
// and has waited for their turn, is asked about once more before it is done: the
// list may be another by then, and they may be off it.
func (d *consoleDoor) admits(w http.ResponseWriter, keyHex string, min console.Role) (p console.Person, ok bool) {
	if p, ok = d.letsIn(keyHex); !ok {
		consoleError(w, http.StatusForbidden, "not_listed", "this key is not on the people list")
	} else if ok = p.Role.Allows(min); !ok {
		consoleError(w, http.StatusForbidden, "role_refused", "this person's role does not allow it")
	}
	return p, ok
}

// listed admits a caller the house or the people list knows, with at least
// min.
func (d *consoleDoor) listed(min console.Role, h func(http.ResponseWriter, *http.Request, console.Person)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pub, ok := callerKey(r)
		if !ok {
			consoleError(w, http.StatusForbidden, "key_required", "this console needs an Ed25519 key")
			return
		}
		if p, ok := d.admits(w, console.PublicKeyHex(pub), min); ok {
			h(w, r, p)
		}
	}
}

func decodeConsole(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, consoleMaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		consoleError(w, http.StatusBadRequest, "decode_body", "not one JSON object of this request's shape")
		return false
	}
	return true
}

// decodeChallenge is the number a person's console asks with, which the
// answer is bound to.
func decodeChallenge(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	var req console.CheckRequest
	if !decodeConsole(w, r, &req) {
		return nil, false
	}
	challenge, err := hex.DecodeString(req.NonceHex)
	if err != nil || len(challenge) != console.NonceBytes {
		consoleError(w, http.StatusBadRequest, "nonce_invalid", "the challenge must be 32 bytes of hex")
		return nil, false
	}
	return challenge, true
}

// onRecord puts what a person changes on the house's audit log before it
// takes effect. Where it cannot, it tells the person so, and nothing is
// changed.
func (d *consoleDoor) onRecord(w http.ResponseWriter, p console.ActionPayload) bool {
	p.Schema = console.ActionSchema
	if err := d.house.record(p); err != nil {
		d.fault(w, http.StatusServiceUnavailable, "audit_unavailable", "the record could not be written, so nothing was changed", err)
		return false
	}
	return true
}

// handleJoin redeems a pass: the caller's key goes on the list under the
// name and role the invite says, in place of an entry of that key whose time
// has run out, and the code is dead. What else an owner who joins is given is
// the house's (consoleHouse.stopFor).
func (d *consoleDoor) handleJoin(w http.ResponseWriter, r *http.Request) {
	pub, ok := callerKey(r)
	if !ok {
		consoleError(w, http.StatusForbidden, "key_required", "this console needs an Ed25519 key")
		return
	}
	var req console.JoinRequest
	if !decodeConsole(w, r, &req) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	keyHex := console.PublicKeyHex(pub)
	path := d.invitePath(req.Code)
	if p, ok := d.letsIn(keyHex); ok && p.Role != console.RolePeer {
		// They are in already and stay as they are. A pass that was not used
		// yet is used up all the same: whoever else read it could come in. A
		// server is in for a time, and a new code gives it a new one: below.
		err := os.Remove(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			d.fault(w, http.StatusInternalServerError, "invite_not_consumed", "the pass could not be used up", err)
			return
		}
		used := err == nil
		writeJSON(w, http.StatusOK, console.JoinResponse{Person: p, UsedUp: &used})
		return
	}
	inv, err := readInvite(path)
	if errors.Is(err, fs.ErrNotExist) {
		consoleError(w, http.StatusForbidden, "invite_unknown", "this pass is not known or was used already")
		return
	}
	if err != nil {
		d.fault(w, http.StatusInternalServerError, "invite_unreadable", "the invite on the server cannot be read", err)
		return
	}
	now := d.clock.Now()
	if now.After(inv.ExpiresAt) {
		_ = os.Remove(path)
		delete(d.joining, path)
		consoleError(w, http.StatusForbidden, "invite_expired", "this pass has expired")
		return
	}
	var giveStop func()
	if inv.Role == console.RoleOwner {
		giveStop = d.house.stopFor(pub)
	}
	person := console.Person{Name: inv.Name, Role: inv.Role, PublicKeyHex: keyHex, AddedAt: now.UTC()}
	if inv.Role == console.RolePeer {
		expires := inv.ExpiresAt
		person.ExpiresAt = &expires
	}
	if giveStop != nil || d.joining[path] != keyHex {
		if !d.onRecord(w, console.ActionPayload{Action: console.ActionPersonJoined, Person: person.Name, ByKeyHex: keyHex, Role: person.Role, PublicKeyHex: keyHex, HoldsStop: giveStop != nil}) {
			return
		}
		d.joining[path] = keyHex
	}
	if giveStop != nil {
		giveStop()
	}
	// The pass is put where it opens nothing before the person is on the list. Where the list is not written
	// nobody has come in by it, and it is put back.
	aside := filepath.Join(filepath.Dir(path), "aside")
	if err := os.Rename(path, aside); err != nil {
		d.fault(w, http.StatusInternalServerError, "invite_not_consumed", "the pass could not be used up", err)
		return
	}
	people := append(slices.DeleteFunc(slices.Clone(*d.people.Load()), func(p console.Person) bool { return p.PublicKeyHex == keyHex }), person)
	if err := d.savePeople(people); err != nil {
		d.fault(w, http.StatusInternalServerError, "people_not_written", "the people list could not be written", errors.Join(err, os.Rename(aside, path)))
		return
	}
	d.people.Store(&people)
	delete(d.joining, path)
	_ = os.Remove(aside) // where it stays, the next pass takes its place
	d.log.Info("sagvd console: a person joined", "name", logSafe(person.Name), "role", string(person.Role), "holds_stop", giveStop != nil)
	used := true
	writeJSON(w, http.StatusOK, console.JoinResponse{Person: person, UsedUp: &used})
}

// readInvite is the invite in that file. An error that is no fs.ErrNotExist
// names the file: it is there, or may be, and cannot be read.
func readInvite(path string) (inv console.Invite, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return inv, err
	}
	if err := json.Unmarshal(raw, &inv); err != nil {
		return inv, fmt.Errorf("%s: %w", path, err)
	}
	if !inv.Role.Valid() {
		return inv, fmt.Errorf("%s: it names the role %q", path, inv.Role)
	}
	return inv, nil
}

// takesStop answers whoever brings a stop list to the house, which takes it.
// The answer has the list in it, and is written once the house is done: for as
// long as whoever asked is reading, it keeps nobody waiting.
func (d *consoleDoor) takesStop(take func(p console.Person, raw []byte) (console.StopState, *stopRefused)) func(http.ResponseWriter, *http.Request, console.Person) {
	return func(w http.ResponseWriter, r *http.Request, p console.Person) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, consoleMaxBody))
		if err != nil {
			consoleError(w, http.StatusBadRequest, "decode_body", "the list is too long")
			return
		}
		now, refused := take(p, raw)
		if refused != nil {
			d.refuse(w, refused)
			return
		}
		writeJSON(w, http.StatusOK, now)
	}
}

func (d *consoleDoor) savePeople(people []console.Person) error {
	raw, err := json.MarshalIndent(people, "", "  ")
	if err != nil {
		return err
	}
	return inPlace(writeConsoleFile(peoplePath(d.cfg), append(raw, '\n'), 0o600), d.log)
}

// handlePeople is the people list, to an owner: who came in, as what, and
// by which key each is taken off it.
func (d *consoleDoor) handlePeople(w http.ResponseWriter, _ *http.Request, _ console.Person) {
	writeJSON(w, http.StatusOK, console.PeopleList{People: append([]console.Person{}, *d.people.Load()...)})
}

// handleInvite makes a single-use code for a new person.
func (d *consoleDoor) handleInvite(w http.ResponseWriter, r *http.Request, p console.Person) {
	var req console.InviteRequest
	if !decodeConsole(w, r, &req) {
		return
	}
	if !consoleNameRE.MatchString(req.Name) || !req.Role.Valid() {
		consoleError(w, http.StatusBadRequest, "invite_invalid", "a name of up to 64 letters and a role of viewer, operator or owner")
		return
	}
	hours := req.Hours
	if hours <= 0 || hours > 24*30 {
		hours = consoleInviteHours
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		d.fault(w, http.StatusInternalServerError, "invite_not_made", "no randomness", err)
		return
	}
	code := hex.EncodeToString(buf)
	inv := console.Invite{Name: req.Name, Role: req.Role, ExpiresAt: d.clock.Now().UTC().Add(time.Duration(hours) * time.Hour)}
	raw, err := json.Marshal(inv)
	if err != nil {
		d.fault(w, http.StatusInternalServerError, "invite_not_made", "the invite could not be encoded", err)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.admits(w, p.PublicKeyHex, console.RoleOwner)
	if !ok || !d.onRecord(w, console.ActionPayload{Action: console.ActionInviteMade, Person: p.Name, ByKeyHex: p.PublicKeyHex, Role: req.Role, Subject: req.Name}) {
		return
	}
	if err := inPlace(writeConsoleFile(d.invitePath(code), raw, 0o600), d.log); err != nil {
		d.fault(w, http.StatusInternalServerError, "invite_not_made", "the invite could not be written", err)
		return
	}
	writeJSON(w, http.StatusOK, console.InviteResponse{Code: code, ExpiresAt: inv.ExpiresAt})
}

// handleRemove takes a person off the list. The holder of the emergency stop
// cannot be removed here: their key signs the stop list.
func (d *consoleDoor) handleRemove(w http.ResponseWriter, r *http.Request, p console.Person) {
	var req console.RemoveRequest
	if !decodeConsole(w, r, &req) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.admits(w, p.PublicKeyHex, console.RoleOwner)
	if !ok {
		return
	}
	holder, err := d.house.stopHolder()
	switch {
	case err != nil:
		d.refuse(w, stopKeyUnreadable(err))
		return
	case holder != "" && holder == req.PublicKeyHex:
		consoleError(w, http.StatusConflict, "holder_not_removed", "this person holds the emergency stop")
		return
	}
	in := *d.people.Load()
	idx := slices.IndexFunc(in, func(q console.Person) bool { return q.PublicKeyHex == req.PublicKeyHex })
	if idx < 0 {
		consoleError(w, http.StatusNotFound, "not_listed", "no such person")
		return
	}
	if !d.onRecord(w, console.ActionPayload{Action: console.ActionPersonRemoved, Person: p.Name, ByKeyHex: p.PublicKeyHex, Role: in[idx].Role, Subject: in[idx].Name, PublicKeyHex: req.PublicKeyHex}) {
		return
	}
	people := slices.Delete(slices.Clone(in), idx, idx+1)
	if err := d.savePeople(people); err != nil {
		d.fault(w, http.StatusInternalServerError, "people_not_written", "the people list could not be written", err)
		return
	}
	d.people.Store(&people)
	writeJSON(w, http.StatusOK, map[string]int{"people": len(people)})
}
