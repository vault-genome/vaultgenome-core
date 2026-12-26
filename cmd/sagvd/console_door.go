// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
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
// door's lock held: what a house changes of its own behind the door, a
// person who comes in at that moment waits for.
type consoleHouse interface {
	// record puts what a person changes on the house's audit log. The
	// change takes effect once it is there.
	record(p console.ActionPayload) error
	// knows is the person the house lets in by their key, in hex, without
	// an invitation and without the people list.
	knows(keyHex string) (console.Person, bool)
	// stopHolder is the key, in hex, that signs the house's stop list;
	// empty while nobody holds it. Whoever holds it is not taken off the
	// people list.
	stopHolder() string
	// stopFor gives the emergency stop to the owner who joins with that
	// key, while nobody holds it; nil where there is none to give.
	stopFor(owner ed25519.PublicKey) (give func() error)
}

// consoleDoor is the door of one house.
type consoleDoor struct {
	cfg   ConsoleConfig
	house consoleHouse
	clock shared_time.Clock
	log   *slog.Logger

	mu     sync.Mutex // the people list and its file, the invites, the daemon's stop list
	people []console.Person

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
	d := &consoleDoor{cfg: cfg, house: house, clock: clock, log: logger}
	raw, err := os.ReadFile(d.peoplePath())
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("sagvd: console people list: %w", err)
	default:
		if err := json.Unmarshal(raw, &d.people); err != nil {
			return nil, fmt.Errorf("sagvd: console people list: %w", err)
		}
	}
	return d, nil
}

func (d *consoleDoor) peoplePath() string { return filepath.Join(d.cfg.Dir, "people.json") }

func (d *consoleDoor) invitePath(code string) string {
	return filepath.Join(d.cfg.Dir, "invites", console.InviteKey(code)+".json")
}

// writeConsoleFile writes a file whole or not at all.
func writeConsoleFile(path string, data []byte, mode os.FileMode) error {
	if err := replaceFile(path, data); err != nil {
		return fmt.Errorf("sagvd: console: write %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("sagvd: console: chmod %s: %w", path, err)
	}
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
	d.log.Info("sagvd console listener", "address", d.listener.Addr().String(), "people", len(d.people))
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

// callerKey is the Ed25519 key the caller proved it holds in the handshake.
func callerKey(r *http.Request) (ed25519.PublicKey, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, false
	}
	pub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return pub, ok
}

func (d *consoleDoor) lookup(pub ed25519.PublicKey) (console.Person, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.letsIn(console.PublicKeyHex(pub))
}

// letsIn is the person the house, or the people list, lets in by that key
// now: one whose time on the list has run out is let in no more. The door's
// lock is held.
func (d *consoleDoor) letsIn(keyHex string) (console.Person, bool) {
	if p, ok := d.house.knows(keyHex); ok {
		return p, true
	}
	now := d.clock.Now()
	for _, p := range d.people {
		if p.PublicKeyHex == keyHex && (p.ExpiresAt == nil || !now.After(*p.ExpiresAt)) {
			return p, true
		}
	}
	return console.Person{}, false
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
		p, ok := d.lookup(pub)
		if !ok {
			consoleError(w, http.StatusForbidden, "not_listed", "this key is not on the people list")
			return
		}
		if !p.Role.Allows(min) {
			consoleError(w, http.StatusForbidden, "role_refused", "this person's role does not allow it")
			return
		}
		h(w, r, p)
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
		consoleError(w, http.StatusServiceUnavailable, "audit_unavailable", "the record could not be written, so nothing was changed")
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
	if p, ok := d.letsIn(keyHex); ok {
		writeJSON(w, http.StatusOK, p)
		return
	}
	path := d.invitePath(req.Code)
	raw, err := os.ReadFile(path)
	if err != nil {
		consoleError(w, http.StatusForbidden, "invite_unknown", "this pass is not known or was used already")
		return
	}
	var inv console.Invite
	if err := json.Unmarshal(raw, &inv); err != nil || !inv.Role.Valid() {
		consoleError(w, http.StatusInternalServerError, "invite_unreadable", "the invite on the server cannot be read")
		return
	}
	now := d.clock.Now()
	if now.After(inv.ExpiresAt) {
		_ = os.Remove(path)
		consoleError(w, http.StatusForbidden, "invite_expired", "this pass has expired")
		return
	}
	var giveStop func() error
	if inv.Role == console.RoleOwner {
		giveStop = d.house.stopFor(pub)
	}
	person := console.Person{Name: inv.Name, Role: inv.Role, PublicKeyHex: keyHex, AddedAt: now.UTC()}
	if inv.Role == console.RolePeer {
		expires := inv.ExpiresAt
		person.ExpiresAt = &expires
	}
	if !d.onRecord(w, console.ActionPayload{Action: console.ActionPersonJoined, Person: person.Name, Role: person.Role, PublicKeyHex: keyHex, HoldsStop: giveStop != nil}) {
		return
	}
	if err := os.Remove(path); err != nil {
		consoleError(w, http.StatusInternalServerError, "invite_not_consumed", "the pass could not be used up")
		return
	}
	if giveStop != nil {
		if err := giveStop(); err != nil {
			d.log.Error("sagvd console: the operator key was not written", "err", err.Error())
			consoleError(w, http.StatusInternalServerError, "stop_key_not_written", "the emergency stop could not be given to this person")
			return
		}
	}
	people := append(slices.DeleteFunc(slices.Clone(d.people), func(p console.Person) bool { return p.PublicKeyHex == keyHex }), person)
	if err := d.savePeople(people); err != nil {
		consoleError(w, http.StatusInternalServerError, "people_not_written", "the people list could not be written")
		return
	}
	d.people = people
	d.log.Info("sagvd console: a person joined", "name", logSafe(person.Name), "role", string(person.Role), "holds_stop", giveStop != nil)
	writeJSON(w, http.StatusOK, person)
}

// stopHolderOf is the key, in hex, that signs a host's stop list; empty
// while there is none to read.
func stopHolderOf(cfg OperatorStopConfig) string {
	pub, err := loadSigningPublicKey(cfg.PublicKeyPath)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(pub.Bytes)
}

// stopAction is a stop list a person brought, as the record names it.
func stopAction(p console.Person, list revocation.List, raw []byte) console.ActionPayload {
	action := console.ActionStopLifted
	if list.StopAll {
		action = console.ActionStopSet
	}
	sum := sha256.Sum256(raw)
	return console.ActionPayload{Action: action, Person: p.Name, Role: p.Role,
		Serial: list.Serial, StopAll: list.StopAll, Reason: list.Reason, ListSHA256: hex.EncodeToString(sum[:])}
}

func (d *consoleDoor) savePeople(people []console.Person) error {
	raw, err := json.MarshalIndent(people, "", "  ")
	if err != nil {
		return err
	}
	return writeConsoleFile(d.peoplePath(), append(raw, '\n'), 0o600)
}

// handlePeople is the people list, to an owner: who came in, as what, and
// by which key each is taken off it.
func (d *consoleDoor) handlePeople(w http.ResponseWriter, _ *http.Request, _ console.Person) {
	d.mu.Lock()
	people := append([]console.Person{}, d.people...)
	d.mu.Unlock()
	writeJSON(w, http.StatusOK, console.PeopleList{People: people})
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
		consoleError(w, http.StatusInternalServerError, "invite_not_made", "no randomness")
		return
	}
	code := hex.EncodeToString(buf)
	inv := console.Invite{Name: req.Name, Role: req.Role, ExpiresAt: d.clock.Now().UTC().Add(time.Duration(hours) * time.Hour)}
	raw, err := json.Marshal(inv)
	if err != nil {
		consoleError(w, http.StatusInternalServerError, "invite_not_made", "the invite could not be encoded")
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.onRecord(w, console.ActionPayload{Action: console.ActionInviteMade, Person: p.Name, Role: req.Role, Subject: req.Name}) {
		return
	}
	if err := writeConsoleFile(d.invitePath(code), raw, 0o600); err != nil {
		consoleError(w, http.StatusInternalServerError, "invite_not_made", "the invite could not be written")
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
	if holder := d.house.stopHolder(); holder != "" && holder == req.PublicKeyHex {
		consoleError(w, http.StatusConflict, "holder_not_removed", "this person holds the emergency stop")
		return
	}
	idx := -1
	for i, q := range d.people {
		if q.PublicKeyHex == req.PublicKeyHex {
			idx = i
		}
	}
	if idx < 0 {
		consoleError(w, http.StatusNotFound, "not_listed", "no such person")
		return
	}
	if !d.onRecord(w, console.ActionPayload{Action: console.ActionPersonRemoved, Person: p.Name, Role: d.people[idx].Role, Subject: d.people[idx].Name, PublicKeyHex: req.PublicKeyHex}) {
		return
	}
	people := append(append([]console.Person(nil), d.people[:idx]...), d.people[idx+1:]...)
	if err := d.savePeople(people); err != nil {
		consoleError(w, http.StatusInternalServerError, "people_not_written", "the people list could not be written")
		return
	}
	d.people = people
	writeJSON(w, http.StatusOK, map[string]int{"people": len(people)})
}
