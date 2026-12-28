// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sync"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// operatorStop is a host's one reader of the operator's stop list: whatever
// asks on the host — the gate at every job, a move of a model, a custodian's
// keepers and its words, the console — asks it. It reads the list as it
// stands each time, so the operator stops this host's releases by writing a
// new list, and it holds what it reads to what the host remembers, from its
// audit log at the start and in this run since: an operator's stop is not
// undone by putting an old file back, nor by a list the operator signed for
// another server, nor by another key in the place of theirs (ADR 0010).
type operatorStop struct {
	cfg    OperatorStopConfig
	pol    kms.SignaturePolicy
	logger *slog.Logger
	// own is the name of this server's own lists, where its console gives
	// out the key they are signed with (console.StopKeyIDAt): the configured
	// name is shared there with the lists of other servers. Empty on any
	// other host: the configured name is the one name there is.
	own string
	// gives says that this is the daemon whose console gives the stop to the
	// first owner who joins. Before that nobody holds it, and nothing is
	// refused for it; after that the key's file is this daemon's own, made
	// from the record.
	gives bool
	// house is that console's configuration: its people list tells whether an
	// owner has come in.
	house ConsoleConfig
	// unread says that the log may name a list that this host does not know
	// (returnPathAudit.StopUnread), and recorded is the number of the newest
	// that it named when it was opened.
	unread   bool
	recorded uint64

	// leaving is held for reading by whatever leaves this host under the
	// list in force, from the question to the list until it is on the record
	// (hold), and for writing while another list goes on the record and
	// comes into force (bring): on the record nothing leaves after a stop
	// that was in force before it. It is taken before mu, and never twice by
	// one act.
	leaving sync.RWMutex

	// mu is held from the reading of the file until its list is the newest
	// given: a list read before a newer one was put in its place is given
	// before it, and is no list put back.
	mu     sync.Mutex
	newest revocation.Newest
	// aside is the file that was last said to be passed over.
	aside string
}

// newOperatorStop is the reader of a host that remembers onRecord of the stop
// by its audit log. Nothing is read yet.
func newOperatorStop(cfg OperatorStopConfig, pol kms.SignaturePolicy, onRecord revocation.Newest, logger *slog.Logger) *operatorStop {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &operatorStop{cfg: cfg, pol: pol, logger: logger, newest: onRecord, recorded: onRecord.Serial}
}

// openOperatorStop is newOperatorStop for a host that does not start on a
// list it cannot verify, or on an older one than it went by.
func openOperatorStop(cfg OperatorStopConfig, pol kms.SignaturePolicy, onRecord revocation.Newest, logger *slog.Logger) (*operatorStop, error) {
	s := newOperatorStop(cfg, pol, onRecord, logger)
	if _, err := s.list(); err != nil {
		return nil, fmt.Errorf("sagvd: operator_stop: %w", err)
	}
	return s, nil
}

// daemonStop is the daemon's reader of operator_stop, one for its gate jobs
// and its console, held to what its audit log says of the stop; nil where
// nothing asks. shows is the certificate of its console, where it has one:
// its lists have a name of their own then. A daemon without a console does
// not start on a list it cannot verify. With one it starts, gives out
// nothing meanwhile, and its console tells why.
func daemonStop(cfg Config, audit *returnPathAudit, jobs bool, shows tls.Certificate, logger *slog.Logger) (*operatorStop, error) {
	if !cfg.OperatorStopEnabled() || !jobs && !cfg.Console.Enabled() {
		return nil, nil
	}
	pol, err := cfg.Crypto.SignaturePolicy()
	if err != nil {
		return nil, fmt.Errorf("sagvd: crypto: %w", err)
	}
	if cfg.Console.Enabled() {
		s := newOperatorStop(cfg.OperatorStop, pol, audit.StopOnRecord(), logger)
		s.own, s.gives, s.house, s.unread = console.StopKeyIDAt(cfg.OperatorStop.KeyID, shows.Certificate[0]), true, cfg.Console, audit.StopUnread()
		logger.Info("sagvd operator stop list in force for gate jobs once an owner holds it",
			"list_path", cfg.OperatorStop.ListPath, "kid", s.own)
		return s, nil
	}
	s, err := openOperatorStop(cfg.OperatorStop, pol, audit.StopOnRecord(), logger)
	if err != nil {
		return nil, err
	}
	logger.Info("sagvd operator stop list in force for gate jobs",
		"list_path", cfg.OperatorStop.ListPath, "kid", cfg.OperatorStop.KeyID, "serial", s.goesBy().Serial)
	return s, nil
}

// stopNow is one reading of the operator's stop.
type stopNow struct {
	// holder is the key, in hex, that this host's lists are signed with:
	// empty while nobody holds the stop, and where the key cannot be read.
	holder string
	// list is the list in force, and signed its bytes as the operator signed
	// them: nothing while nobody holds the stop, and where it cannot be read.
	list   revocation.List
	signed []byte
}

// read is the stop as it stands. Where it cannot be told which list is in
// force, that is an error, and nothing is released.
func (s *operatorStop) read() (stopNow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	by, err := s.signer()
	switch {
	case s.unheld():
		return stopNow{}, nil
	case err != nil:
		return stopNow{}, err
	}
	now := stopNow{holder: hex.EncodeToString(by.Key.Bytes)}
	raw, absent := os.ReadFile(s.cfg.ListPath)
	if absent != nil {
		absent = fmt.Errorf("list_path: %w (without a valid list nothing is released)", absent)
		if !errors.Is(absent, fs.ErrNotExist) {
			return now, absent
		}
	}
	list, signed, err := s.newest.InForce(raw, by)
	switch {
	case err != nil && absent != nil:
		return now, absent
	case err != nil:
		return now, err
	}
	s.newest.Take(revocation.AsRead(list))
	s.sayPassedOver(raw, signed, list.Serial)
	now.list, now.signed = list, signed
	return now, nil
}

// state is the stop as this host goes by it, for the console of whoever asks.
// Where the list cannot be read, the newest that this host went by is given
// beside the reason, where the record holds it, or the one that is there and
// is not taken for its name: the holder's console signs the next one over it.
func (s *operatorStop) state() console.StopState { return s.told(s.read()) }

// told is state, of what read gave.
func (s *operatorStop) told(now stopNow, err error) console.StopState {
	out := console.StopState{HolderPublicKeyHex: now.holder, KeyID: now.list.SigningKeyID, SignAs: s.own,
		Serial: now.list.Serial, StopAll: now.list.StopAll, Reason: now.list.Reason, IssuedAt: now.list.IssuedAt, List: now.signed}
	if err != nil {
		newest := s.goesBy()
		out.Error, out.KeyID, out.Serial, out.List = shared_errors.ForPeer(err), newest.SignedUnder(), newest.Serial, newest.Signed
		var another *revocation.AnotherHosts
		if newest.Signed == nil && errors.As(err, &another) {
			out.KeyID, out.Serial, out.List = another.List.SigningKeyID, another.List.Serial, another.Signed
		}
	}
	if out.KeyID == "" {
		out.KeyID = out.SignAs // there is no list yet, or none to give
	}
	out.LogUnread = s.unread && out.Serial == 0
	return out
}

// signer is the operator, as this host takes lists from them: by the key in
// its file, which is the one that the record has for the same name, or
// nothing is taken by it (revocation.Holder). mu is held.
func (s *operatorStop) signer() (revocation.Signer, error) {
	by := revocation.Signer{KeyID: s.cfg.KeyID}
	if s.own != "" {
		by.KeyID, by.Shared = s.own, s.cfg.KeyID
	}
	holder := s.newest.Holder
	var err error
	by.Key, err = operatorKey(s.cfg, s.pol)
	if s.gives && errors.Is(err, fs.ErrNotExist) && holder.KeyHex != "" && by.GoesBy(holder.SignsAs) {
		if err = s.keepKey(); err == nil {
			s.logger.Warn("sagvd: the key of the emergency stop was gone from its place, and is there again: this server knows whose it is", "public_key_path", s.cfg.PublicKeyPath)
			by.Key, err = operatorKey(s.cfg, s.pol)
		}
	}
	if err == nil {
		err = holder.Fits(by)
	}
	if err != nil {
		return revocation.Signer{}, err
	}
	return by, nil
}

// keepKey writes the key of whoever holds the stop, as the record has it or
// as it was read here before, where this server keeps it. mu is held.
func (s *operatorStop) keepKey() error {
	var file []byte
	key, err := s.newest.Holder.Key()
	if err == nil {
		file, err = key.PEM()
	}
	if err == nil {
		err = inPlace(writeConsoleFile(s.cfg.PublicKeyPath, file, 0o644), s.logger)
	}
	if err != nil {
		return fmt.Errorf("public_key_path %q: the key is not there, and cannot be put there again: %w", s.cfg.PublicKeyPath, err)
	}
	return nil
}

// give has whoever owns that key hold the stop of this server from now on:
// the record says so already. Where the disk does not take the key's file,
// nothing is released until it does (signer).
func (s *operatorStop) give(owner ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newest.Take(revocation.Newest{Holder: revocation.HolderOf(crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: owner}, s.own)})
	if err := s.keepKey(); err != nil {
		s.logger.Error("sagvd: the key of the emergency stop was not written where it is kept, and nothing is released until it is", "err", err.Error())
	}
}

// unheld reports whether nobody holds the stop yet: the console gives the
// stop to the first owner who joins, and there is neither a key here, nor a
// list (nothingAt), nor either on the record, nor an owner on the people list.
// A list whose key is gone is somebody's, and so is a stop of which no more is
// left than that an owner came in. mu is held.
func (s *operatorStop) unheld() bool {
	if !s.gives || s.newest.Serial > 0 || s.newest.Holder.KeySHA256 != "" {
		return false
	}
	if !nothingAt(s.cfg.PublicKeyPath) || !nothingAt(s.cfg.ListPath) {
		return false
	}
	people, err := peopleOf(s.house)
	return err == nil && !slices.ContainsFunc(people, func(p console.Person) bool { return p.Role == console.RoleOwner })
}

// operator is the operator as this host takes lists from them; held is false
// while nobody holds the stop.
func (s *operatorStop) operator() (by revocation.Signer, held bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	by, err = s.signer()
	if s.unheld() {
		return by, false, nil
	}
	return by, err == nil, err
}

// holder is their key in hex, and empty while nobody holds the stop.
func (s *operatorStop) holder() (string, error) {
	by, _, err := s.operator()
	return hex.EncodeToString(by.Key.Bytes), err
}

// sayPassedOver says, once for each file, that the newest list is in force
// and is not what its place holds.
func (s *operatorStop) sayPassedOver(raw, signed []byte, serial uint64) {
	if bytes.Equal(raw, signed) {
		s.aside = ""
		return
	}
	file := revocation.FileDigest(raw)
	if said := "sha256:" + file; s.aside != said {
		s.aside = said
		s.logger.Warn("sagvd: the operator's newest stop list is in force and is not in its place: the file there is the one before it",
			"list_path", s.cfg.ListPath, "sha256", file, "serial_in_force", serial)
	}
}

// list is read as a trust.StopListSource.
func (s *operatorStop) list() (revocation.List, error) {
	now, err := s.read()
	return now.list, err
}

// hold keeps any other list from coming into force on this host until done
// is called: what leaves it is on the record by then. done may be called
// more than once.
func (s *operatorStop) hold() (done func()) {
	s.leaving.RLock()
	return sync.OnceFunc(s.leaving.RUnlock)
}

// goesBy is the newest list this host went by.
func (s *operatorStop) goesBy() revocation.Newest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.newest
}

// under is an act of a person's as this host records it: with the list it
// goes by meanwhile, but for the act that puts a list in force, and with the
// name under which it takes the lists of whoever is given the stop.
func (s *operatorStop) under(p console.ActionPayload) console.ActionPayload {
	if p.Serial == 0 {
		p.Under = s.goesBy().Under()
	}
	if p.HoldsStop {
		p.SignAs = s.own
	}
	return p
}

// stopRefused is why a console does not do what rests on the emergency stop,
// or what became of a list that it took: the answer's status, code and words.
type stopRefused struct {
	status        int
	code, message string
	// why is what the log is told of it (consoleDoor.fault), where the reason
	// is this host's and nothing else says it there.
	why error
}

// stopKeyUnreadable is why nothing is done that rests on who holds the
// emergency stop, where somebody does and it cannot be told who.
func stopKeyUnreadable(err error) *stopRefused {
	return &stopRefused{http.StatusConflict, "stop_key_unreadable", fmt.Sprintf(
		"the key of the emergency stop cannot be read, and nothing is released while it cannot: restore it (%s)", shared_errors.ForPeer(err)), err}
}

// stopAction is a stop list that a person brought, as the record holds it:
// next is that list as what takes the place of the one before it.
func stopAction(p console.Person, list revocation.List, next revocation.Newest) console.ActionPayload {
	action := console.ActionStopLifted
	if list.StopAll {
		action = console.ActionStopSet
	}
	return console.ActionPayload{Schema: console.ActionSchema, Action: action, Person: p.Name, ByKeyHex: p.PublicKeyHex, Role: p.Role,
		Serial: list.Serial, StopAll: list.StopAll, Reason: list.Reason,
		ListSHA256: revocation.FileDigest(next.Signed), List: next.Signed, Replaces: next.Replaces}
}

// bring takes a list from the hands of the person p, who holds the stop and
// signed it on their own computer: this host cannot make one itself (ADR
// 0010), and takes it from nobody else. A list signed for one server and
// shown to its people is not brought to another by one of them.
//
// The list may be the one that the record holds already (again). Any other
// goes on the record, and into force: record puts there what was done, while
// nothing leaves this host under the list before it, and where it cannot,
// nothing is changed. In force a list is from its record on, whether or not
// the disk takes its file (putBack): this run goes by it, and one after it by
// the record.
//
// A list that was put in its place by hand is taken like one that was not,
// whether it is in force — the record has no more than its name until then —
// or was refused there as another host's. A list is refused that is not newer
// than the one in force, and one over a list that nobody here can read: it
// could be older than what its readers went by, and would leave out what that
// one revokes and removes. The newest list, where the record holds it whole,
// is known whatever is in its place.
func (s *operatorStop) bring(p console.Person, raw []byte, record func(done console.ActionPayload) error) (list revocation.List, again bool, refused *stopRefused) {
	by, _, err := s.operator()
	switch {
	case err != nil:
		return list, false, stopKeyUnreadable(err)
	case hex.EncodeToString(by.Key.Bytes) != p.PublicKeyHex:
		return list, false, &stopRefused{http.StatusForbidden, "not_the_holder", "the emergency stop is taken from the person who holds it, and from nobody else", nil}
	}
	if list, err = by.Parse(raw); err != nil {
		return list, false, &stopRefused{http.StatusForbidden, "list_refused", "this list is not signed by the holder of the emergency stop, for this machine", nil}
	}

	s.leaving.Lock()
	defer s.leaving.Unlock()
	now, err := s.read()
	newest := s.goesBy()
	over := newest.Serial
	var another *revocation.AnotherHosts
	if newest.Signed == nil && errors.As(err, &another) {
		over = another.List.Serial // its holder reads it there, and signs over it
	}
	switch {
	case list.Is(newest.Signed):
		return list, true, nil
	case list.Is(now.signed), another != nil && list.Is(another.Signed):
	case list.Serial <= over:
		return list, false, &stopRefused{http.StatusConflict, "list_old", fmt.Sprintf("this list's number %d is not newer than the one in force (%d)", list.Serial, over), nil}
	case err == nil, newest.Signed != nil, another != nil, newest.Serial == 0 && errors.Is(err, fs.ErrNotExist):
	default:
		return list, false, &stopRefused{http.StatusConflict, "list_unreadable", fmt.Sprintf(
			"the stop list in force cannot be read, and nothing is released while it cannot: restore it in its place, or put the next one there, signed with acpctl stop issue under --kid %s and with a number above %d (%s)", by.KeyID, newest.Serial, shared_errors.ForPeer(err)), err}
	}

	// The record of a list names the one whose place it takes. Where another
	// file is there, the newest list this host has whole goes back first: a
	// custodian's log opens on no other (openCrossCloudMaterials). On a disk
	// that takes nothing it is the file that is there.
	_ = s.putBack()
	file, _ := os.ReadFile(s.cfg.ListPath) // what is not there has no digest
	next := revocation.AsBrought(list, raw, revocation.FileDigest(file))
	done := stopAction(p, list, next)
	if newest.Serial == 0 && !list.StopAll {
		done.Action = console.ActionStopReady
	}
	if err := record(done); err != nil {
		return list, false, &stopRefused{http.StatusServiceUnavailable, "audit_unavailable", "the record could not be written, so nothing was changed", err}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newest.Take(next)
	return list, false, nil
}

// takeUp has a stop in force that p signed, and that this host's record does
// not hold: raw is what its console kept of it before this start, or what is
// in the list's place here, and before the newest list that is known whole. It
// takes the place of the file that is there, as in bring, or, where that one
// is no older, of the one before it.
func (s *operatorStop) takeUp(p console.Person, raw []byte, before revocation.Newest) (done console.ActionPayload, err error) {
	by, _, err := s.operator()
	if err != nil {
		return done, err
	}
	list, err := by.Parse(raw)
	switch {
	case err != nil:
		return done, err
	case !list.StopAll:
		return done, errors.New("this list stops nothing")
	case list.Serial <= before.Serial:
		return done, fmt.Errorf("list %d is known already, and this is list %d", before.Serial, list.Serial)
	}
	file, _ := os.ReadFile(s.cfg.ListPath) // what is not there has no digest
	if there, err := by.Parse(file); err == nil && there.Serial >= list.Serial {
		file = before.Signed
	}
	next := revocation.AsBrought(list, raw, revocation.FileDigest(file))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newest.Take(next)
	return stopAction(p, list, next), nil
}

// putBack writes the newest list, where this host has it whole, over any
// other that is in its place, but for a newer one: that was put there since,
// by hand, and is in force.
func (s *operatorStop) putBack() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.newest.Signed == nil {
		return nil
	}
	in, _ := os.ReadFile(s.cfg.ListPath) // what does not read is no newer list
	if bytes.Equal(in, s.newest.Signed) {
		return nil
	}
	by, err := s.signer()
	if err != nil {
		return err // nobody can tell whether the one there is newer
	}
	if l, _, err := s.newest.InForce(in, by); err == nil && l.Serial > s.newest.Serial {
		return nil
	}
	if err := inPlace(writeConsoleFile(s.cfg.ListPath, s.newest.Signed, 0o644), s.logger); err != nil {
		return err
	}
	if file := revocation.FileDigest(in); file != s.newest.Replaces {
		s.logger.Warn("sagvd: the operator's newest stop list is in its place again: the file there was another, or was gone",
			"list_path", s.cfg.ListPath, "sha256", file, "serial_in_force", s.newest.Serial)
	}
	return nil
}
