// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fleet is the receiving side of a fleet server (ADR 0044): the
// move of the turn its view of the ring shows — the custodians' shares
// released in that turn, assembled into the key of the newest generation
// it holds whole of that turn's primary's chain, restored from its copy of
// that chain — and what it says of itself, and gives of the chains it
// holds, to those the policy names. When the view shows another turn the
// server takes that turn's move instead: a receiver and a restorer of
// their own for each turn, and the restores of each turn in a directory of
// their own.
//
// It reads no policy: what it stands under, the view of the ring and where
// its copies are come from its caller — acp-bootstrap, which reads the
// policy (internal/vault/failover), or a drill.
package fleet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/machine"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// Keystore is where released keys land, and are opened and erased.
type Keystore interface {
	crosscloud.KeyRegistrar
	bundle.Opener
}

// Config is what a fleet server's receiving side is made of.
type Config struct {
	// The policy the server stands under, by serial and digest; its
	// custodians — how many give a key back, their signing key IDs by
	// place, what verifies their signatures —; and how long a share is
	// kept (crosscloud.Custody).
	PolicySerial uint64
	PolicySHA256 string
	// From is the turn the policy takes the ring up in, and Began the policy
	// that ring began under (ADR 0044, decision 2): turn 0 and this policy for
	// a ring that begins with it. What the receipts here say of the ring's
	// turns under a policy before this one is said of this ring.
	From       uint64
	Began      sentinel.PolicyName
	Threshold  int
	Custodians map[ids.KeyID]uint32
	Signers    keys.Resolver
	ShareLife  time.Duration
	Suites     kms.SuitePolicy
	// SetOf, under a policy whose set of custodians changes — one that
	// names a reserve —, holds a lineage to the policy and gives the set
	// it shows in force (crosscloud.Custody.SetOf). That set is the
	// ring's, not a turn's (ADR 0044, decision 9): the receiver of every
	// turn hears it from the lineage its copy of that turn's primary's
	// chain keeps, and from the lineage a custodian carries in its
	// handshake, which it keeps in that copy before the set it shows is
	// heard. Nil: the custodians are Custodians for good.
	SetOf func(lineage []byte) (crosscloud.InForce, error)
	// This server: its index in the fleet, the key of its sentinel —
	// its statements are signed under it —, and the sentinel keys of the
	// other servers of the fleet, by index.
	Index       uint32
	SentinelKey *crypto.SigningKey
	FleetServer func(index uint32) (crypto.SuitePublicKey, bool)
	// View is the turn of the ring this server takes the move of, and the
	// server that is that turn's primary; SentinelOf the key of a
	// server's sentinel, which its chain is under.
	View       func() (turn uint64, primary uint32)
	SentinelOf func(server uint32) (crypto.SuitePublicKey, bool)
	// ChainDir is where this server's copy of a server's chain of a turn
	// is; Copies, what it gives of the chains it holds (nil: none).
	ChainDir func(server uint32, turn uint64) string
	Copies   func(sentinel string, turn uint64) (dir string, held bool)
	// RestoreRoot holds the restores of the moves this server takes:
	// those of turn t in RestoreRoot/turn-t.
	RestoreRoot string
	// The machine: the keystore, its TEE, what it has, what it is, and
	// the stop list its sentinel holds (crosscloud.StatementConfig).
	Keys       Keystore
	TEE        tee.Producer
	Kind       tee.Provider
	Machine    func() (machine.Resources, error)
	Role       func() (sentinel.ServerRole, uint64, [][]byte)
	StopSerial func() (uint64, bool)
	// The restore: its gate, the retention a failover under the policy
	// restores by, and its bounds (restorer.Config).
	Gate            *restorer.GateConfig
	RequireGate     string
	Retention       func() sentinel.Retention
	MaxBundleBytes  int64
	BodyReadTimeout time.Duration
	Rescan          time.Duration
	// BearerToken is what the routes of the receiver and the restorer
	// hold a request to.
	BearerToken string
	// Hand, when set, is the ring's hand on this server: what it says it
	// is comes from it, and Role is not set.
	Hand *Hand
	// Every is how often Run looks at the view.
	Every  time.Duration
	Clock  shared_time.Clock
	Logger *slog.Logger
}

func (c Config) check() error {
	switch {
	case c.PolicySerial == 0 || len(c.PolicySHA256) != 64 || c.Threshold < 1 || len(c.Custodians) == 0 || c.Signers == nil:
		return errors.New("fleet: the policy, by serial and digest, and its custodians, required")
	case c.From > 0 && c.Began.Serial == c.PolicySerial:
		return fmt.Errorf("fleet: a ring that begins with policy serial %d begins in turn 0, and not in turn %d", c.PolicySerial, c.From)
	case c.Index < 1 || c.SentinelKey == nil || c.FleetServer == nil:
		return errors.New("fleet: this server's index in the fleet, its sentinel's key, and the keys of the others, required")
	case c.View == nil || c.SentinelOf == nil || c.ChainDir == nil:
		return errors.New("fleet: the view of the ring, the sentinel key of each server, and where the copies of their chains are, required")
	case c.RestoreRoot == "" || c.Keys == nil || c.TEE == nil || c.Kind == "":
		return errors.New("fleet: where restores go, the keystore and the TEE, required")
	case c.Every <= 0 || c.Clock == nil || c.Logger == nil:
		return errors.New("fleet: a pace, a clock and a log, required")
	case (c.Gate == nil) != (c.RequireGate == ""):
		return errors.New("fleet: a server's gate and the least verdict of it a move goes on from (RequireGate) go together")
	case c.Hand != nil && c.Role != nil:
		return errors.New("fleet: a server with a hand says what it is by its hand, and is given no role")
	}
	if err := c.chain(c.From).Validate(); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	if c.Hand != nil {
		return c.Hand.check()
	}
	return nil
}

// chain is the chain of a turn of the ring, as the policy counts it.
func (c Config) chain(turn uint64) sentinel.RingChain {
	return sentinel.RingChain{Turn: turn, Began: c.Began, Policy: sentinel.PolicyName{Serial: c.PolicySerial, SHA256: c.PolicySHA256}}
}

// ofTheRing says whether a turn a receipt names is one of this ring's
// (restorer.OfRing).
func (c Config) ofTheRing(named receipt.Ring) bool {
	at := sentinel.RingTurn(named)
	return c.chain(named.Turn).Has(&at)
}

// Server is a fleet server's receiving side.
type Server struct {
	cfg Config
	mu  sync.Mutex
	at  *taking
	// last is the latest turn a key was restored here in, by the receipts
	// of the turns before this run; known says there is one.
	last  uint64
	known bool
	// tried is the hand of the latest turn this run of the server tried one
	// of; nil before the first. held is one more than the turn whose hand
	// was last held back, that being said once (tend).
	tried *handTry
	held  uint64
	// unkept names the restores here that keep no end of their decision,
	// once that was said (closeNotGoneOn). Run's loop alone reads and
	// writes it.
	unkept map[string]bool
}

// taking is the receiving of one turn's move: from the chain of that
// turn's primary.
type taking struct {
	turn     uint64
	primary  uint32
	dir      string
	restorer *restorer.Restorer
	receiver *crosscloud.Receiver
	routes   http.Handler
	stop     context.CancelFunc
	stopped  chan struct{}
}

// New is a fleet server's receiving side, taking the move of the turn its
// view shows now.
func New(cfg Config) (*Server, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.RestoreRoot, 0o700); err != nil {
		return nil, fmt.Errorf("fleet: %w", err)
	}
	s := &Server{cfg: cfg, unkept: map[string]bool{}}
	if err := s.readLast(); err != nil {
		return nil, err
	}
	turn, primary := cfg.View()
	if err := s.take(turn, primary); err != nil {
		return nil, err
	}
	return s, nil
}

// turnDir is where the restores of turn t's move go.
func (s *Server) turnDir(turn uint64) string {
	return filepath.Join(s.cfg.RestoreRoot, "turn-"+strconv.FormatUint(turn, 10))
}

// RestoreDir is where the restores of a turn's move go.
func (s *Server) RestoreDir(turn uint64) string { return s.turnDir(turn) }

// turns are the turns that restores are kept of here (turnDir), the latest
// first: whoever looks for the latest of something looks no further than the
// turn it is in, and what does not read of a turn before holds nothing up. What
// lies in a turn's directory is of that turn: this server names the key it
// assembles in each handshake, one of the chain of the turn it takes, and a
// custodian releases its share of a key in the turn whose chain has the key.
func (s *Server) turns() ([]uint64, error) {
	entries, err := os.ReadDir(s.cfg.RestoreRoot)
	if err != nil {
		return nil, fmt.Errorf("fleet: %w", err)
	}
	var turns []uint64
	for _, e := range entries {
		turn, err := strconv.ParseUint(strings.TrimPrefix(e.Name(), "turn-"), 10, 64)
		if err == nil && e.IsDir() && filepath.Join(s.cfg.RestoreRoot, e.Name()) == s.turnDir(turn) {
			turns = append(turns, turn)
		}
	}
	slices.Sort(turns)
	slices.Reverse(turns)
	return turns, nil
}

// readLast reads the latest turn of the ring a key was restored here in, from
// the receipts in the turns' directories.
func (s *Server) readLast() error {
	turns, err := s.turns()
	if err != nil {
		return err
	}
	for _, turn := range turns {
		if s.last, s.known, err = restorer.LastRingTurn(s.cfg.ofTheRing, s.turnDir(turn)); err != nil {
			return fmt.Errorf("fleet: %w", err)
		}
		if s.known {
			break
		}
	}
	return nil
}

// lastTurn is crosscloud.Custody.LastTurn: the latest turn a key was
// assembled here in before this run, by its receipts.
func (s *Server) lastTurn() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, s.known
}

// take makes the receiving of a turn's move, from the copy of that turn's
// primary's chain, and puts it in place of the one before.
func (s *Server) take(turn uint64, primary uint32) error {
	c := s.cfg
	from, ok := c.SentinelOf(primary)
	if !ok {
		return fmt.Errorf("fleet: the view names fleet server %d the primary of turn %d, and the fleet has no sentinel of that server", primary, turn)
	}
	t := &taking{turn: turn, primary: primary, dir: s.turnDir(turn)}
	var receiver *crosscloud.Receiver
	rest, err := restorer.New(restorer.Config{
		BundleDir: c.ChainDir(primary, turn), RestoreDir: t.dir, Keys: c.Keys, Erase: c.Keys.EraseSealing,
		TEE: c.TEE, Kind: c.Kind, Logger: c.Logger, Clock: c.Clock, Rescan: c.Rescan,
		Retention: c.Retention, MaxBundleBytes: c.MaxBundleBytes, BodyReadTimeout: c.BodyReadTimeout,
		Gate: c.Gate, RequireGate: c.RequireGate,
		// The receipt names the shares refused for the key and the releases
		// that came after it was assembled, as the receiver knows them.
		RefusedShares: func(kid ids.KeyID) []receipt.RefusedShare { return receiver.Refused(kid) },
		LateReleases:  func(kid ids.KeyID) []receipt.Release { return receiver.Late(kid) },
		// A restore that failed is not tried again under its decisions.
		LetGo: func(kid ids.KeyID, until time.Time) { receiver.LetGo(kid, until) },
		// Once the decisions a key came under have ended, nobody is told of a
		// restore this server did not go on from (closeNotGoneOn).
		WentOn:  func() (bool, error) { return s.sealedIn(c.ChainDir(c.Index, turn+1)) },
		Earlier: func(kid string) (receipt.Signed, bool, error) { return s.earlier(turn, kid) },
	})
	if err != nil {
		return fmt.Errorf("fleet: turn %d: %w", turn, err)
	}
	custody := &crosscloud.Custody{Threshold: c.Threshold, Custodians: c.Custodians, ShareLife: c.ShareLife,
		PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Ring: true, LastTurn: s.lastTurn,
		// The key the server assembles is the newest generation it holds
		// whole of the turn's primary's chain; the sentinel's words it holds
		// of that chain it names in every handshake.
		Assembling: func(setAside func(ids.KeyID) bool) (ids.KeyID, error) { return rest.Assembling(from, setAside) },
		Words:      func() ([]kms.OutboxWord, error) { return rest.Words(from) },
		// What the server says of itself (ADR 0044, decision 3): under its
		// own sentinel's key; to the custodians and to the other servers of
		// the fleet; the generation it holds whole of the turn's primary's.
		Statement: &crosscloud.StatementConfig{Server: c.Index, SentinelKey: c.SentinelKey, FleetServer: c.FleetServer,
			Whole:   func() (sentinel.HeldWhole, bool, error) { return rest.HeldWhole(from) },
			Machine: c.Machine, Role: s.Role, StopSerial: s.stopSerial},
	}
	if c.Copies != nil {
		custody.Copies = &crosscloud.CopiesConfig{Chain: c.Copies}
	}
	if c.SetOf != nil {
		// The set of custodians in force (ADR 0044, decision 9): the lineage
		// the turn's primary's sentinel keeps beside its records, as this
		// copy of its chain holds it, and the lineage a custodian carries in
		// its handshake, kept there before its set is heard.
		custody.SetOf = c.SetOf
		custody.Lineage = func() ([]byte, error) { return rest.Lineage(c.PolicySerial) }
		custody.KeepLineage = func(raw []byte) error { return rest.KeepLineage(c.PolicySerial, raw) }
	}
	receiver, err = crosscloud.NewReceiver(crosscloud.Config{SourceAuthorityKeys: c.Signers, LocalTEE: c.TEE, Kind: c.Kind,
		Registrar: c.Keys, Clock: c.Clock, Suites: c.Suites, OnDelivery: rest.Delivered, OnLate: rest.LateCame, Custody: custody})
	if err != nil {
		return fmt.Errorf("fleet: turn %d: %w", turn, err)
	}
	handler, err := crosscloud.NewHTTPHandler(crosscloud.HTTPHandlerConfig{Receiver: receiver, BearerToken: c.BearerToken, Logger: c.Logger,
		BodyReadTimeout: c.BodyReadTimeout})
	if err != nil {
		return fmt.Errorf("fleet: turn %d: %w", turn, err)
	}
	mux := http.NewServeMux()
	for path, h := range handler.Routes() {
		mux.HandleFunc(path, h)
	}
	for path, h := range rest.Routes(c.BearerToken) {
		mux.HandleFunc(path, h)
	}
	t.restorer, t.receiver, t.routes = rest, receiver, mux
	ctx, cancel := context.WithCancel(context.Background())
	t.stop, t.stopped = cancel, make(chan struct{})
	go func() { rest.Run(ctx); close(t.stopped) }()

	s.mu.Lock()
	before := s.at
	s.at = t
	s.mu.Unlock()
	if before != nil {
		before.stop()
		<-before.stopped
	}
	c.Logger.Info("this fleet server takes the move of a turn", slog.Uint64("turn", turn), slog.Uint64("primary", uint64(primary)), slog.String("restores", t.dir))
	return nil
}

// earlier is the signed receipt of kid's restore in a turn before the one
// given, as this server keeps it (restorer.Config.Earlier): that of a
// restore it went on from, and of one whose decisions have not ended. Of
// any other nobody is told (restorer.Config.WentOn): it is closed at the
// server's next look (closeNotGoneOn). The error is that of a turn which could
// not be looked into, where the receipt is in none of the others.
func (s *Server) earlier(turn uint64, kid string) (receipt.Signed, bool, error) {
	turns, err := s.turns()
	if err != nil {
		return receipt.Signed{}, false, err
	}
	var unread []error
	for _, of := range turns {
		if of >= turn {
			continue
		}
		dir := s.turnDir(of)
		signed, stands, err := restorer.Kept(dir, kid)
		if err != nil {
			unread = append(unread, fmt.Errorf("fleet: %w", err))
		}
		if !stands {
			continue
		}
		ends, _, err := restorer.Ends(dir, kid)
		if err != nil {
			return receipt.Signed{}, false, fmt.Errorf("fleet: %w", err)
		}
		if s.cfg.Clock.Now().Before(ends) {
			return signed, true, nil
		}
		on, err := s.sealedIn(s.cfg.ChainDir(s.cfg.Index, of+1))
		return signed, on, err
	}
	return receipt.Signed{}, false, errors.Join(unread...)
}

// Taking is the turn whose move this server takes now, and that turn's
// primary.
func (s *Server) Taking() (turn uint64, primary uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.at.turn, s.at.primary
}

// Receiver is the receiver of the turn this server takes the move of now.
func (s *Server) Receiver() *crosscloud.Receiver {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.at.receiver
}

// Restorer is the restorer of the turn this server takes the move of now.
func (s *Server) Restorer() *restorer.Restorer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.at.restorer
}

// ServeHTTP serves the routes of the receiver and the restorer of the turn
// this server takes the move of now.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	routes := s.at.routes
	s.mu.Unlock()
	routes.ServeHTTP(w, r)
}

// Look looks at the view once, and takes the move of the turn it shows
// when that is another turn, or another primary, than the one it takes.
func (s *Server) Look() error {
	turn, primary := s.cfg.View()
	if at, from := s.Taking(); at == turn && from == primary {
		return nil
	}
	return s.take(turn, primary)
}

// Close stops the hand of the turn that runs — the model, then the
// sentinel — and the restorer of the turn this server takes the move of.
func (s *Server) Close() {
	s.mu.Lock()
	at := s.at
	s.mu.Unlock()
	s.lastTry().end()
	at.stop()
	<-at.stopped
}

// Run looks at the view every Every until ctx ends — closing the restores
// whose move did not go on here by the end of their decision, or came to
// nothing before it (closeNotGoneOn), and, with a hand, running the hand of
// the turn this server is in (tend) —, and then stops both (Close).
func (s *Server) Run(ctx context.Context) {
	var taken, closed, tended trouble.Said
	tick := time.NewTicker(s.cfg.Every)
	defer tick.Stop()
	s.cfg.Logger.Info("this fleet server takes the move of the turn its view of the ring shows", slog.Duration("looks_every", s.cfg.Every))
	for {
		select {
		case <-ctx.Done():
			s.Close()
			return
		case <-tick.C:
			s.says(&taken, "the move of the turn the view shows cannot be taken", s.Look())
			// Before the hand runs: a restore whose move did not go on here by
			// the end of its decision is no turn to run.
			if s.says(&closed, "what a restore gave here whose move did not go on cannot be destroyed", s.closeNotGoneOn()) {
				s.cfg.Logger.Info("nothing is left here any more of a restore whose move did not go on")
			}
			if s.cfg.Hand == nil {
				continue
			}
			s.says(&tended, "the ring's hand cannot run the turn this server is in", s.tend())
		}
	}
}

// says tells the log what a look came to nothing for: once for as long as the
// reason stays the same, for the server looks again every Every (trouble.Said).
// It reports whether one that went well ends what the log was told of.
func (s *Server) says(said *trouble.Said, what string, err error) (over bool) {
	if err == nil {
		return said.Over()
	}
	if said.New(err.Error(), s.cfg.Clock.Now()) {
		s.cfg.Logger.Error(what, slog.String("err", err.Error()))
	}
	return false
}
