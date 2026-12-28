// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/hand"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// Hand is the ring's hand on a fleet server (ADR 0045, decision 1): the
// model the server runs once it goes on in a turn, and how the sentinel of
// that turn is made. The server follows the latest restore its receipts
// name: after a restore whose gate passed, in turn t, it puts the genome
// restored in the model's directory and runs the sentinel of turn t+1
// over it, going on from the generation restored; the model's commands
// once the sentinel holds the words of as many custodians as give a key
// back. On the server the policy takes the ring up on it runs the turn the
// policy takes it up in (Config.From): turn 0 of a ring that begins, over the
// model as provisioned; and, under the operator's next policy, the turn the
// ring is in, over the model as it is. Started again, it runs the turn it was
// in, its sentinel going on with the chain it sealed there.
type Hand struct {
	// ModelDir is the model's directory: what the sentinel watches, where
	// the operator's commands train and answer.
	ModelDir string
	// Start is the index of the server the policy takes the ring up on: the
	// primary of the turn it takes it up in.
	Start uint32
	// Sentinel makes the sentinel of a turn, in outbox: going on from
	// parent, the genome restored, in an outbox it has not sealed in; with
	// none, from the chain it holds there, or the model as provisioned.
	Sentinel func(turn uint64, outbox string, parent *bundle.Identity) (HandSentinel, error)
	// Train and Answer are the operator's commands; Grace, Deaf and Every
	// as hand.Config has them — Deaf the policy's heartbeat timeout, Every an
	// eighth of it at the most. Out takes the commands' output.
	Train, Answer *hand.Command
	Grace         time.Duration
	Deaf          time.Duration
	Every         time.Duration
	Out           io.Writer
}

// HandSentinel is the sentinel of a turn as the hand runs it, and as the
// server says from it whether it went on, and under which stop list; and
// as the server tells it that the ring moved on (ADR 0045, decision 6).
type HandSentinel interface {
	hand.Sentinel
	Went() (turn uint64, words [][]byte, ok bool)
	StopSerial() uint64
	StandDown(on sentinel.RingPlace)
}

func (h *Hand) check() error {
	switch {
	case h.ModelDir == "" || !filepath.IsAbs(h.ModelDir):
		return errors.New("fleet: the hand's model directory, an absolute path, required")
	case h.Start < 1 || h.Sentinel == nil:
		return errors.New("fleet: the hand's server the policy takes the ring up on, and its sentinel, required")
	case h.Train == nil && h.Answer == nil:
		return errors.New("fleet: the hand's commands — to train, to answer, or both — required")
	case h.Grace <= 0 || h.Deaf <= 0 || h.Every <= 0 || 8*h.Every > h.Deaf:
		return errors.New("fleet: the hand's grace, the heartbeat timeout, and a pace of an eighth of it at the most, required")
	}
	// What stands beside the directory is named after it (nextModel). With a slash
	// at its end that would lie in it, and a link would be looked through.
	h.ModelDir = filepath.Clean(h.ModelDir)
	return nil
}

// renames is the system's own rename. os.Rename does not ask it where the new
// name is a directory already.
var renames = syscall.Rename

// takesAModel holds the model's directory to what a move does to it (putModel):
// the model is put together beside it, and takes its place by a rename. One that
// is a link, that the system does not rename, or beside which nothing can be
// written, is found out when the server starts, and not when a move comes. A copy
// that a daemon stopped in the middle left beside it goes here.
func (h *Hand) takesAModel() error {
	at, err := os.Lstat(h.ModelDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("fleet: the model's directory: %w", err)
	case !at.IsDir():
		return fmt.Errorf("fleet: the model's directory %s is a link, or no directory: a model that a move brings takes its place by a rename. Name the directory itself", h.ModelDir)
	}
	try := h.ModelDir + tryModel
	in := filepath.Join(try, tryModel)
	// Each goes alone, and only where nothing is in it: whatever a rename did, now or
	// at a start before that was cut short, no model goes with them.
	drop := func() error {
		for _, tried := range []string{in, try} {
			if err := os.Remove(tried); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	if err = drop(); errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("fleet: %s is not empty. A start of this server tries there whether the model's directory can be renamed, and one that was cut short leaves the model there. Where that is the model, put it back as %s; the server removes nothing of it", try, h.ModelDir)
	}
	if err == nil {
		err = os.RemoveAll(h.ModelDir + nextModel)
	}
	if err == nil {
		err = os.MkdirAll(in, 0o700)
	}
	if err == nil && at != nil {
		if held := heldInPlace(h.ModelDir, try); held != nil {
			_ = drop()
			return fmt.Errorf("fleet: the model's directory %s cannot be renamed (%w): a model that a move brings takes its place by a rename. Name a directory of this daemon's own user below a mount, and not the mount itself, which a disk is, a container's volume, and a path of the service's ReadWritePaths", h.ModelDir, held)
		}
	}
	if err == nil {
		err = drop()
	}
	if err != nil {
		return fmt.Errorf("fleet: a model that a move brings is put together beside the model's directory: %w", err)
	}
	return nil
}

// heldInPlace is why the system does not rename dir, or nil where it does. What is
// asked for is a rename over full, a directory that is not empty, which cannot be
// done: whatever else stands in the way of dir is the answer before that is. A mount
// is busy; a directory of a container's image is on another device than what is
// written there; another user's stays where only its owner may move it. (That is
// Linux; macOS asks besides that dir itself can be written.) dir is where it was: a
// file system that puts it in the place of full has it put back, and where it does
// not the reason says where dir is.
func heldInPlace(dir, full string) error {
	switch err := renames(dir, full); {
	case err == nil:
		if err = renames(full, dir); err != nil {
			err = fmt.Errorf("it is at %s now, and does not go back: %w", full, err)
		}
		return err
	case errors.Is(err, fs.ErrExist):
		return nil
	default:
		return err
	}
}

// handRun is the hand of one turn: running until done is closed. moved and
// why, set before done is closed, say that its sentinel ended because the
// ring moved on, and what ended it.
type handRun struct {
	sentinel HandSentinel
	stop     context.CancelFunc
	done     chan struct{}
	moved    bool
	why      string
}

func (r *handRun) running() bool {
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}

// handTry is the hand of a turn as this run of the server tried it: it ran,
// or it could not be made, for the reason why. key names the restore it
// goes on from; it is empty for the turn the policy takes the ring up in.
type handTry struct {
	turn uint64
	key  string
	run  *handRun // nil when it could not be made
	why  string
	// closed, set under the server's lock, says that the restore it was to
	// go on from is closed (closeOne): the server stands by, and the turn's
	// hand is tried again when its move comes here again. reported, set with
	// it, says that its sentinel had reported a compromise.
	closed, reported bool
}

// running reports whether t is a hand that runs.
func (t *handTry) running() bool { return t != nil && t.run != nil && t.run.running() }

// end ends t when it runs, and waits for that.
func (t *handTry) end() {
	if t != nil && t.run != nil {
		t.run.stop()
		<-t.run.done
	}
}

// nowhere is why t can take its turn nowhere: it could not be made, or it
// ended. Empty while it runs; once its restore is closed; and where the
// ring moved on, which says nothing of this server.
func (t *handTry) nowhere() string {
	switch {
	case t == nil || t.closed || t.running():
		return ""
	case t.run == nil:
		return t.why
	case t.run.moved:
		return ""
	}
	return t.run.why
}

// lastTry is the hand of the latest turn this run of the server tried one
// of; nil before the first.
func (s *Server) lastTry() *handTry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tried
}

// errNotMade is that the hand of a turn did not come about: what it needs could
// not be made. It is not tried again (tend).
var errNotMade = errors.New("fleet: the hand of the turn could not be made")

// tend runs the hand of the turn this server is in, when it is not
// running: the turn after its latest restore whose gate passed, or, on the
// server the policy takes the ring up on, the turn it takes it up in
// (handTurn). A turn's hand is tried once in a run
// of the server: one whose sentinel ended, or could not be made, is not
// tried again — nor its genome copied again — until the server is started
// again; and where its sentinel sealed nothing, the restore it was to go on
// from is closed (closeNotGoneOn), and the hand is tried again when the
// move comes here again. The hand of an earlier turn is stopped when a
// later turn's move came here; and a turn the view shows another server
// went on in, or a later one, is not run. While a hand runs, the view
// showing that has its sentinel stand down: the ring moved on (ADR 0045,
// decision 6) — first, for it rests on nothing that is read here. Where the
// restores here do not read, which turn is to run is not known: what runs goes
// on, and nothing else starts.
func (s *Server) tend() error {
	last := s.lastTry()
	shown, primary := s.cfg.View()
	movedOn := func(t uint64) bool { return shown > t || (shown == t && primary != s.cfg.Index) }
	if last.running() && movedOn(last.turn) {
		last.run.sentinel.StandDown(sentinel.RingPlace{Turn: shown, Server: primary})
	}
	turn, from, ok, err := s.handTurn()
	if err != nil || !ok {
		return err
	}
	if last != nil && (last.turn > turn || (last.turn == turn && !last.closed)) {
		return nil
	}
	if movedOn(turn) {
		if s.held != turn+1 {
			s.held = turn + 1
			s.cfg.Logger.Warn("the ring went on past the turn this server would run; its hand does not start",
				slog.Uint64("turn", turn), slog.Uint64("shown_turn", shown), slog.Uint64("shown_primary", uint64(primary)))
		}
		return nil
	}
	if last.running() {
		s.cfg.Logger.Info("a later turn's move came here: the hand of the turn before stops", slog.Uint64("turn", last.turn), slog.Uint64("next", turn))
		last.end()
	}
	try := &handTry{turn: turn}
	if from != nil {
		try.key = from.KeyID
	}
	sn, err := s.sentinelOf(turn, from)
	if err != nil {
		// What went wrong is this server's log's, with its paths; the reason
		// is told to the custodians (closeOne).
		try.why, err = "it could not be made", fmt.Errorf("%w: %w", errNotMade, err)
	} else {
		try.run = s.runHand(turn, sn, from != nil)
	}
	s.mu.Lock()
	s.tried = try
	s.mu.Unlock()
	return err
}

// sentinelOf makes the sentinel of a turn: on the chain its outbox holds,
// or, before it sealed there, going on from the restore from — the genome
// restored put in the model's place, and the sentinel dealing to the set of
// custodians in force as this server held it at that move (lineageInto). With
// no restore it is the sentinel of the turn the policy takes the ring up in:
// where that ring went round under a policy before, the outbox holds its
// chain, or the sentinel is not made (sentinel.New), and no model is touched.
func (s *Server) sentinelOf(turn uint64, from *restorer.RingRestore) (HandSentinel, error) {
	outbox := s.cfg.ChainDir(s.cfg.Index, turn)
	var parent *bundle.Identity
	if from != nil {
		sealed, err := s.sealedIn(outbox)
		if err != nil {
			return nil, err
		}
		if !sealed {
			// The sentinel of the turn was made here once it armed there;
			// until then the genome restored is put in the model's place —
			// an outbox directory with nothing of the sentinel's in it is
			// not a turn it ran.
			if _, err := os.Stat(filepath.Join(outbox, sentinel.ArmingFile)); errors.Is(err, fs.ErrNotExist) {
				if err := s.putModel(*from); err != nil {
					return nil, err
				}
			} else if err != nil {
				return nil, fmt.Errorf("fleet: %w", err)
			}
			p, chain, err := s.restoredBundle(*from)
			if err != nil {
				return nil, err
			}
			parent = &p
			if err := s.lineageInto(outbox, chain, turn); err != nil {
				return nil, err
			}
		}
	}
	sn, err := s.cfg.Hand.Sentinel(turn, outbox, parent)
	if err != nil {
		return nil, fmt.Errorf("fleet: the sentinel of turn %d: %w", turn, err)
	}
	return sn, nil
}

// runHand runs the hand of a turn on its sentinel; restored says that it
// goes on from a restore.
func (s *Server) runHand(turn uint64, sn HandSentinel, restored bool) *handRun {
	h := s.cfg.Hand
	ctx, cancel := context.WithCancel(context.Background())
	r := &handRun{sentinel: sn, stop: cancel, done: make(chan struct{})}
	s.cfg.Logger.Info("the ring's hand runs the turn", slog.Uint64("turn", turn), slog.String("outbox", s.cfg.ChainDir(s.cfg.Index, turn)), slog.Bool("goes_on_from_a_restore", restored))
	go func() {
		defer close(r.done)
		rep, err := hand.Run(ctx, hand.Config{Sentinel: sn, Words: s.cfg.Threshold, Train: h.Train, Answer: h.Answer,
			Grace: h.Grace, Deaf: h.Deaf, Every: h.Every, Clock: s.cfg.Clock.Now, Log: s.cfg.Logger, Out: h.Out})
		if err != nil {
			r.why = "it did not run"
			s.cfg.Logger.Error("the ring's hand did not run", slog.Uint64("turn", turn), slog.String("err", err.Error()))
			return
		}
		r.moved, r.why = rep.Sentinel.Outcome == sentinel.OutcomeMoved, endOf(rep)
		why := ""
		if rep.Err != nil {
			why = rep.Err.Error()
		}
		s.cfg.Logger.Info("the ring's hand of the turn ended", slog.Uint64("turn", turn), slog.String("stopped", rep.Stopped),
			slog.String("sentinel", string(rep.Sentinel.Outcome)), slog.String("err", why), slog.Int("exits", len(rep.Exits)))
	}()
	return r
}

// endOf is how a hand ended, as the server says it to others: with no error
// of this machine in it.
func endOf(rep hand.Report) string {
	switch {
	case rep.Sentinel.Outcome == sentinel.OutcomeCompromised:
		return "its sentinel reported a compromise"
	case rep.Err != nil:
		return "its sentinel ended with an error"
	}
	return "its sentinel ended"
}

// handTurn is the turn this server's hand runs: the one after its latest
// restore whose gate passed, and that restore; or, on the server the policy
// takes the ring up on, the turn it takes it up in, with no restore. A restore
// whose move led to that turn or to one before it is no turn to run: such a
// turn is over, or it is the one the ring is taken up in, and what the genome
// restored became since is on the server the policy names.
func (s *Server) handTurn() (uint64, *restorer.RingRestore, bool, error) {
	turns, err := s.turns()
	if err != nil {
		return 0, nil, false, err
	}
	for _, turn := range turns {
		if turn < s.cfg.From {
			break
		}
		switch r, ok, err := restorer.LatestRingRestore(s.cfg.ofTheRing, s.turnDir(turn)); {
		case err != nil:
			return 0, nil, false, fmt.Errorf("fleet: %w", err)
		case ok:
			return r.Turn + 1, &r, true, nil
		}
	}
	return s.cfg.From, nil, s.cfg.Index == s.cfg.Hand.Start, nil
}

// sealedIn says whether this server's sentinel sealed a generation in the
// outbox: its chain there goes on, and needs no parent.
func (s *Server) sealedIn(outbox string) (bool, error) {
	chain, _, err := sentinel.ReadChain(outbox, s.cfg.SentinelKey.Public())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("fleet: %w", err)
	}
	return len(chain) > 0, nil
}

// What a server puts beside the model's directory has the directory's name and one
// of these behind it: a genome's copy on its way there; the model that a move found
// there (putModel), of which there is more than one where one before could not be
// removed; and what the start tries a rename on (takesAModel). The first two are
// removed by their names, whatever has them. So they are names that nobody else
// gives: what a person or training lays beside the model is theirs.
const (
	nextModel = ".ring-next"
	wasModel  = ".ring-was"
	tryModel  = ".ring-try"
)

var ofWasModel = regexp.MustCompile(`^\.ring-was(-[1-9][0-9]*)?$`)

// putModel puts the genome restored in the model's directory: a copy of
// the restored tree — which stays, the product's record under the receipt
// — held to the payload the receipt names, put in place of what was there
// at once. A copy that does not get there is not left beside it. The model that
// was there is put aside, and goes at the next look (clearAside): one that this
// user may not remove stands in the way of no move.
func (s *Server) putModel(r restorer.RingRestore) error {
	dir := s.cfg.Hand.ModelDir
	next := dir + nextModel
	// One that got there is here no more; what stays of one that did not goes with
	// the restore (destroyModelOf).
	defer func() { _ = os.RemoveAll(next) }()
	if err := os.RemoveAll(next); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	snap, err := contentdir.Copy(r.Tree, next)
	if err == nil && snap.PayloadSHA256 != r.PayloadSHA256 {
		err = fmt.Errorf("the tree restored is %s, and its receipt names %s", snap.PayloadSHA256, r.PayloadSHA256)
	}
	if err != nil {
		return fmt.Errorf("fleet: the model of turn %d's move: %w", r.Turn, err)
	}
	aside, err := s.cfg.Hand.aside()
	if err == nil {
		err = os.Rename(dir, aside)
	}
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		err = os.Rename(next, dir)
	}
	if err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	s.cfg.Logger.Info("the genome restored is the model", slog.Uint64("turn", r.Turn), slog.Uint64("generation", r.Generation), slog.String("model", dir))
	return nil
}

// aside is a name beside the model's directory that nothing has, for the model
// that a move finds there.
func (h *Hand) aside() (string, error) {
	name := h.ModelDir + wasModel
	for n := 2; ; n++ {
		switch _, err := os.Lstat(name); {
		case errors.Is(err, fs.ErrNotExist):
			return name, nil
		case err != nil:
			return "", err
		}
		name = fmt.Sprintf("%s%s-%d", h.ModelDir, wasModel, n)
	}
}

// clearAside removes the models that moves here put aside, and returns where they
// were. One that this user may not remove, for it is another's or something is
// mounted in it, is the error, and keeps no other: a genome in the clear, of which
// nobody else would say that it is left.
func (h *Hand) clearAside() (gone []string, err error) {
	above := filepath.Dir(h.ModelDir)
	beside, err := os.ReadDir(above)
	if err != nil {
		return nil, fmt.Errorf("fleet: %w", err)
	}
	var left []error
	for _, e := range beside {
		rest, is := strings.CutPrefix(e.Name(), filepath.Base(h.ModelDir))
		if !is || !ofWasModel.MatchString(rest) {
			continue
		}
		was := filepath.Join(above, e.Name())
		if err := os.RemoveAll(was); err != nil {
			left = append(left, fmt.Errorf("fleet: %w", err))
			continue
		}
		gone = append(gone, was)
	}
	return gone, errors.Join(left...)
}

// restoredBundle is the bundle a restore came from, in this server's copy
// of the chain of the turn it was restored in: the one of the generation
// its receipt names, of the digest it names; and that copy's directory.
func (s *Server) restoredBundle(r restorer.RingRestore) (bundle.Identity, string, error) {
	name := sentinel.BundleName(r.Generation)
	for i := uint32(1); ; i++ {
		if _, ok := s.cfg.SentinelOf(i); !ok {
			break
		}
		dir := s.cfg.ChainDir(i, r.Turn)
		id, err := bundle.Identify(filepath.Join(dir, name))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return bundle.Identity{}, "", fmt.Errorf("fleet: %w", err)
		case id.SHA256 == r.BundleSHA256:
			return id, dir, nil
		}
	}
	return bundle.Identity{}, "", fmt.Errorf("fleet: the bundle of generation %d that turn %d's move restored (%.12s) is in no copy of a chain of that turn here", r.Generation, r.Turn, r.BundleSHA256)
}

// lineageInto keeps, in the outbox of the turn this server goes on in, the
// lineage of the set of custodians in force as this server held it at the
// move it goes on from (ADR 0044, decision 9): the one kept beside the
// chain that move restored — where the copies put the lineage the chain's
// sentinel kept, and where the move's receiver kept one a custodian
// carried —, held to the policy (Config.SetOf). The sentinel of the turn
// then deals to the set it shows from its first generation, as a sentinel
// deals by a lineage another hand put in its outbox (ADR 0042, decision 9).
// An outbox that keeps a lineage keeps its own. Under a policy whose set
// does not change, or with nothing kept beside the chain, nothing is put
// there, and the sentinel deals to the set the policy names until the
// custodians' words show it another. A lineage that does not hold to the
// policy has no sentinel made on it: the turn's hand does not run.
func (s *Server) lineageInto(outbox, chain string, turn uint64) error {
	if s.cfg.SetOf == nil {
		return nil
	}
	held, err := sentinel.ReadLineage(outbox, s.cfg.PolicySerial)
	if err != nil {
		return fmt.Errorf("fleet: the lineage the outbox of turn %d keeps: %w", turn, err)
	}
	if held != nil {
		return nil
	}
	raw, err := sentinel.ReadLineage(chain, s.cfg.PolicySerial)
	if err != nil {
		return fmt.Errorf("fleet: the lineage kept beside the chain turn %d goes on from: %w", turn, err)
	}
	if raw == nil {
		return nil
	}
	if _, err := s.cfg.SetOf(raw); err != nil {
		return fmt.Errorf("fleet: the lineage kept beside the chain turn %d goes on from does not hold to the policy, and the sentinel of the turn is not made on it: %w", turn, err)
	}
	if err := os.MkdirAll(outbox, 0o700); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	if err := sentinel.WriteLineage(outbox, s.cfg.PolicySerial, raw); err != nil {
		return fmt.Errorf("fleet: the lineage put in the outbox of turn %d: %w", turn, err)
	}
	return nil
}

// Role is what this server says it is (ADR 0044, decision 3): with a
// hand, the primary of the turn its sentinel went on in while the hand of
// that turn runs, with the words its sentinel holds there; halted while
// that sentinel is — under the operator's stop, or its custodians not
// heard —, and once a hand this run tried is not running — its sentinel
// ended, reported a compromise, was not heard, or could not be made, and
// no model runs (sentinel.RoleHalted) —; and standing by otherwise: in no
// turn yet, its hand waiting for the words, its sentinel stood down for
// the ring moved on (ADR 0045, decision 6), or the restore it was to go on
// from closed because its move did not go on (decision 7) — but not after
// that sentinel reported a compromise. Without a hand, what its caller says
// (Config.Role).
func (s *Server) Role() (sentinel.ServerRole, uint64, [][]byte) {
	if s.cfg.Hand == nil {
		if s.cfg.Role == nil {
			return sentinel.RoleStandingBy, 0, nil
		}
		return s.cfg.Role()
	}
	s.mu.Lock()
	last := s.tried
	standsBy := last == nil || (last.closed && !last.reported)
	s.mu.Unlock()
	switch {
	case standsBy:
	case last.running():
		if _, halted := last.run.sentinel.Halted(); halted {
			return sentinel.RoleHalted, 0, nil
		}
		if turn, words, ok := last.run.sentinel.Went(); ok {
			return sentinel.RolePrimary, turn, words
		}
	case last.run == nil || !last.run.moved:
		return sentinel.RoleHalted, 0, nil
	}
	return sentinel.RoleStandingBy, 0, nil
}

// stopSerial is the serial of the operator's stop list this server's
// sentinel holds, as its statement says it (ADR 0044, decision 3): with a
// hand, the sentinel of the hand's turn; without, what its caller says
// (Config.StopSerial).
func (s *Server) stopSerial() (uint64, bool) {
	if s.cfg.Hand == nil {
		if s.cfg.StopSerial == nil {
			return 0, false
		}
		return s.cfg.StopSerial()
	}
	last := s.lastTry()
	if last == nil || last.run == nil {
		return 0, false
	}
	n := last.run.sentinel.StopSerial()
	return n, n != 0
}

// Own is the turn this server went on in, and true while it is the
// primary there and its sentinel holds the words of as many custodians as
// give a key back (failover.RingViewConfig.Own).
func (s *Server) Own() (uint64, bool) {
	role, turn, words := s.Role()
	return turn, role == sentinel.RolePrimary && len(words) >= s.cfg.Threshold
}
