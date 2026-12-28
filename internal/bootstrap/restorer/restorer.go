// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package restorer brings a genome up on the destination once its key
// has been released here (ADR 0011).
//
// The source releases a genome's key only to a TEE its operator's policy
// admits (ADR 0009, 0010). When that key lands in this daemon's keystore,
// the Restorer finds the sealed bundle whose header names the key — in a
// directory bundles are replicated to ahead of time, since without their
// keys they are opaque — opens it with the key where it lies, restores it
// all or nothing (internal/genome/restore), and has this TEE sign a
// receipt that says exactly what was restored. The source verifies that
// receipt against the release before it records the restore as done.
//
// Once a restore has ended, a tree stands under RestoreDir only beside its
// receipt. A restore that fails — the bundle does not open, its files
// cannot all be put in place, a required gate cannot be run, the receipt
// cannot be signed or kept — leaves nothing of its key there: no tree, no
// part of one, and no receipt of an earlier restore of that key. One that
// is signed for stays, whatever its gate said: the receipt says what it
// is. A restore the daemon did not live to end is not signed for either:
// the tree it left is removed when the daemon starts.
//
// The Restorer acts only on keys the source released. It never asks for
// a key, never moves a genome anywhere, and holds no policy of its own.
package restorer

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/restore"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
)

// DefaultMaxBundleBytes bounds a bundle received over the API when the
// configuration sets no bound: a gibibyte.
const DefaultMaxBundleBytes int64 = 1 << 30

// DefaultRescan is how often the Restorer looks again for the bundle of
// a key that arrived before its bundle did.
const DefaultRescan = 5 * time.Second

// idleLook is how often the Restorer looks at the bundles while no key waits
// for one.
const idleLook = time.Minute

// DefaultBodyReadTimeout bounds how long a bundle received over the API
// may take to arrive when the configuration sets no bound: the default
// time the destination's server gives its answer, past which an upload
// gets none.
const DefaultBodyReadTimeout = 30 * time.Second

// receiptSuffix names a restore's signed receipt beside its tree.
const receiptSuffix = ".receipt.json"

// Config bundles the Restorer's dependencies.
type Config struct {
	// BundleDir holds sealed .genome bundles waiting for their keys.
	BundleDir string
	// RestoreDir receives each genome at <RestoreDir>/<key id>/ and its
	// signed receipt at <RestoreDir>/<key id>.receipt.json.
	RestoreDir string
	// Keys holds released keys and opens with them in place; the
	// daemon's keystore.
	Keys bundle.Opener
	// Erase, if set, wipes a genome's key once its restore is signed for,
	// so the key does not stay in memory after its one use.
	Erase func(kid ids.KeyID) bool
	// TEE signs receipts; Kind is its family.
	TEE  tee.Producer
	Kind tee.Provider

	Logger *slog.Logger
	Clock  shared_time.Clock
	// Rescan: zero selects DefaultRescan.
	Rescan time.Duration

	// Retention is the operator's policy's rule (failover.Policy.Retention),
	// under a policy that names custodians: under its quarantine the
	// generation this destination assembles, and names to every custodian,
	// is one a failover may restore (sentinel.Retention.Choosable) sealed
	// no later than the cutoff — the sentinel's last word in its copy of
	// the outbox, less the quarantine (ADR 0042, decision 6). The
	// custodians refuse every generation sealed after the cutoff; a
	// destination that named those one by one stepped back from more than
	// a receipt can name, and restored nothing. And the newest sealed by
	// the cutoff may be one a machine a re-dealing brought in does not
	// hold. Nil, or one with no quarantine: none.
	Retention func() sentinel.Retention

	// MaxBundleBytes bounds a bundle received over the API (POST
	// /v1/genome/bundles); zero selects DefaultMaxBundleBytes.
	MaxBundleBytes int64

	// BodyReadTimeout bounds how long a bundle received over the API may
	// take to arrive: the time the server gives its answer, as for a
	// handshake. Zero selects DefaultBodyReadTimeout.
	BodyReadTimeout time.Duration

	// Gate, when set, runs the equivalence gate on every restored model
	// before the receipt is signed, and puts its verdict in the receipt.
	Gate *GateConfig

	// RequireGate, at a server of a fleet, is the least verdict of the gate
	// a move of the ring goes on from (receipt.GateEquivalent or
	// receipt.GateExact): a restore whose verdict is less failed, and is
	// signed for as one that did, so that its custodians go on without this
	// server at once (ADR 0044, decision 5). Empty elsewhere: a receipt says
	// the verdict, whatever it is.
	RequireGate string

	// AfterRestore, when set, is the one command run after a restore whose
	// gate passed (ADR 0041). It needs a required Gate.
	AfterRestore *AfterRestoreConfig

	// RefusedShares, when set, tells which shares were refused for a key
	// that came here in custodians' shares (ADR 0042), up to now: the
	// receipt of such a key's restore names them as they stand when it is
	// signed, and not only as they stood when the key was assembled.
	// acp-bootstrap hands it the Receiver's.
	RefusedShares func(kid ids.KeyID) []receipt.RefusedShare
	// LateReleases, when set, tells which releases of the sharing a key
	// came of reached this destination after the key was assembled, up to
	// now: the receipt names them (receipt.Custody.Late), so that a
	// custodian whose share was not needed holds the restore to its own
	// release (finding A6-9). A late release that comes after the receipt
	// is signed has it signed again (LateCame). acp-bootstrap hands it
	// the Receiver's.
	LateReleases func(kid ids.KeyID) []receipt.Release

	// WentOn, at a server of a fleet, says whether the server went on from
	// a restore of the turn this Restorer takes: whether its sentinel of the
	// turn after sealed. On a server that did not, a restore whose
	// decisions have ended (crosscloud.Delivery.Until) is one to be closed
	// (CloseRing), and nobody is told of it from that end on (Routes). Nil
	// elsewhere, where nothing closes a restore.
	WentOn func() (bool, error)

	// LetGo, at a server of a fleet, has the receiver let go of a key whose
	// restore failed, and of what was assembled of it, whose decisions end at
	// until (crosscloud.Receiver.LetGo). Nil elsewhere: there the key is
	// erased when its decisions end.
	LetGo func(kid ids.KeyID, until time.Time)

	// Earlier, at a server of a fleet, is the receipt of a restore of a turn
	// before the one this Restorer takes, by its key, when the server keeps
	// one it may tell of. A server that went on from a restore takes the
	// move of the turn after, and a custodian that has not seen it go on yet
	// asks for that receipt still. Nil elsewhere.
	Earlier func(kid string) (receipt.Signed, bool, error)
}

// Placeholders of an after-restore command's arguments, beside
// GenomePlaceholder: the bundle the genome was restored from, and its
// generation.
const (
	BundlePlaceholder     = "{bundle}"
	GenerationPlaceholder = "{generation}"
)

// DefaultAfterRestoreTimeout bounds an after-restore command when the
// configuration sets no bound.
const DefaultAfterRestoreTimeout = 60 * time.Second

// AfterRestoreConfig is the one command a destination runs after a restore
// its gate passed: what goes on there — training, a sentinel, answers — is
// started by it (ADR 0041). It runs once, after the receipt is signed and
// kept, with the restored tree in its arguments and no key. A restore that
// failed, or whose gate said FAIL, runs nothing; a daemon that restarts does
// not run it again.
type AfterRestoreConfig struct {
	Command []string // GenomePlaceholder, BundlePlaceholder and GenerationPlaceholder in an argument are filled in
	Env     []string // extra environment, KEY=VALUE
	Timeout time.Duration
	// outputGrace overrides afterRestoreOutputGrace; tests shorten it.
	outputGrace time.Duration
}

// AfterRestoreResult is what the after-restore command did.
type AfterRestoreResult struct {
	StartedAt time.Time `json:"started_at"`
	Seconds   float64   `json:"seconds"`
	ExitCode  int       `json:"exit_code"`
	Error     string    `json:"error,omitempty"`
	// LeftRunning: the command ended well, and a process it started still
	// held its output open when the destination stopped listening.
	LeftRunning bool `json:"left_running,omitempty"`
}

// afterRestoreOutputGrace is how long the destination goes on reading what
// an after-restore command says once the command itself has ended. The
// work the command starts goes on after it, and may hold that output open
// for good: it is not waited for longer than this.
const afterRestoreOutputGrace = 5 * time.Second

// State is where a released key's restore stands.
type State string

// States of a restore.
const (
	StateWaiting   State = "waiting_for_bundle"
	StateRestoring State = "restoring"
	StateGating    State = "gating"
	StateRestored  State = "restored"
	// StateGateFailed: restored, but the model's outputs miss their
	// references on this hardware. The receipt says so.
	StateGateFailed State = "gate_failed"
	// StateFailed: not restored, and not signed for. Nothing of its key is
	// left under RestoreDir.
	StateFailed State = "failed"
)

// Record is the public account of one released key's restore.
type Record struct {
	KeyID string `json:"key_id"`
	// The one release the key came in; absent for a key assembled here
	// from custodians' shares, whose releases Custody names (ADR 0042).
	DecisionID string           `json:"decision_id,omitempty"`
	RequestID  string           `json:"request_id,omitempty"`
	TokenID    string           `json:"token_id,omitempty"`
	Custody    *receipt.Custody `json:"custody,omitempty"`

	State         State           `json:"state"`
	KeyReceivedAt time.Time       `json:"key_received_at"`
	Bundle        string          `json:"bundle,omitempty"`
	BundleSHA256  string          `json:"bundle_sha256,omitempty"`
	StartedAt     *time.Time      `json:"started_at,omitempty"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	Result        *restore.Result `json:"result,omitempty"`
	Gate          *receipt.Gate   `json:"gate,omitempty"`
	Error         string          `json:"error,omitempty"`
	// AfterRestore is what the after-restore command did, when one is
	// configured and this restore's gate passed. It is not in the receipt,
	// which is signed before the command runs.
	AfterRestore *AfterRestoreResult `json:"after_restore,omitempty"`

	// ends, at a server of a fleet, is when the last of the decisions the
	// key came under ends (crosscloud.Delivery.Until); zero elsewhere, where
	// nothing closes a restore.
	ends time.Time
}

type entry struct {
	rec    Record
	signed *receipt.Signed
	// failed is the TEE's word that the restore failed, when it failed and
	// the TEE signed it (receipt.SignFailure): what a source believes the
	// failure on.
	failed *receipt.SignedFailure
	// next, at a server of a fleet, is a delivery of the key that came
	// while the restore of an earlier one ran or stood here: the key of
	// that one was erased at the end of its decisions, and has been
	// assembled again from shares released under newer ones. It is taken
	// once the earlier restore has failed or is closed (CloseRing).
	next *crosscloud.Delivery
	// unkept, at a server of a fleet, is why the end of the decision the key
	// came under is not kept beside its restore: the restore fails for it.
	unkept error
}

// indexed caches one bundle file's key ID, keyed by its size and mtime,
// and its digest once it was read for one.
type indexed struct {
	size  int64
	mtime time.Time
	kid   string // "" when the file is no v3 bundle
	// sum is the file's SHA-256 (hex), read once for a file of this size
	// and time; summed says that it was.
	sum    string
	summed bool
	// seen: the file, as it is now, was held to a seal record before; a
	// file that is not the bundle its record names is said once.
	seen bool
	// reading is the reading of the file, as it is now, for its digest,
	// while one is under way: whoever asks meanwhile waits for it and
	// reads nothing again.
	reading *reading
}

// reading is one reading of a bundle file for its digest.
type reading struct {
	done chan struct{}
	sum  string
	err  error
}

// Restorer restores released genomes. Construct with New; run Run in a
// goroutine; feed it deliveries with Delivered.
type Restorer struct {
	cfg Config
	log *slog.Logger

	mu      sync.Mutex
	entries map[string]*entry
	order   []string // key IDs in arrival order
	index   map[string]indexed
	// unread is why BundleDir, or a bundle file there, could not be read at
	// the last scan, and at is where a bundle of each key was last read there;
	// under scanMu.
	unread map[string]string
	at     map[string]string
	wake   chan struct{}

	// uploadMu orders bundles received over the API: the check that no
	// other bundle carries the same key, and the rename that stores one.
	uploadMu sync.Mutex
	// closeMu is held by whoever changes what stands of a restore that is
	// over — its receipt signed again (LateCame), or all of it closed
	// (CloseRing) — and by whoever begins one (begin): one after another,
	// each from what the one before left. over, under it, says that Run has
	// returned: a fleet's server left the turn, and closes what stands here
	// without this restorer (the function CloseRing).
	closeMu sync.Mutex
	over    bool
	// scanMu orders the readers of BundleDir's index: the restore loop
	// and whoever asks what is held whole. It is not held while a bundle
	// is read for its digest.
	scanMu sync.Mutex
	// identify reads a bundle file whole (bundle.Identify), and reads
	// counts the readings.
	identify func(path string) (bundle.Identity, error)
	reads    int

	// said is what this destination has read of the sentinel's words and
	// named to the custodians (words.go).
	said words

	// faults is what the log was told of the questions at the doors that came
	// to nothing for a reason of this host's own (fault).
	faults trouble.Kinds

	// sharesSaid is, for each generation whose shares file here was last
	// found to be another than its record names, what was said of it
	// (saysOfShares); under scanMu.
	sharesSaid map[uint64]string
}

// New validates cfg, creates the directories, loads the receipts of
// restores completed before a restart so they are still served, and
// removes the trees no receipt stands beside.
func New(cfg Config) (*Restorer, error) {
	if cfg.BundleDir == "" || cfg.RestoreDir == "" {
		return nil, errors.New("restorer: BundleDir and RestoreDir required")
	}
	if cfg.Keys == nil || cfg.TEE == nil || cfg.Kind == "" {
		return nil, errors.New("restorer: Keys, TEE and Kind required")
	}
	if cfg.Clock == nil {
		cfg.Clock = shared_time.NewSystemClock()
	}
	if cfg.MaxBundleBytes < 0 {
		return nil, errors.New("restorer: MaxBundleBytes must not be negative")
	}
	if cfg.MaxBundleBytes == 0 {
		cfg.MaxBundleBytes = DefaultMaxBundleBytes
	}
	switch {
	case cfg.BodyReadTimeout < 0:
		return nil, errors.New("restorer: BodyReadTimeout must not be negative")
	case cfg.BodyReadTimeout == 0:
		cfg.BodyReadTimeout = DefaultBodyReadTimeout
	}
	if cfg.Rescan <= 0 {
		cfg.Rescan = DefaultRescan
	}
	if a := cfg.AfterRestore; a != nil {
		switch {
		case len(a.Command) == 0 || strings.TrimSpace(a.Command[0]) == "":
			return nil, errors.New("restorer: AfterRestore needs a command")
		case a.Timeout < 0:
			return nil, errors.New("restorer: AfterRestore timeout must not be negative")
		case cfg.Gate == nil || !cfg.Gate.Required:
			return nil, errors.New("restorer: AfterRestore needs a required gate: nothing starts on a model that was not proven here")
		}
	}
	switch least := cfg.RequireGate; {
	case least == "":
	case least != receipt.GateEquivalent && least != receipt.GateExact:
		return nil, fmt.Errorf("restorer: RequireGate %q (want %s or %s)", least, receipt.GateEquivalent, receipt.GateExact)
	case cfg.Gate == nil || !cfg.Gate.Required:
		return nil, errors.New("restorer: RequireGate needs a required gate: a verdict is held to it")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	for _, d := range []string{cfg.BundleDir, cfg.RestoreDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("restorer: %w", err)
		}
	}
	r := &Restorer{
		cfg:        cfg,
		log:        log,
		entries:    map[string]*entry{},
		index:      map[string]indexed{},
		at:         map[string]string{},
		identify:   bundle.Identify,
		sharesSaid: map[uint64]string{},
		wake:       make(chan struct{}, 1),
	}
	if err := r.takeUp(); err != nil {
		return nil, &KeptError{err}
	}
	return r, nil
}

// KeptError is that a Restorer is not made for what RestoreDir holds of before:
// it does not read, or what is to go of it cannot be removed.
type KeptError struct{ err error }

func (e *KeptError) Error() string { return e.err.Error() }
func (e *KeptError) Unwrap() error { return e.err }

// takeUp takes up what RestoreDir holds of before: the restores signed for
// (loadReceipts), and what goes since no receipt stands beside it (sweep). What
// it holds is listed once for both: a tree is not taken for one without a receipt
// because the receipts were not found.
func (r *Restorer) takeUp() error {
	kept, err := os.ReadDir(r.cfg.RestoreDir)
	if err != nil {
		return fmt.Errorf("restorer: %w", err)
	}
	if err := r.loadReceipts(kept); err != nil {
		return err
	}
	return sweep(r.cfg.RestoreDir, kept, func(kid string) bool { return r.entries[kid] != nil }, r.log)
}

// sweep removes from dir, listed to hold kept, the trees no receipt stands
// beside: what a restore left when the daemon was stopped between writing the
// tree and signing for it; and the end of a decision kept beside no receipt,
// whose key went with the daemon. Only directories named as genome keys, and
// those ends, are a Restorer's to remove. A daemon that cannot remove one does
// not start; what of the others can go does.
func sweep(dir string, kept []os.DirEntry, signed func(kid string) bool, log *slog.Logger) error {
	var stay []error
	for _, n := range kept {
		kid := n.Name()
		if of, ok := strings.CutSuffix(kid, endsSuffix); ok && !n.IsDir() {
			if !signed(of) {
				if err := os.Remove(filepath.Join(dir, kid)); err != nil {
					stay = append(stay, fmt.Errorf("restorer: the end of a decision kept beside no receipt could not be removed: %w", err))
				}
			}
			continue
		}
		if signed(kid) || !n.IsDir() || !bundle.IsKeyID(kid) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, kid)); err != nil {
			stay = append(stay, fmt.Errorf("restorer: a tree without a receipt could not be removed: %w", err))
			continue
		}
		log.Warn("genome tree without a receipt removed", slog.String("key_id", kid), slog.String("why", "its restore did not end"))
	}
	return errors.Join(stay...)
}

// clear removes what restores of kid left under RestoreDir: the tree,
// whole or in part, the receipt, and the end of its decision kept beside
// it.
func (r *Restorer) clear(kid string) error {
	return errors.Join(
		os.RemoveAll(filepath.Join(r.cfg.RestoreDir, kid)),
		os.RemoveAll(filepath.Join(r.cfg.RestoreDir, kid+receiptSuffix)),
		os.RemoveAll(filepath.Join(r.cfg.RestoreDir, kid+endsSuffix)),
	)
}

// LateCame is told that a release of a key's sharing, or a share refused,
// reached this destination after the key was assembled
// (crosscloud.Config.OnLate). When
// the key's receipt is signed already it is signed again, naming the late
// releases as they stand now and the shares refused for the key up to now,
// and nothing else of it changed; it is kept, on disk first, in the place
// of the one before, which names fewer. Before the receipt is signed there
// is nothing to do: its signing names them (sign). A receipt that cannot be
// signed again stays as it was, and the next late release tries again.
// Each of the two is named as it is told (LateReleases, RefusedShares):
// a restorer told only of the shares refused signs again for them all the
// same. What comes once the decisions the key came under have ended is no
// part of that restore: it is of the key as it is assembled after them, and
// the receipt of the restore done anew names it. Nor is what comes once Run has
// returned: whoever asked for that restore goes by the receipt that stood then.
func (r *Restorer) LateCame(kid ids.KeyID) {
	if r.cfg.LateReleases == nil && r.cfg.RefusedShares == nil {
		return
	}
	r.closeMu.Lock()
	defer r.closeMu.Unlock()
	if r.over {
		return
	}
	r.mu.Lock()
	e := r.entries[string(kid)]
	var signed *receipt.Signed
	if e != nil && !r.ended(e.rec) {
		signed = e.signed
	}
	r.mu.Unlock()
	if signed == nil || signed.Receipt == nil {
		return
	}
	rc, err := receipt.Parse(signed.Receipt)
	if err != nil || rc.Custody == nil {
		r.log.Error("a late release came for a key whose receipt is not one of shares", slog.String("key_id", string(kid)))
		return
	}
	c := *rc.Custody
	if r.cfg.LateReleases != nil {
		c.Late = r.cfg.LateReleases(kid)
	}
	if r.cfg.RefusedShares != nil {
		c.Refused = r.cfg.RefusedShares(kid)
	}
	rc.Custody = &c
	again, err := receipt.Sign(rc, r.cfg.TEE)
	if err == nil {
		err = receipt.Save(filepath.Join(r.cfg.RestoreDir, string(kid)+receiptSuffix), again)
	}
	if err != nil {
		r.log.Error("the receipt could not be signed again with what came after the key was assembled", slog.String("key_id", string(kid)), slog.String("err", logSafe(err.Error())))
		return
	}
	r.mu.Lock()
	e.signed, e.rec.Custody = &again, &c // of a key that came again since, nothing is said
	r.mu.Unlock()
	r.log.Info("the receipt was signed again: it names what came after the key was assembled", slog.String("key_id", string(kid)), slog.Int("late", len(c.Late)), slog.Int("refused", len(c.Refused)))
}

// OfRing says whether a turn a receipt names is one of the ring asked about:
// under whichever policy of the operator's the ring has gone round under (ADR
// 0044, decision 2). The receipts of another ring, which the servers of a
// fleet may keep from before, are none of this one's.
type OfRing func(receipt.Ring) bool

// LastRingTurn is the latest turn of the ring that a genome key was restored
// from in any of dirs, as the signed receipts of the restores there say it
// (receipt.Custody.Ring), and false when none says one. A fleet server keeps
// the restores of each turn's move in a directory of their own, and says from
// them all, when it starts, the latest turn a key was assembled on it in
// (crosscloud.Custody.LastTurn). A restore closed because its move did not go
// on (CloseRing) counts: its key was assembled here in that turn.
func LastRingTurn(of OfRing, dirs ...string) (uint64, bool, error) {
	var last uint64
	known := false
	err := ringReceipts(of, dirs, []string{receiptSuffix, closedReceiptSuffix}, func(_ string, rc receipt.Receipt) {
		if turn := rc.Custody.Ring.Turn; !known || turn > last {
			last, known = turn, true
		}
	})
	return last, known, err
}

// RingRestore is a restore of a turn's move on a fleet server, as its
// signed receipt says it: the turn of the ring the key was assembled in,
// the key, the directory of that turn's restores it is in and the tree the
// genome was restored to, and the genome — its generation, the digests of
// its bundle and of its payload.
type RingRestore struct {
	Turn          uint64
	KeyID         string
	Dir           string
	Tree          string
	Generation    uint64
	BundleSHA256  string
	PayloadSHA256 string
	RestoredAt    time.Time
}

// LatestRingRestore is, of the restores in any of dirs whose gate ran and
// passed, the one of the latest turn of the ring, as their signed receipts
// say it, and false when there is none: what the ring's hand goes on from
// (ADR 0045, decision 1). A restore
// whose gate failed, or that no gate looked at, is not gone on from, as
// genome.after_restore — whose place the hand takes — runs on none. Of two
// in one turn, the one restored later. A restore closed because its move
// did not go on (CloseRing) is not gone on from.
func LatestRingRestore(of OfRing, dirs ...string) (RingRestore, bool, error) {
	var latest RingRestore
	known := false
	err := ringReceipts(of, dirs, []string{receiptSuffix}, func(dir string, rc receipt.Receipt) {
		if rc.Gate == nil || rc.Gate.Level == receipt.GateFail {
			return
		}
		r := ringRestoreOf(dir, rc)
		if !known || r.Turn > latest.Turn || (r.Turn == latest.Turn && r.RestoredAt.After(latest.RestoredAt)) {
			latest, known = r, true
		}
	})
	return latest, known, err
}

// ringRestoreOf is the restore in dir that rc is the receipt of.
func ringRestoreOf(dir string, rc receipt.Receipt) RingRestore {
	return RingRestore{Turn: rc.Custody.Ring.Turn, KeyID: rc.KeyID, Dir: dir, Tree: filepath.Join(dir, rc.KeyID), Generation: rc.Generation,
		BundleSHA256: rc.BundleSHA256, PayloadSHA256: rc.PayloadSHA256, RestoredAt: rc.RestoredAt}
}

// ringReceipts calls take with every receipt in dirs, under the names its
// suffixes give, of a key assembled in a turn of the ring, and the directory
// it is in; a receipt that does not read is an error, and so is a directory
// that does not, and neither keeps the others from being taken. A directory
// that is not there holds none.
func ringReceipts(of OfRing, dirs, suffixes []string, take func(dir string, rc receipt.Receipt)) error {
	var unread []error
	for _, dir := range dirs {
		kept, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			unread = append(unread, fmt.Errorf("restorer: %w", err))
		}
		var names []string
		for _, suffix := range suffixes {
			names = append(names, named(dir, kept, suffix)...)
		}
		for _, name := range names {
			_, rc, err := receipt.Load(name)
			if err != nil {
				unread = append(unread, fmt.Errorf("restorer: %w", err))
			} else if c := rc.Custody; c != nil && c.Ring != nil && of(*c.Ring) {
				take(dir, rc)
			}
		}
	}
	return errors.Join(unread...)
}

// named are the paths of what dir was listed to hold under names that end so,
// in the order of their names.
func named(dir string, kept []os.DirEntry, suffix string) []string {
	var names []string
	for _, e := range kept {
		if strings.HasSuffix(e.Name(), suffix) {
			names = append(names, filepath.Join(dir, e.Name()))
		}
	}
	return names
}

// loadReceipts reinstates completed restores from their receipts, of what
// RestoreDir was listed to hold.
func (r *Restorer) loadReceipts(kept []os.DirEntry) error {
	for _, name := range named(r.cfg.RestoreDir, kept, receiptSuffix) {
		s, rc, err := receipt.Load(name)
		if err != nil {
			return fmt.Errorf("restorer: %w", err)
		}
		restoredAt := rc.RestoredAt
		state := StateRestored
		if rc.Gate != nil && rc.Gate.Level == receipt.GateFail {
			state = StateGateFailed
		}
		// An end that does not read closes nothing, and the server says so at
		// each of its looks; the receipt is served as one that keeps none. A
		// restore that the server went on from has no more use for it.
		ends, _, err := Ends(r.cfg.RestoreDir, rc.KeyID)
		if err != nil && !r.wentOn() {
			r.log.Error("the end of the decisions a restore here came under does not read", slog.String("key_id", rc.KeyID), slog.String("err", logSafe(err.Error())))
		}
		r.entries[rc.KeyID] = &entry{
			rec: Record{
				KeyID: rc.KeyID, DecisionID: rc.DecisionID, RequestID: rc.RequestID, TokenID: rc.TokenID, Custody: rc.Custody,
				State: state, KeyReceivedAt: rc.KeyReceivedAt, BundleSHA256: rc.BundleSHA256,
				FinishedAt: &restoredAt, Gate: rc.Gate,
				Result: &restore.Result{
					Target: filepath.Join(r.cfg.RestoreDir, rc.KeyID), Files: rc.Files, BytesWritten: rc.Bytes,
					PayloadSHA256: rc.PayloadSHA256, TreeSHA256: rc.TreeSHA256,
				},
				ends: ends,
			},
			signed: &s,
		}
		r.order = append(r.order, rc.KeyID)
	}
	return nil
}

// Delivered takes note of a key release the Receiver accepted. Keys that
// do not name a genome (bundle.IsKeyID) are not the Restorer's. It does
// not wait for the restore. A key assembled in a turn of a fleet's ring
// has the end of its decision kept beside its restore first
// (Delivery.Until): at a server of a fleet what is restored and does not
// go on is destroyed then (ADR 0045, decision 7), and the restore of a key
// whose end is not known or cannot be kept fails before it begins. Elsewhere
// nothing closes a restore, and no end is kept.
//
// A key whose restore runs or stands here is not restored again. At a
// server of a fleet a delivery that finds one is of shares released under
// newer decisions than that restore's, which is closed at the end of its
// own: the delivery waits for that (entry.next), and the key is then
// restored anew, under a receipt that names the releases it came of.
func (r *Restorer) Delivered(d crosscloud.Delivery) {
	r.mu.Lock()
	for _, k := range d.KeyIDs {
		kid := string(k)
		if !bundle.IsKeyID(kid) {
			continue
		}
		if e, known := r.entries[kid]; known && e.rec.State != StateFailed && e.rec.State != StateGateFailed {
			switch {
			case !ofTheRing(d):
				continue // already restored or on its way
			case e.rec.State != StateWaiting:
				again := d
				e.next = &again
				r.log.Info("genome key assembled here again from custodians' shares: it is restored anew once the restore of its earlier decisions is closed", slog.String("key_id", kid))
				continue
			}
		}
		r.takeLocked(kid, d)
	}
	r.mu.Unlock()
	r.stir()
}

// ofTheRing reports whether a delivery is of a key assembled in a turn of
// a fleet's ring.
func ofTheRing(d crosscloud.Delivery) bool { return d.Custody != nil && d.Custody.Ring != nil }

// takeLocked puts the restore of kid from delivery d on its way, in the
// place of what an earlier delivery of the key left here. The caller holds
// the lock.
func (r *Restorer) takeLocked(kid string, d crosscloud.Delivery) {
	var ends time.Time
	var unkept error
	if ofTheRing(d) {
		ends = d.Until
		unkept = WriteEnds(r.cfg.RestoreDir, kid, ends)
	}
	if _, known := r.entries[kid]; !known {
		r.order = append(r.order, kid)
	}
	r.entries[kid] = &entry{rec: Record{
		KeyID: kid, DecisionID: string(d.DecisionID), RequestID: string(d.RequestID), TokenID: string(d.TokenID), Custody: d.Custody,
		State: StateWaiting, KeyReceivedAt: d.At, ends: ends,
	}, unkept: unkept}
	if c := d.Custody; c != nil {
		r.log.Info("genome key assembled here from custodians' shares; restore queued", slog.String("key_id", kid),
			slog.String("sharing", c.Sharing), slog.Int("releases", len(c.Releases)), slog.Int("refused", len(c.Refused)))
		return
	}
	r.log.Info("genome key released here; restore queued", slog.String("key_id", kid), slog.String("decision_id", string(d.DecisionID)))
}

// takeNextLocked takes the delivery that waited for the earlier restore of
// kid to end, and reports whether there was one to take: its key is here
// until its own decisions end, and one whose decisions have ended too is
// let go. The caller holds the lock, and stirs the restore loop after it.
func (r *Restorer) takeNextLocked(kid string) bool {
	e := r.entries[kid]
	if e == nil || e.next == nil || !r.cfg.Clock.Now().Before(e.next.Until) {
		return false
	}
	r.takeLocked(kid, *e.next)
	return true
}

// stir has the restore loop look again now, and not at the next rescan.
func (r *Restorer) stir() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Run restores released genomes until ctx ends: at once when a key
// arrives, and every Rescan for keys whose bundle has not arrived yet.
// Restores run one at a time. It looks at the bundles when it starts, and
// goes on to while no key waits (idleLook): what cannot be read is said
// before a key comes for it, when somebody has the time to put it right. Once
// it has returned nothing of a restore here changes any more.
func (r *Restorer) Run(ctx context.Context) {
	defer func() {
		r.closeMu.Lock()
		r.over = true
		r.closeMu.Unlock()
	}()
	t, idle := time.NewTicker(r.cfg.Rescan), time.NewTicker(idleLook)
	defer t.Stop()
	defer idle.Stop()
	r.scan()
	for {
		r.work(ctx)
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-t.C:
		case <-idle.C:
			r.scan()
		}
	}
}

func (r *Restorer) work(ctx context.Context) {
	waiting := r.waiting()
	if len(waiting) == 0 {
		return
	}
	found := r.scan()
	for _, kid := range waiting {
		if ctx.Err() != nil {
			return
		}
		path, ok := found[kid]
		if !ok && r.inTheRing(kid) {
			path, ok = r.wasAt(kid)
		}
		switch err := r.unkept(kid); {
		case err != nil:
			r.failed(kid, err, r.cfg.Clock.Now())
		case ok:
			r.restoreOne(kid, path)
		}
	}
}

// unkept is why the restore of kid, which waits, does not begin: the end of its
// decision is not kept beside it.
func (r *Restorer) unkept(kid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.entries[kid]; e != nil {
		return e.unkept
	}
	return nil
}

// begin takes the restore of kid in hand, from the bundle at path. It does not
// where the key waits no more: its server closed what an earlier restore of it had
// left, and let go of it (CloseRing).
func (r *Restorer) begin(kid, path string, at time.Time) bool {
	r.closeMu.Lock()
	defer r.closeMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entries[kid]
	if e == nil || e.rec.State != StateWaiting {
		return false
	}
	e.rec.State, e.rec.Bundle, e.rec.StartedAt = StateRestoring, path, &at
	return true
}

// wasAt is where a bundle of that key was last read here. A server of a fleet
// is given the key of a generation that it held whole and named. Where the
// bundle is closed by then, or gone, the restore ends on that, and is not
// waited for until the decision ends (restoreOne).
func (r *Restorer) wasAt(kid string) (string, bool) {
	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	path, ok := r.at[kid]
	return path, ok
}

// inTheRing: the key was assembled in a turn of a fleet's ring.
func (r *Restorer) inTheRing(kid string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entries[kid]
	return e != nil && e.rec.Custody != nil && e.rec.Custody.Ring != nil
}

func (r *Restorer) waiting() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, kid := range r.order {
		if r.entries[kid].rec.State == StateWaiting {
			out = append(out, kid)
		}
	}
	return out
}

// scan maps key IDs to the bundle files in BundleDir that carry them,
// reading only the header of files it has not seen unchanged before. A file
// that cannot be read is not taken for another kind of file: it is looked at
// again at every scan, for what is put right there may leave its size and its
// time as they were. So may what closes a file: each is opened at every scan.
func (r *Restorer) scan() map[string]string {
	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	entries, err := os.ReadDir(r.cfg.BundleDir)
	return r.look(entries, err)
}

// look is scan, of what BundleDir was listed to hold. What cannot be read is
// said once, for as long as the reason stays the same. scanMu is held.
func (r *Restorer) look(entries []os.DirEntry, err error) map[string]string {
	before := r.unread
	r.unread = map[string]string{}
	unread := func(path string, err error) bool {
		if err == nil {
			return false
		}
		r.unread[path] = err.Error()
		if before[path] != err.Error() {
			r.log.Warn("a genome bundle cannot be read here; it is looked at again", slog.String("path", path), slog.String("err", err.Error()))
		}
		return true
	}
	unread(r.cfg.BundleDir, err)
	found := map[string]string{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".genome") {
			continue
		}
		name := filepath.Join(r.cfg.BundleDir, e.Name())
		info, err := os.Stat(name)
		if errors.Is(err, fs.ErrNotExist) && e.Type()&fs.ModeSymlink == 0 {
			continue // it has gone since: no link that leads nowhere
		}
		if err == nil && !info.Mode().IsRegular() {
			continue
		}
		c, ok := r.index[name]
		switch {
		case err != nil:
		case ok && c.size == info.Size() && c.mtime.Equal(info.ModTime()):
			err = opens(name)
		default:
			c = indexed{size: info.Size(), mtime: info.ModTime()}
			if c.kid, err = headerKeyID(name); err == nil {
				if c.kid == "" {
					r.log.Warn("not a v3 genome bundle; ignored", slog.String("file", name))
				}
				r.index[name] = c
			}
		}
		if !unread(name, err) && c.kid != "" {
			found[c.kid], r.at[c.kid] = name, name
		}
	}
	return found
}

// opens is why a file does not open.
func opens(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// Whole returns the newest generation this destination holds whole (ADR
// 0042, decisions 6 and 9): of the chain of seal records in BundleDir
// that verify under sentinelKey — the key the operator's policy names —
// the newest whose key custodians hold in shares, whose shares file stands
// beside it and is the sharing the record commits to, and whose bundle is
// here with the digest the record names. BundleDir is then a copy of the
// primary's outbox, records and shares files with the bundles. A bundle
// that is here in part, or damaged, is not the generation's bundle: the
// generation before it is the newest held whole. False when none is.
//
// It is what a destination under custody tells every custodian it is
// assembling, and what it answers a custodian that asks what it holds: a
// custodian destroys what opens its shares of earlier generations on that
// answer, so the bundle is read, and not only found. A file is read once
// for as long as its size and time stay what they were, and only when it
// is as long as its record says: a bundle that is still arriving is not
// read at every question.
//
// The record's signature keeps a stray or a stale file from being named.
// Whether the record carries the primary chip's report at the measurement
// the policy pins is for each custodian to hold it to, as it holds every
// generation it releases a share of.
func (r *Restorer) Whole(sentinelKey crypto.SuitePublicKey) (sentinel.WholeGeneration, bool, error) {
	whole, ok, _, err := r.whole(sentinelKey, nil, false)
	return sentinel.WholeGeneration{Generation: whole.Generation, KeyID: whole.KeyID, BundleSHA256: whole.BundleSHA256}, ok, err
}

// HeldWhole is Whole with when the generation's seal record says it was
// sealed: what a server of a fleet says of itself to one that asks (ADR
// 0044, decision 3). A custodian holds that time to the newest generation
// it has a record of, and chooses no server whose copy is too far behind.
func (r *Restorer) HeldWhole(sentinelKey crypto.SuitePublicKey) (sentinel.HeldWhole, bool, error) {
	whole, ok, _, err := r.whole(sentinelKey, nil, false)
	return whole, ok, err
}

// whole is Whole with the generations a destination has stepped back from
// (ADR 0042, decision 6) stepped over: setAside is asked of each
// generation that is held whole, the newest first, and one it sets aside
// is not the answer — the newest held whole before it is. It also says
// how many were stepped over. A nil setAside sets none aside.
func (r *Restorer) whole(sentinelKey crypto.SuitePublicKey, setAside func(ids.KeyID) bool, assembling bool) (sentinel.HeldWhole, bool, int, error) {
	over := 0
	chain, _, err := sentinel.ReadChain(r.cfg.BundleDir, sentinelKey)
	if err != nil {
		return sentinel.HeldWhole{}, false, over, fmt.Errorf("restorer: %w", err)
	}
	held := r.scan()
	// What it assembles under a quarantine is a generation a failover may
	// restore, sealed by the cutoff; what it holds whole, which a custodian
	// destroys keys by and counts the standby's window from, is the newest
	// it holds.
	cutoff, quarantined := r.cutoff(sentinelKey)
	quarantined = quarantined && assembling
	var choosable map[uint64]bool
	// What this walk finds of the shares files, the newest generation
	// first: said when it ends.
	var shares []sharesFound
	defer func() { r.saysOfShares(chain, shares) }()
	for i := len(chain) - 1; i >= 0; i-- {
		rec := chain[i]
		if rec.Custody == nil {
			continue
		}
		_, err := sentinel.CheckShares(r.cfg.BundleDir, rec)
		shares = append(shares, sharesFound{generation: rec.Generation, err: err})
		if err != nil {
			continue
		}
		path, ok := held[rec.KeyID]
		if !ok {
			continue
		}
		if sum, first, err := r.digest(path, rec.BundleBytes); err != nil || sum != rec.BundleSHA256 {
			if first {
				why := fmt.Sprintf("its digest is %s; the seal record of generation %d names %s", sum, rec.Generation, rec.BundleSHA256)
				if err != nil {
					why = err.Error()
				}
				r.log.Warn("a bundle here is not the one its generation's record names; the generation is not held whole",
					slog.String("bundle", filepath.Base(path)), slog.String("key_id", rec.KeyID), slog.String("why", why))
			}
			continue
		}
		if quarantined && choosable == nil {
			choosable = r.retention().Choosable(chain, rec.Generation, true)
		}
		if quarantined && (rec.SealedAt.After(cutoff) || !choosable[rec.Generation]) {
			continue
		}
		if setAside != nil && setAside(ids.KeyID(rec.KeyID)) {
			over++
			continue
		}
		return sentinel.HeldWhole{Generation: rec.Generation, KeyID: rec.KeyID, BundleSHA256: rec.BundleSHA256, SealedAt: rec.SealedAt}, true, over, nil
	}
	return sentinel.HeldWhole{}, false, over, nil
}

// cutoff is the quarantine's cutoff as this destination's copy of the
// outbox has it: the sentinel's last word there — the later of its
// heartbeat and its report of a compromise, each under the sentinel's key —,
// less the quarantine. False with no quarantine, or no word of the
// sentinel's here: what it holds whole is then named as it is, and a
// custodian refuses what is within the quarantine as before.
func (r *Restorer) cutoff(sentinelKey crypto.SuitePublicKey) (time.Time, bool) {
	quarantine := r.retention().Quarantine
	if quarantine <= 0 {
		return time.Time{}, false
	}
	var at time.Time
	if raw, err := sentinel.ReadPublicFile(r.cfg.BundleDir, sentinel.HeartbeatFile); err == nil {
		if h, err := sentinel.ParseHeartbeat(raw, sentinelKey); err == nil {
			at = h.At
		}
	}
	if raw, err := sentinel.ReadPublicFile(r.cfg.BundleDir, sentinel.CompromiseFile); err == nil {
		if c, err := sentinel.ParseCompromise(raw, sentinelKey); err == nil && c.DetectedAt.After(at) {
			at = c.DetectedAt
		}
	}
	if at.IsZero() {
		return time.Time{}, false
	}
	return at.Add(-quarantine), true
}

// retention is the operator's policy's rule, or none.
func (r *Restorer) retention() sentinel.Retention {
	if r.cfg.Retention == nil {
		return sentinel.Retention{}
	}
	return r.cfg.Retention()
}

// Assembling returns the key of the newest generation this destination
// holds whole (Whole) and has not stepped back from: what it tells every
// custodian, under its TEE's quote, that it is assembling. setAside says
// which generations it has stepped back from — those so many custodians
// have refused that as many as the threshold can no longer release them
// (ADR 0042, decision 6); it is asked only of generations held whole, the
// newest first, and nil sets none aside. An error when no generation is
// left to name.
func (r *Restorer) Assembling(sentinelKey crypto.SuitePublicKey, setAside func(ids.KeyID) bool) (ids.KeyID, error) {
	whole, ok, over, err := r.whole(sentinelKey, setAside, true)
	switch {
	case err != nil:
		return "", err
	case !ok && over > 0:
		return "", fmt.Errorf("restorer: the bundle directory holds %d generations whole, and this destination has stepped back from each: the custodians' refusals stand, and nothing it holds whole is older", over)
	case !ok:
		return "", errors.New("restorer: the bundle directory holds no generation whole: a bundle with the digest its seal record names, that record under the policy's sentinel key, and its shares")
	}
	return ids.KeyID(whole.KeyID), nil
}

// sharesFound is what one walk found of a generation's shares file: nil
// when it is what the generation's record names.
type sharesFound struct {
	generation uint64
	err        error
}

// saysOfShares says why a shares file here is not what its generation's
// record names — another file under that name, which whoever can write
// here can put there; one that does not parse, or is not of the sharing
// the record commits to —: the generation is not held whole for it, the
// one before it is named in its place, and whoever runs this destination
// reads here why. It is said once for as long as the file stays what it
// is. A file that is not here yet is on its way, and nothing is said of
// it. What was said of a generation the chain no longer holds is
// forgotten.
func (r *Restorer) saysOfShares(chain []sentinel.SealRecord, found []sharesFound) {
	var say []sharesFound
	r.scanMu.Lock()
	if len(chain) > 0 {
		for g := range r.sharesSaid {
			if g < chain[0].Generation {
				delete(r.sharesSaid, g)
			}
		}
	}
	for _, f := range found {
		if f.err == nil || errors.Is(f.err, os.ErrNotExist) {
			delete(r.sharesSaid, f.generation)
			continue
		}
		if why := f.err.Error(); r.sharesSaid[f.generation] != why {
			r.sharesSaid[f.generation] = why
			say = append(say, f)
		}
	}
	r.scanMu.Unlock()
	for _, f := range say {
		r.log.Warn("the shares file here is not what its generation's record names; the generation is not held whole",
			slog.Uint64("generation", f.generation), slog.String("why", f.err.Error()))
	}
}

// digest returns the SHA-256 (hex) of the bundle file at path, which a
// seal record says is size bytes, and whether this is the first time the
// file, as it is now, is asked for. A file of another size is not that
// bundle — it is here in part, or it is another file — and is not read.
// The file is read once for as long as its size and time stay what they
// were when the reading began: a file that changes while it is read has
// another size or time afterwards, and is read again. The reading is done
// outside the scan's lock, so the restore loop goes on meanwhile; whoever
// asks for the same file while it is read waits for that reading.
func (r *Restorer) digest(path string, size int64) (sum string, first bool, err error) {
	r.scanMu.Lock()
	before, err := os.Stat(path)
	if err != nil {
		r.scanMu.Unlock()
		return "", true, err
	}
	c, known := r.index[path]
	if !known || c.size != before.Size() || !c.mtime.Equal(before.ModTime()) {
		c = indexed{size: before.Size(), mtime: before.ModTime()}
		if c.kid, err = headerKeyID(path); err != nil {
			r.scanMu.Unlock()
			return "", true, err
		}
	}
	first, c.seen = !c.seen, true
	switch {
	case c.size != size:
		r.index[path] = c
		r.scanMu.Unlock()
		return "", first, fmt.Errorf("it is %d bytes; the seal record names %d", c.size, size)
	case c.summed:
		r.index[path] = c
		r.scanMu.Unlock()
		return c.sum, first, nil
	}
	rd := c.reading
	mine := rd == nil
	if mine {
		rd = &reading{done: make(chan struct{})}
		c.reading = rd
		r.reads++
	}
	r.index[path] = c
	r.scanMu.Unlock()
	if !mine {
		<-rd.done
		return rd.sum, first, rd.err
	}
	// Whatever becomes of the reading, those who wait for it are let go
	// and the file is free to be read again.
	rd.err = errors.New("the reading of the bundle did not finish")
	defer func() {
		r.scanMu.Lock()
		// The digest is kept for the file as it was when the reading
		// began; a file the scan has found changed since has an entry of
		// its own.
		if cur, ok := r.index[path]; ok && cur.reading == rd {
			cur.reading = nil
			if rd.err == nil {
				cur.sum, cur.summed = rd.sum, true
			}
			r.index[path] = cur
		}
		r.scanMu.Unlock()
		close(rd.done)
	}()
	id, err := r.identify(path)
	if err == nil && id.Size != size {
		err = fmt.Errorf("it was %d bytes when it was read; the seal record names %d", id.Size, size)
	}
	rd.sum, rd.err = id.SHA256, err
	return rd.sum, first, rd.err
}

// headerKeyID is the key ID that a bundle file's header names, "" where the
// file is no v3 bundle. The error is that of a file that cannot be read:
// what it is, is not known then.
func headerKeyID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	br, err := bundle.NewReader(bufio.NewReader(f))
	var failed *fs.PathError
	switch {
	case errors.As(err, &failed):
		return "", err
	case err != nil:
		return "", nil
	}
	return br.Header.KeyID, nil
}

// restoreOne restores the bundle at path with the key kid. One that does not
// open leaves the key waiting: it was closed since the scan, or is gone, and
// the next scan looks for it again. At a server of a fleet it ends the restore:
// the turn goes on at another server (ADR 0044, decision 5).
func (r *Restorer) restoreOne(kid, path string) {
	if opens(path) != nil && !r.inTheRing(kid) {
		return
	}
	started := r.cfg.Clock.Now().UTC()
	if !r.begin(kid, path, started) {
		return
	}
	r.log.Info("genome restore started", slog.String("key_id", kid), slog.String("bundle", path))

	target := filepath.Join(r.cfg.RestoreDir, kid)
	res, bundleSHA, h, err := r.open(kid, path, target)
	finished := r.cfg.Clock.Now().UTC()
	var verdict *receipt.Gate
	if err == nil && r.cfg.Gate != nil {
		verdict, err = r.runGate(kid, target)
	}
	if least := r.cfg.RequireGate; err == nil && least != "" && !verdict.Meets(least) {
		r.update(kid, func(rec *Record) { rec.Gate = verdict })
		err = fmt.Errorf("restorer: the gate's verdict is %s, and a move of the ring goes on from %s or better", verdict.Level, least)
	}
	if err == nil {
		err = r.sign(kid, h, res, bundleSHA, started, finished, verdict)
	}
	if err != nil {
		r.failed(kid, err, finished)
		return
	}
	r.log.Info("genome restored",
		slog.String("key_id", kid),
		slog.String("target", res.Target),
		slog.Int("files", res.Files),
		slog.Int64("bytes", res.BytesWritten),
		slog.String("payload_sha256", res.PayloadSHA256),
		slog.String("tree_sha256", res.TreeSHA256),
		slog.String("bundle_sha256", bundleSHA),
		slog.Float64("restore_seconds", finished.Sub(started).Seconds()),
	)
	if r.cfg.AfterRestore != nil && verdict != nil && verdict.Level != receipt.GateFail {
		r.afterRestore(kid, target, path, h.Generation)
	}
}

// failed ends kid's restore, which came to err. It is not signed for, and
// nothing of its key stays under RestoreDir: not the tree — whole, or the part a
// move that failed midway left — and not the receipt of an earlier restore of
// this key, which would speak for a tree that is gone.
func (r *Restorer) failed(kid string, err error, at time.Time) {
	if rmErr := r.clear(kid); rmErr != nil {
		err = fmt.Errorf("%w; restorer: what the failed restore left could not be removed: %w", err, rmErr)
	}
	r.log.Error("genome restore failed", slog.String("key_id", kid), slog.String("err", err.Error()))
	r.fail(kid, r.byRole(err.Error()), at)
}

// fail is the end of kid's restore that failed at a time, for the reason
// why: it did not open, or its gate did not pass it; or it was signed for,
// and its server, one of a fleet, cannot go on from it and closed it on the
// disk (CloseRing). Nothing of the restore is left under RestoreDir by then.
// Whoever asks for its receipt is told that it failed, under the TEE's
// signature: what a source believes a restore failed on, and nothing else
// this destination answers. One the TEE does not sign leaves the sources
// asking until their decisions close (receipt.Failure). At a server of a
// fleet the key is let go of then, its last use past (Config.LetGo).
//
// When the key came again meanwhile, under newer decisions, that delivery
// is restored now: its custodians wait for a restore of their own, and hear
// nothing of this one.
func (r *Restorer) fail(kid, why string, at time.Time) {
	at = at.UTC()
	signed, err := receipt.SignFailure(receipt.Failure{
		Schema: receipt.FailureSchema, KeyID: kid, DestinationKind: string(r.cfg.Kind),
		DestinationMeasurement: hex.EncodeToString(r.cfg.TEE.Measurement()), Reason: receipt.FailureReason(why), FailedAt: at,
	}, r.cfg.TEE)
	if err != nil {
		r.log.Error("the TEE did not sign that the restore failed: the sources are told nothing they can believe", slog.String("key_id", kid), slog.String("err", err.Error()))
	}
	r.mu.Lock()
	if r.takeNextLocked(kid) {
		r.mu.Unlock()
		r.stir()
		return
	}
	e := r.entries[kid]
	if e == nil {
		r.mu.Unlock()
		return // no restore of that key is told of here
	}
	e.rec.State, e.rec.FinishedAt, e.rec.Error, e.signed, e.failed = StateFailed, &at, why, nil, nil
	if err == nil {
		e.failed = &signed
	}
	ends := e.rec.ends
	r.mu.Unlock()
	if r.cfg.LetGo != nil {
		r.cfg.LetGo(ids.KeyID(kid), ends)
	}
}

// byRole is an error as the destination says it on the wire — in a
// restore's record and in the failure the TEE signs, which every source
// believes —: its directories named by what they are, not where they are
// on this machine (finding A8-6). Its log keeps the error as it was. The
// longer directory is named first: one may hold the other.
func (r *Restorer) byRole(msg string) string {
	type dir struct{ path, role string }
	dirs := []dir{{filepath.Clean(r.cfg.BundleDir), "the bundle directory"}, {filepath.Clean(r.cfg.RestoreDir), "the restore directory"}}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i].path) > len(dirs[j].path) })
	var pairs []string
	for _, d := range dirs {
		if d.path != "." && d.path != "/" {
			pairs = append(pairs, d.path, d.role)
		}
	}
	return strings.NewReplacer(pairs...).Replace(msg)
}

// onTheWire is the record as this destination gives it to whoever asks
// (Routes: the account of its restores, and the record beside a receipt
// there is none of): it names no path of this host's. The bundle is named
// by its file name, beside its digest and the key; the restored tree by
// the restore — its directory's name under the restore directory —; what
// the after-restore command came to by how it ended, for its words carry
// the paths it was given and its own. The record, and the log, keep them:
// they are the host's.
func (rec Record) onTheWire() Record {
	if rec.Bundle != "" {
		rec.Bundle = filepath.Base(rec.Bundle)
	}
	if rec.Result != nil {
		res := *rec.Result
		res.Target = filepath.Base(res.Target)
		rec.Result = &res
	}
	if a := rec.AfterRestore; a != nil && a.Error != "" {
		said := *a
		switch {
		case strings.HasPrefix(a.Error, "ran out of time after "):
			said.Error, _, _ = strings.Cut(a.Error, ":")
		case a.ExitCode < 0:
			said.Error = "the command did not start, or was ended by a signal"
		default:
			said.Error = fmt.Sprintf("the command exited with code %d", a.ExitCode)
		}
		rec.AfterRestore = &said
	}
	return rec
}

// afterRestore runs the configured command once for a restore whose gate
// passed and keeps what it did on the restore's record. The restore is
// signed for and stays restored whatever the command does.
func (r *Restorer) afterRestore(kid, target, bundlePath string, generation uint64) {
	a := r.cfg.AfterRestore
	fill := strings.NewReplacer(GenomePlaceholder, target, BundlePlaceholder, bundlePath, GenerationPlaceholder, strconv.FormatUint(generation, 10))
	argv := make([]string, len(a.Command))
	for i, arg := range a.Command {
		argv[i] = fill.Replace(arg)
	}
	timeout := a.Timeout
	if timeout == 0 {
		timeout = DefaultAfterRestoreTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if len(a.Env) > 0 {
		cmd.Env = append(os.Environ(), a.Env...)
	}
	said := &lastBytes{max: 2 << 10}
	cmd.Stdout, cmd.Stderr = said, said
	cmd.WaitDelay = afterRestoreOutputGrace
	if a.outputGrace > 0 {
		cmd.WaitDelay = a.outputGrace
	}

	started := r.cfg.Clock.Now().UTC()
	err := cmd.Run()
	res := &AfterRestoreResult{StartedAt: started, Seconds: r.cfg.Clock.Now().UTC().Sub(started).Seconds(), ExitCode: -1}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		// The command ended with status 0; what is left is a process it
		// started, still holding its output. Starting what goes on is what
		// the command is for: that is not its failure.
		err, res.LeftRunning = nil, true
	}
	if err != nil {
		res.Error = err.Error()
		if ctx.Err() != nil {
			res.Error = fmt.Sprintf("ran out of time after %s", timeout)
		}
		if tail := strings.Join(strings.Fields(string(said.buf)), " "); tail != "" {
			res.Error += ": " + tail
		}
	}
	r.update(kid, func(rec *Record) { rec.AfterRestore = res })
	if err != nil {
		r.log.Error("after-restore command failed", slog.String("key_id", kid), slog.Int("exit_code", res.ExitCode), slog.String("err", res.Error))
		return
	}
	r.log.Info("after-restore command done", slog.String("key_id", kid), slog.Uint64("generation", generation), slog.Float64("seconds", res.Seconds),
		slog.Bool("left_a_process_running", res.LeftRunning))
}

// lastBytes keeps the end of what is written to it.
type lastBytes struct {
	max int
	buf []byte
}

func (l *lastBytes) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	if over := len(l.buf) - l.max; over > 0 {
		l.buf = l.buf[over:]
	}
	return len(p), nil
}

// open restores the bundle at path into target with the released key,
// hashing the bundle file as it streams.
func (r *Restorer) open(kid, path, target string) (restore.Result, string, bundle.Header, error) {
	f, err := os.Open(path)
	if err != nil {
		return restore.Result{}, "", bundle.Header{}, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	br, err := bundle.NewReader(io.TeeReader(bufio.NewReaderSize(f, 1<<20), h))
	if err != nil {
		return restore.Result{}, "", bundle.Header{}, err
	}
	if br.Header.KeyID != kid {
		return restore.Result{}, "", bundle.Header{}, fmt.Errorf("restorer: %s now carries key %s", path, br.Header.KeyID)
	}
	res, err := restore.Restore(br.Header, br.Payload(r.cfg.Keys), target)
	if err != nil {
		return restore.Result{}, "", bundle.Header{}, err
	}
	return res, hex.EncodeToString(h.Sum(nil)), br.Header, nil
}

// runGate proves the restored model works here, or says it does not. A
// genome that cannot be gated is signed for without a verdict, unless
// the gate is required.
func (r *Restorer) runGate(kid, target string) (*receipt.Gate, error) {
	r.update(kid, func(rec *Record) { rec.State = StateGating })
	r.log.Info("genome gate started", slog.String("key_id", kid))
	verdict, err := r.cfg.Gate.gate(target)
	switch {
	case err != nil && r.cfg.Gate.Required:
		return nil, err
	case err != nil:
		r.log.Warn("genome not gated", slog.String("key_id", kid), slog.String("reason", err.Error()))
		return nil, nil
	}
	r.log.Info("genome gated",
		slog.String("key_id", kid),
		slog.String("level", verdict.Level),
		slog.String("door", verdict.Door),
		slog.Int("fixtures", verdict.Fixtures),
		slog.Float64("max_abs_err", verdict.MaxAbsErr),
		slog.Float64("backend_seconds", verdict.BackendSeconds),
	)
	return verdict, nil
}

// sign has the TEE sign the restore's receipt and keeps it, on disk
// first, so a receipt that is served is also one that survives restarts.
func (r *Restorer) sign(kid string, h bundle.Header, res restore.Result, bundleSHA string, started, finished time.Time, verdict *receipt.Gate) error {
	r.mu.Lock()
	e := r.entries[kid]
	rec := e.rec
	r.mu.Unlock()
	// One release is signed for as v1, as before; a key assembled from
	// shares as v2, which names every release that gave it and the shares
	// refused for it up to this moment — or as v3, when the shares were
	// released in a turn of a fleet's ring, which names that turn too.
	schema, custody := receipt.SchemaOf(rec.Custody), rec.Custody
	if custody != nil {
		c := *custody
		if r.cfg.RefusedShares != nil {
			c.Refused = r.cfg.RefusedShares(ids.KeyID(kid))
		}
		if r.cfg.LateReleases != nil {
			c.Late = r.cfg.LateReleases(ids.KeyID(kid))
		}
		custody = &c
	}
	signed, err := receipt.Sign(receipt.Receipt{
		Schema:                 schema,
		KeyID:                  kid,
		DecisionID:             rec.DecisionID,
		RequestID:              rec.RequestID,
		TokenID:                rec.TokenID,
		Custody:                custody,
		DestinationKind:        string(r.cfg.Kind),
		DestinationMeasurement: hex.EncodeToString(r.cfg.TEE.Measurement()),
		BundleSHA256:           bundleSHA,
		Generation:             h.Generation,
		ContentKind:            h.ContentKind,
		PayloadSHA256:          res.PayloadSHA256,
		TreeSHA256:             res.TreeSHA256,
		Files:                  res.Files,
		Bytes:                  res.BytesWritten,
		KeyReceivedAt:          rec.KeyReceivedAt,
		RestoredAt:             finished,
		RestoreSeconds:         finished.Sub(started).Seconds(),
		Gate:                   verdict,
	}, r.cfg.TEE)
	if err != nil {
		return err
	}
	if err := receipt.Save(filepath.Join(r.cfg.RestoreDir, kid+receiptSuffix), signed); err != nil {
		return fmt.Errorf("restorer: keep receipt: %w", err)
	}
	state := StateRestored
	if verdict != nil && verdict.Level == receipt.GateFail {
		state = StateGateFailed
	}
	// From here on the restore is over: its server may close it (CloseRing).
	r.mu.Lock()
	e.rec.State, e.rec.FinishedAt, e.rec.BundleSHA256, e.rec.Result, e.rec.Gate, e.rec.Custody = state, &finished, bundleSHA, &res, verdict, custody
	e.signed = &signed
	r.mu.Unlock()
	// A late release that came while the receipt was being signed is not in
	// it, and LateCame found nothing signed to sign again: it is signed
	// again now.
	if custody != nil && r.cfg.LateReleases != nil && !slices.Equal(custody.Late, r.cfg.LateReleases(ids.KeyID(kid))) {
		r.LateCame(ids.KeyID(kid))
	}
	// Once the decisions the key came under have ended, or the restore is
	// closed, it is not this restore's to erase: the receiver erased it then,
	// and a key of that name there now is one assembled since.
	r.mu.Lock()
	ended := r.ended(rec) || r.entries[kid] != e
	r.mu.Unlock()
	if r.cfg.Erase != nil && !ended && r.cfg.Erase(ids.KeyID(kid)) {
		r.log.Info("genome key erased after restore", slog.String("key_id", kid))
	}
	return nil
}

func (r *Restorer) update(kid string, f func(*Record)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.entries[kid].rec)
}

// Records returns every restore this daemon knows of, in arrival order.
func (r *Restorer) Records() []Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Record, 0, len(r.order))
	for _, kid := range r.order {
		out = append(out, r.entries[kid].rec)
	}
	return out
}

// Receipt returns the signed receipt of a completed restore, or the
// record of one that is not complete.
func (r *Restorer) Receipt(kid string) (receipt.Signed, Record, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[kid]
	if !ok {
		return receipt.Signed{}, Record{}, false
	}
	if e.signed == nil {
		return receipt.Signed{}, e.rec, true
	}
	return *e.signed, e.rec, true
}

// ended says whether the decisions the key of a restore came under have
// ended, by this destination's count.
func (r *Restorer) ended(rec Record) bool {
	return !rec.ends.IsZero() && !r.cfg.Clock.Now().Before(rec.ends)
}

// wentOn: this server went on from the restore of its turn (Config.WentOn), as
// far as that can be told.
func (r *Restorer) wentOn() bool {
	if r.cfg.WentOn == nil {
		return false
	}
	went, err := r.cfg.WentOn()
	return err == nil && went
}

// Failure returns the TEE's word that the restore of kid failed, when it
// failed and the TEE signed that.
func (r *Restorer) Failure(kid string) (receipt.SignedFailure, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.entries[kid]; ok && e.failed != nil {
		return *e.failed, true
	}
	return receipt.SignedFailure{}, false
}
