// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// Decisions recorded in FAILOVER_DECIDED.
const (
	DecisionFailover = "failover"
	DecisionDeclined = "declined"
)

// Report statuses.
const (
	StatusRestored = "restored" // the standby restored the genome and the receipt was confirmed
	StatusDeclined = "declined" // the policy did not allow a failover for this trigger
	StatusFailed   = "failed"   // a failover was decided and did not complete
	// StatusNotCompleted: a custodian's decision ran out its life with no
	// restore confirmed. It is closed on that custodian's record, and the
	// custodian watches again (ADR 0042, decision 5).
	StatusNotCompleted = "not_completed"
	// StatusFollowed: a custodian that released nothing of the generation
	// restored took the standby's chain for the one that goes on, by the
	// words of as many custodians as the policy's threshold (ADR 0042,
	// decision 11; follow.go). It decides nothing more under this policy.
	StatusFollowed = "followed"
)

// Config wires an executor.
type Config struct {
	Policy Policy
	// Outbox is the primary's outbox, as replicated to the release authority.
	Outbox string
	// Escrow is the release authority's escrow key, under its KEM suite.
	Escrow *escrow.PrivateKey
	// Primary verifies the primary TEE's reports on the outbox's records;
	// required when the policy pins the primary (ADR 0017).
	Primary tee.Verifier
	// StandbyOutbox is the standby's own outbox, as replicated to the
	// release authority, and StandbySentinel verifies the standby TEE's
	// reports on its records (ADR 0041). Continue needs both; a failover
	// needs neither.
	StandbyOutbox   string
	StandbySentinel tee.Verifier
	// Coordinator releases keys under a release policy that includes this
	// failover policy's Gate, and confirms receipts (Config.Receipts set).
	Coordinator *kms.Coordinator
	// Audit is the log the coordinator appends to; Events reads it back,
	// or says why it could not: nothing is decided on a log that was not
	// read.
	Audit  kms.AuditEmitter
	Events func() ([]audit_event.AuditEvent, error)
	IDs    kms.IDGenerator
	Clock  shared_time.Clock
	// Poll is how often the outbox is read; ConfirmWait bounds how long the
	// standby may take to restore and gate once its key is released. A
	// custodian waits for as long as its decision is open, which the
	// policy says (ADR 0042, decision 5): ConfirmWait is the one release
	// authority's.
	Poll        time.Duration
	ConfirmWait time.Duration
	Log         *slog.Logger
	// LastWord is the directory, of this authority's own and beside its
	// audit log, in which Run's watch keeps the last heartbeat it counted,
	// and from which an authority started again takes it up
	// (Watcher.Keep). Empty: the watch keeps none, and an authority
	// started again waits for a first heartbeat.
	LastWord string
	// Standby reads, from a standby under custody, which key it is
	// assembling and the records this custodian's copy of the outbox
	// lacks (ADR 0042, decision 6). Required under a policy that names
	// custodians; unused otherwise.
	Standby StandbyReader
	// Custodian, under a policy that names custodians, is this
	// custodian's keys — in Escrow's place: a custodian has a key for each
	// share, the escrow key of the policy the first of them — and what
	// verifies the custodians' words.
	Custodian *CustodianKeys
	// Held, under a policy that names a reserve, is what this custodian
	// holds between failovers, as its keeper knows it (the Keeper of the
	// same host): the sets of custodians its lineage shows, by the
	// re-dealings that left them, and the shares re-dealings made it holds
	// checked (ADR 0042, decisions 8 and 9). A generation's record is held
	// to the set it names, and every checked share of the generation is
	// released. The host has no pass of the keeper run while the executor
	// asks. Required under such a policy.
	Held Holder
	// Lineage, under a policy that names a reserve, is how this custodian's
	// set in force came to be, as it gives it to whoever asks
	// (Replacements.Lineage): it carries it in each handshake with the
	// standby once a re-dealing made that set (ADR 0042, decision 9), for
	// the standby's copy of the outbox may not show the set — after the
	// primary is lost the copying stops — and a custodian that came in by
	// the re-dealing would not be heard. What cannot be read is said, and
	// the handshake goes without it. Required under such a policy.
	Lineage func() ([]byte, error)
	// Place is the place of a machine of the policy's reserve: the one a
	// re-dealing that stands for it gave it. Zero for a custodian of the
	// policy, which has its own.
	Place uint32
	// Fleet, under a policy that names a fleet (ADR 0044, decision 2), gives
	// what this custodian holds of a fleet server in a turn of the ring: its
	// copy of the outbox the server's sentinel has in that turn. The move of
	// a turn has two such ends: the primary's in the turn, and, in the turn
	// after, the server's the move goes to. Outbox, Primary, StandbyOutbox
	// and StandbySentinel are the ends of the one move of a policy that
	// names one standby, and are not given beside Fleet.
	Fleet func(server uint32, turn uint64) (outbox string)
	// Anchors, under a policy that names a fleet, gives for a TEE kind what
	// verifies a report of that kind whatever it measures: this custodian's
	// own verifier configuration. The executor builds from it the verifier
	// of every fleet server by the server's entry in the policy — its
	// measurements, and the chip or the provider it is pinned to
	// (Policy.FleetVerifiers) —, and holds to it the records of the
	// server's sentinel, the report under which a share is released to the
	// server, and the receipt of its restore. No verifier is given ready
	// made: a server is verified as the policy pins it, and no other way.
	Anchors func(kind tee.Provider) *tee.VerifierSpec
	// Chooser, under a policy that names a fleet, chooses where the moves
	// of this custodian's ring go (ADR 0044, decision 5). A custodian's
	// board is one (Board).
	Chooser Chooser
	// Stop, under a policy that names a fleet, reads the operator's stop
	// list as this custodian holds it: the reader its keeper and its board
	// are given. While the list stops everything, or revokes the
	// measurement of the primary of the turn the custodian is in, the
	// custodian decides no move, releases nothing and confirms no restore
	// (ADR 0045, decisions 3 and 7): a trigger it sees is recorded as not
	// acted on, a decision the stop comes in the middle of is closed as not
	// completed, and both records name the list's serial. A list that
	// cannot be read stops the custodian at what it was doing.
	Stop StopList
}

// Chooser chooses where the moves of a custodian's ring go (ADR 0044,
// decision 5), by what the fleet's servers say of themselves.
type Chooser interface {
	// Choose chooses the server a move goes to when a trigger is decided
	// on: a server of the fleet other than the primary of the turn, with
	// what the choice stood on, which goes on the decision's record — also
	// when no server could be chosen, and the decision is declined.
	Choose(ctx context.Context) (Chosen, error)
	// Elsewhere says whether the turn is coming together on another server
	// than from, the one this custodian's open decision went to: a server
	// lower in index that holds another custodian's share of the turn. It
	// is asked beside the carrying out of the decision, which does not
	// wait for it, and ends when ctx does.
	Elsewhere(ctx context.Context, from uint32) (Chosen, bool, error)
	// GiveUp asks the server a decision went to to give up this
	// custodian's share of that turn under that decision, and returns its
	// statement: whether it did is what the statement says
	// (AskedStatement.GaveUp).
	GiveUp(ctx context.Context, server uint32, turn uint64, decision ids.DecisionID) (AskedStatement, error)
}

// Holder is what a custodian holds between failovers, as its keeper knows
// it (Keeper.ReadOn, Keeper.SetIn, Keeper.InForce, Keeper.Redealt).
type Holder interface {
	// ReadOn takes in what this custodian's log, as given, holds beyond
	// what was read of it — a set a re-dealing left in force for this
	// machine, the generations it put in force —, and the lineage this
	// machine keeps as shown to it: what SetIn and Redealt say after it is
	// what they say now.
	ReadOn(events []audit_event.AuditEvent) error
	// SetIn is the set of custodians of this machine's lineage that the
	// re-dealing left in force, the policy's for none, with the verifiers of
	// its machines' TEEs; false when this machine does not know it.
	SetIn(redealing string) ([]Custodian, CustodianVerifiers, bool)
	// InForce is the set of custodians in force for this machine: the one
	// the last re-dealing that stands for it left, each machine in its
	// place, or the policy's own while none stands; with the verifiers of
	// its machines' TEEs.
	InForce() ([]Custodian, CustodianVerifiers)
	// Redealt are this custodian's checked shares of a generation that
	// re-dealings made, and why one of them could not be opened.
	Redealt(keyID string) (Made, error)
}

// Executor carries out one failover policy: as the one release authority
// it names, or, under a policy that names custodians, as one of them.
type Executor struct {
	cfg Config
	log *slog.Logger
	// me is this authority's place among the policy's custodians; nil
	// under a policy of one authority.
	me *Custodian
	// from and to are the two ends of the move this executor carries out,
	// as the policy pins them (ends.go): the sentinel in force before it,
	// whose outbox is watched and whose generations are released, and where
	// the genome goes.
	from SentinelPin
	to   Destination
	// ring is, under a policy that names a fleet, the turn this executor is
	// of and its primary, as this custodian's log had the ring when the
	// executor was wired: it carries out the move of that turn, from the
	// primary (from) to the server a decision names (to, set by goesTo).
	ring *Ring
	// machines and sentinels are, under a fleet, what verifies the reports
	// of each fleet server — of its own TEE, and of its sentinel —, built
	// from the server's entry in the policy (Policy.FleetVerifiers); and
	// toMachine the verifier of the server the move goes to: the report a
	// share is released under, and the receipt of the restore, are held to
	// that one machine. Nil under a policy that names one standby: the
	// standby is verified by the coordinator's registry and the gate.
	machines, sentinels map[uint32]tee.Verifier
	toMachine           tee.Verifier
	// notFollowed is what the log was told of why this custodian could not
	// find out whether there is a chain for it to follow (follow.go).
	notFollowed trouble.Said
	// stoppedFrom is when this custodian first learned, from a heartbeat
	// the standby named, that the sentinel was stopped by its operator, in
	// the run of stopped words that stands now; zero when none stands
	// (standsDown).
	stoppedFrom time.Time
}

// New checks the policy is well formed, not spent and not older than one
// the host already ran under, and records the host's start under it the
// first time (inForce). Whether it still stands is decided when a trigger
// fires, and a policy that has expired by then is declined on the record.
func New(cfg Config) (*Executor, error) {
	e, err := wire(cfg)
	if err != nil {
		return nil, err
	}
	events, err := cfg.Events()
	if err != nil {
		return nil, err
	}
	if err := CheckNotSpent(cfg.Policy, events); err != nil {
		return nil, err
	}
	if err := e.inForce(); err != nil {
		return nil, err
	}
	return e, nil
}

// wire checks an executor's wiring and policy; whether the policy is
// spent is New's and Resume's to say.
func wire(cfg Config) (*Executor, error) {
	// The move an executor carries out is the one a policy names with its
	// standby, or — under a policy that names a fleet — the move of one turn
	// of the ring, between two of its servers (ADR 0044): the two ends are
	// then read from this custodian's log, and what it holds of each comes
	// by Fleet.
	fleet := cfg.Policy.NamesFleet()
	switch {
	case fleet && (cfg.Outbox != "" || cfg.Primary != nil || cfg.StandbyOutbox != "" || cfg.StandbySentinel != nil):
		return nil, errors.New("failover: under a policy that names a fleet the two ends of a move are fleet servers, and what this custodian holds of each comes by Fleet: Outbox, Primary, StandbyOutbox and StandbySentinel are not given")
	case fleet && (cfg.Fleet == nil || cfg.Anchors == nil || cfg.Chooser == nil || cfg.Stop == nil):
		return nil, errors.New("failover: under a policy that names a fleet what this custodian holds of each fleet server (Fleet), what it verifies a server's report with (Anchors), what chooses the server a move goes to (Chooser) and what reads the operator's stop list (Stop) are required")
	case !fleet && (cfg.Fleet != nil || cfg.Anchors != nil || cfg.Chooser != nil || cfg.Stop != nil):
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: its move goes to the standby it names, and neither Fleet, Anchors, Chooser nor Stop is given", cfg.Policy.Serial)
	case (!fleet && cfg.Outbox == "") || cfg.Coordinator == nil || cfg.Audit == nil || cfg.Events == nil || cfg.IDs == nil || cfg.Clock == nil:
		return nil, errors.New("failover: outbox, coordinator, audit log, ID generator and clock required")
	case cfg.Poll <= 0 || (cfg.Policy.Custody == nil && cfg.ConfirmWait <= 0):
		return nil, errors.New("failover: poll and confirm wait must be positive")
	}
	if err := cfg.Policy.validate(); err != nil {
		return nil, err
	}
	var identity escrow.PublicKey
	switch {
	case cfg.Policy.Custody == nil && cfg.Escrow == nil:
		return nil, errors.New("failover: the release authority's escrow key required")
	case cfg.Policy.Custody == nil:
		identity = cfg.Escrow.PublicKey()
	case cfg.Custodian == nil || cfg.Custodian.Keys == nil:
		return nil, errors.New("failover: under a policy that names custodians this custodian's keys are required: a key for each share, its escrow key in the policy the first")
	default:
		identity = cfg.Custodian.Keys.Standing().Public
	}
	me, err := cfg.Policy.CustodianFor(identity, cfg.Coordinator.SigningKeyID())
	if c := cfg.Policy.Custody; c != nil {
		// A machine of the reserve is a custodian in the place a re-dealing
		// gave it.
		spare, reserve := cfg.Policy.reserveOf(identity, cfg.Coordinator.SigningKeyID())
		switch {
		case err != nil && !reserve:
		case err != nil && (cfg.Place < 1 || int(cfg.Place) > len(c.Custodians)):
			err = fmt.Errorf("failover: policy serial %d names %s in its reserve: it releases in the place it takes, one of %d, and was given the place %d", cfg.Policy.Serial, spare.SigningKeyID, len(c.Custodians), cfg.Place)
		case err != nil:
			spare.Index = cfg.Place
			me, err = &spare, nil
		case cfg.Place != 0 && cfg.Place != me.Index:
			err = fmt.Errorf("failover: policy serial %d names %s as custodian %d, and it was given the place %d", cfg.Policy.Serial, me.SigningKeyID, me.Index, cfg.Place)
		}
		switch {
		case err != nil || len(c.Reserve) == 0:
		case cfg.Held == nil:
			err = fmt.Errorf("failover: policy serial %d names a reserve: a custodian holds a generation's record to the set it names, and releases every share of it it holds, as its keeper knows them — what it holds is required", cfg.Policy.Serial)
		case cfg.Lineage == nil:
			err = fmt.Errorf("failover: policy serial %d names a reserve: a custodian shows the standby how its set in force came to be — its lineage is required", cfg.Policy.Serial)
		}
	}
	if err != nil {
		return nil, err
	}
	if me != nil && cfg.Standby == nil {
		return nil, errors.New("failover: under a policy that names custodians the standby is read as well as released to: what it is assembling, and the records a custodian's copy lacks")
	}
	if me != nil {
		if err := cfg.Policy.checkWordVerifiers(cfg.Custodian.Verifiers); err != nil {
			return nil, err
		}
	}
	from, to := cfg.Policy.primarySentinel(), cfg.Policy.standby()
	var ring *Ring
	machines, sentinels := map[uint32]tee.Verifier{}, map[uint32]tee.Verifier{}
	if fleet {
		// The turn the ring is in, and its primary, as this custodian's own
		// log has them: the executor is of that turn, and of no other.
		events, err := cfg.Events()
		if err != nil {
			return nil, err
		}
		pr, err := ReadProgress(cfg.Policy, events)
		if err != nil {
			return nil, err
		}
		ring = &Ring{Turn: pr.Ring.Turn, Primary: pr.Ring.Primary}
		if from, err = cfg.Policy.sentinelOf(ring.Primary); err != nil {
			return nil, err
		}
		// What it holds of every server of the fleet: of the primary in this
		// turn, and of each other server in the turn after — the move may go
		// to any of them, and be followed to any.
		for _, s := range cfg.Policy.Fleet.Servers {
			turn := ring.Turn + 1
			if s.Index == ring.Primary {
				turn = ring.Turn
			}
			if cfg.Fleet(s.Index, turn) == "" {
				return nil, fmt.Errorf("failover: this custodian was given no copy of the outbox fleet server %d has in turn %d", s.Index, turn)
			}
			// The server as the policy pins it: its own TEE, and its sentinel.
			if machines[s.Index], sentinels[s.Index], err = cfg.Policy.FleetVerifiers(s.Index, cfg.Anchors); err != nil {
				return nil, err
			}
		}
		cfg.Outbox, cfg.Primary = cfg.Fleet(ring.Primary, ring.Turn), sentinels[ring.Primary]
		to = Destination{}
	}
	if from.Pinned && cfg.Primary == nil {
		return nil, fmt.Errorf("failover: the policy pins the primary's %s TEE, and no verifier for it was given", from.Kind)
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	e := &Executor{
		cfg:  cfg,
		log:  cfg.Log.With(slog.Uint64("policy_serial", cfg.Policy.Serial), slog.String("sentinel", from.ID)),
		me:   me,
		from: from,
		to:   to,
		ring: ring,
	}
	if fleet {
		e.machines, e.sentinels = machines, sentinels
		e.log = e.log.With(slog.Uint64("turn", ring.Turn), slog.Uint64("primary", uint64(ring.Primary)))
		// A decision that is open on the log has its move go to the server
		// it names.
		pr, err := e.progress()
		if err != nil {
			return nil, err
		}
		if pr.Open != nil {
			if err := e.goesTo(pr.Open.Server); err != nil {
				return nil, err
			}
		}
	}
	return e, nil
}

// progress reads how far this custodian's log has the policy's move — and,
// under a fleet, holds it to the turn this executor is of: the ring moves
// on when the move of a turn is done, and an executor wired in a turn
// carries out nothing of the next. Its host wires another from the log.
func (e *Executor) progress() (Progress, error) {
	events, err := e.cfg.Events()
	if err != nil {
		return Progress{}, err
	}
	pr, err := ReadProgress(e.cfg.Policy, events)
	if err == nil && e.ring != nil && pr.Ring.Turn != e.ring.Turn {
		err = fmt.Errorf("failover: this custodian's log has the ring in turn %d of policy serial %d, and this executor is of turn %d: its move is done", pr.Ring.Turn, e.cfg.Policy.Serial, e.ring.Turn)
	}
	return pr, err
}

// endOf is a fleet server as the end the move of this executor's turn may
// go to: one of the fleet, and not the primary of the turn.
func (e *Executor) endOf(server uint32) (Destination, error) {
	if server == e.ring.Primary {
		return Destination{}, fmt.Errorf("failover: the move of turn %d goes to fleet server %d, the primary of that turn", e.ring.Turn, server)
	}
	return e.cfg.Policy.destinationOf(server)
}

// goesTo makes a fleet server the end the move of this executor's turn goes
// to (endOf): the server as the policy has it, its sentinel, and what this
// custodian holds of it in the turn after — its copy of the outbox the
// server's sentinel goes on in, and what verifies the server's TEE there.
func (e *Executor) goesTo(server uint32) error {
	to, err := e.endOf(server)
	if err != nil {
		return err
	}
	e.to, e.toMachine = to, e.machines[server]
	e.cfg.StandbyOutbox, e.cfg.StandbySentinel = e.cfg.Fleet(server, e.ring.Turn+1), e.sentinels[server]
	return nil
}

// turnOf is the turn every record this executor makes names: its own under
// a policy that names a fleet, none otherwise.
func (e *Executor) turnOf() *uint64 {
	if e.ring == nil {
		return nil
	}
	turn := e.ring.Turn
	return &turn
}

// Run watches until a trigger fires, then acts on it. It returns when the
// failover completed, was declined or failed — or, with ctx's error, when
// ctx ends first. A custodian with a decision open on its log goes on with
// that decision first (TakeUp), and watches when it has come to nothing; a
// decision of its own that then runs out is its report, as it is
// Failover's. A release authority that should not hold its audit log open
// while it waits watches with a Watcher and calls Failover itself.
func (e *Executor) Run(ctx context.Context) (Report, error) {
	w := NewWatcher(e.cfg.Policy, e.cfg.Outbox, e.cfg.Clock.Now, e.cfg.Primary)
	if e.ring != nil {
		// The watch of a turn, on its primary (NewRingWatcher).
		var err error
		if w, err = NewRingWatcher(e.cfg.Policy, *e.ring, e.cfg.Outbox, e.cfg.Clock.Now, e.cfg.Anchors); err != nil {
			return Report{}, err
		}
	}
	if e.cfg.LastWord != "" {
		if err := w.Keep(e.cfg.LastWord, e.log); err != nil {
			return Report{}, err
		}
	}
	if rep, open, err := e.TakeUp(ctx, w.Observe); open && (err != nil || rep.Status != StatusNotCompleted) {
		return rep, err
	}
	t, err := w.Watch(ctx, e.cfg.Poll, e.log)
	if err != nil {
		return Report{}, err
	}
	return e.Failover(ctx, *t)
}

// decidedPayload is the JSON payload of a KindFailoverDecided audit event.
type decidedPayload struct {
	Decision       string      `json:"decision"`
	Reason         string      `json:"reason"`
	PolicySerial   uint64      `json:"policy_serial"`
	PolicySHA256   []byte      `json:"policy_sha256"`
	Sentinel       string      `json:"sentinel"`
	Trigger        TriggerKind `json:"trigger"`
	TriggerAt      time.Time   `json:"trigger_at"`
	EvidenceSHA256 []byte      `json:"evidence_sha256"`
	// PrimaryMeasurementHex is what the trigger's record's TEE report
	// attests, when the policy pins the primary.
	PrimaryMeasurementHex string         `json:"primary_measurement_hex,omitempty"`
	DecisionID            ids.DecisionID `json:"decision_id,omitempty"`
	Generation            *uint64        `json:"generation,omitempty"`
	BundleSHA256          string         `json:"bundle_sha256,omitempty"`
	KeyID                 ids.KeyID      `json:"key_id,omitempty"`
	SealedAt              *time.Time     `json:"sealed_at,omitempty"`
	RPOSeconds            *float64       `json:"rpo_seconds,omitempty"`
	ChainEnd              *uint64        `json:"chain_end,omitempty"`
	ReportedLast          *uint64        `json:"reported_last,omitempty"`
	StandbyKind           tee.Provider   `json:"standby_kind"`
	StandbyEndpoint       string         `json:"standby_endpoint"`
	DecidedAt             time.Time      `json:"decided_at"`
	// Turn and Server, under a policy that names a fleet (ADR 0044,
	// decision 2): the turn of the ring the decision is of, and the index of
	// the fleet server its move goes to — whose TEE and address StandbyKind
	// and StandbyEndpoint then are. Absent under a policy that names one
	// standby.
	Turn   *uint64 `json:"turn,omitempty"`
	Server uint32  `json:"server,omitempty"`
	// MovedFrom is, in a decision that moves the custodian's share within
	// the turn (ADR 0044, decision 5), the decision it was first released
	// under: closed on the statement of the server it went to that it gave
	// the share up.
	MovedFrom ids.DecisionID `json:"moved_from,omitempty"`
	// Chosen is what the choice of that server stood on (ADR 0044, decision
	// 5): the custodian's order with every board's score, the facts each
	// filter stood on for every server of the fleet, and the rule the
	// server was chosen by. In a declined decision, what was found when no
	// server could be chosen.
	Chosen *ChosenRecord `json:"chosen,omitempty"`
	// Under, in a decision declined under the operator's stop (ADR 0045,
	// decision 3), is the stop list in force: the trigger is not acted on,
	// and is decided anew after the lift.
	revocation.Under
	// OpenUntil, under a policy that names a fleet, is when a decision to
	// move stands open no more: the policy's decision life after it was
	// taken. The server has destroyed by then what was released to it under
	// the decision, and a custodian started under the operator's next policy
	// meanwhile is bound by it until then (boundBefore).
	OpenUntil *time.Time `json:"open_until,omitempty"`
}

// Failover acts on a trigger: choose the genome, record the decision,
// release its escrowed key to the standby, confirm the standby's receipt.
//
// Under a policy that names custodians it is custodianFailover: this
// custodian's share of the key the standby is assembling, and no key.
func (e *Executor) Failover(ctx context.Context, t Trigger) (Report, error) {
	if e.me != nil {
		return e.custodianFailover(ctx, t)
	}
	p := e.cfg.Policy
	sid := e.from.ID
	evidence := sha256.Sum256(t.Evidence)
	rep := newReport(p, sid, t, evidence[:], t.Ignored)
	// One serial, one failover — held here too, where the decision is
	// taken, and not only where the executor was built.
	events, err := e.cfg.Events()
	if err != nil {
		return rep.fail(err), err
	}
	if err := CheckNotSpent(p, events); err != nil {
		return rep.fail(err), err
	}

	choice, why, err := Choose(e.cfg.Outbox, p, t, escrow.KeyTag(e.cfg.Escrow.PublicKey()), e.cfg.Primary)
	if err != nil {
		return rep.fail(err), err
	}
	rep.SetAside = choice.SetAside
	if why == "" {
		if err := p.ActiveAt(e.cfg.Clock.Now()); err != nil {
			why = err.Error()
		}
	}
	decidedAt := e.cfg.Clock.Now().UTC()
	payload := decidedPayload{
		Decision:        DecisionFailover,
		PolicySerial:    p.Serial,
		PolicySHA256:    p.Digest(),
		Sentinel:        sid,
		Trigger:         t.Kind,
		TriggerAt:       t.At,
		EvidenceSHA256:  evidence[:],
		StandbyKind:     tee.Provider(e.to.Kind),
		StandbyEndpoint: e.to.Endpoint,
		DecidedAt:       decidedAt,
	}
	if len(t.PrimaryMeasurement) > 0 {
		payload.PrimaryMeasurementHex = hex.EncodeToString(t.PrimaryMeasurement)
	}
	payload.ChainEnd = choice.ChainEnd
	if l := t.reportedLast(); l != nil {
		g := l.Generation
		payload.ReportedLast = &g
	}
	if choice.Record.KeyID != "" {
		g, sealed, rpo := choice.Record.Generation, choice.Record.SealedAt, choice.RPO.Seconds()
		payload.Generation, payload.BundleSHA256, payload.KeyID, payload.SealedAt, payload.RPOSeconds = &g, choice.Record.BundleSHA256, ids.KeyID(choice.Record.KeyID), &sealed, &rpo
		rep.Genome = genomeReport(choice)
	}
	if why != "" {
		payload.Decision, payload.Reason = DecisionDeclined, why
	} else {
		if payload.DecisionID, err = e.cfg.IDs.NewDecisionID(); err != nil {
			return rep.fail(err), err
		}
		payload.Reason = fmt.Sprintf("%s under failover policy serial %d: restore generation %d on the standby", t.Kind, p.Serial, choice.Record.Generation)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return rep.fail(err), err
	}
	auditID, err := e.cfg.Audit.Emit(audit_event.KindFailoverDecided, raw, "", "", "")
	if err != nil {
		return rep.fail(err), err
	}
	rep.Decision = &DecisionReport{Decision: payload.Decision, Reason: payload.Reason, DecisionID: payload.DecisionID, AuditID: auditID, DecidedAt: decidedAt}
	if payload.Decision == DecisionDeclined {
		e.log.Warn("failover declined", slog.String("reason", why))
		rep.Status = StatusDeclined
		return rep, nil
	}
	e.log.Warn("failover decided", slog.String("decision_id", string(payload.DecisionID)), slog.Uint64("generation", choice.Record.Generation), slog.String("key_id", choice.Record.KeyID))

	// The key, from escrow, only now — and only to the standby.
	dek, err := escrow.Open(choice.Envelope, e.cfg.Escrow)
	if err != nil {
		return rep.fail(err), err
	}
	res, err := e.cfg.Coordinator.CoordinateRestore(ctx, kms.CoordinationRequest{
		DecisionID:          payload.DecisionID,
		DestinationKind:     tee.Provider(e.to.Kind),
		DestinationEndpoint: e.to.Endpoint,
		KeysToRelease:       []kms.KeyMaterial{{KeyID: ids.KeyID(choice.Record.KeyID), Purpose: krt.PurposeSealing, Plaintext: dek}},
	})
	clear(dek)
	if err != nil {
		return rep.fail(err), err
	}
	rep.Release = &ReleaseReport{
		RequestID:              res.HandshakeRequestID,
		TokenID:                res.TokenID,
		DestinationKind:        e.to.Kind,
		DestinationMeasurement: hex.EncodeToString(res.DestinationMeasurement),
		PolicyVersion:          res.PolicyVersion,
		AuthorizedAt:           res.DispatchedAt,
		AuditID:                res.KeyReleaseAuditID,
	}
	e.log.Info("genome key released to the standby", slog.String("request_id", string(res.HandshakeRequestID)))

	events, err = e.cfg.Events()
	if err != nil {
		return rep.fail(err), err
	}
	release, err := kms.FindAuthorizedRelease(events, payload.DecisionID)
	if err != nil {
		return rep.fail(err), err
	}
	creq := kms.ConfirmRequest{
		Release:             release,
		DestinationEndpoint: e.to.Endpoint,
		KeyID:               ids.KeyID(choice.Record.KeyID),
		Expect:              &choice.Expected,
		RequireGate:         p.RequireGate,
	}
	confirmed, err := e.confirm(ctx, creq)
	if err != nil {
		return rep.fail(err), err
	}
	rep.Restore = restoreReport(confirmed, p.RequireGate)
	rep.Status = StatusRestored
	rep.Timing = timing(t, choice, rep.Release.AuthorizedAt, confirmed)
	e.log.Info("failover complete: the standby restored the genome", slog.Float64("failover_seconds", rep.Timing.FailoverSeconds), slog.Float64("rpo_seconds", rep.Timing.RPOSeconds))
	return rep, nil
}

// confirm asks for the standby's receipt until it confirms, fails for a
// reason other than "not yet", or ConfirmWait runs out.
func (e *Executor) confirm(ctx context.Context, req kms.ConfirmRequest) (kms.ConfirmResult, error) {
	deadline := time.Now().Add(e.cfg.ConfirmWait) // nosemgrep: vg-direct-time-now -- how long it waits
	for {
		res, err := e.cfg.Coordinator.ConfirmRestore(ctx, req)
		if err == nil || !shared_errors.Is(err, shared_errors.CategoryOperational) || !time.Now().Add(e.cfg.Poll).Before(deadline) { // nosemgrep: vg-direct-time-now -- how long it waits
			return res, err
		}
		select {
		case <-ctx.Done():
			return kms.ConfirmResult{}, ctx.Err()
		case <-time.After(e.cfg.Poll):
		}
	}
}

// Report is what a failover run did, for the operator and the record.
type Report struct {
	Status       string          `json:"status"`
	Error        string          `json:"error,omitempty"`
	PolicySerial uint64          `json:"policy_serial"`
	PolicySHA256 string          `json:"policy_sha256"`
	Sentinel     string          `json:"sentinel"`
	Trigger      *TriggerReport  `json:"trigger,omitempty"`
	Decision     *DecisionReport `json:"decision,omitempty"`
	Genome       *GenomeReport   `json:"genome,omitempty"`
	Release      *ReleaseReport  `json:"release,omitempty"`
	Restore      *RestoreReport  `json:"restore,omitempty"`
	Timing       *Timing         `json:"timing,omitempty"`
	// Continued is the chain the standby went on with, once the authority
	// has recorded it, and StandbyTrigger a sign of failure there after
	// the failover, declined on the record (ADR 0041).
	Continued      *ContinuationReport   `json:"continued,omitempty"`
	StandbyTrigger *StandbyTriggerReport `json:"standby_trigger,omitempty"`
	// Custody is this authority's part when it is one of the policy's
	// custodians (ADR 0042): its share, and the releases the key came from.
	Custody  *CustodyReport      `json:"custody,omitempty"`
	SetAside []sentinel.Rejected `json:"set_aside,omitempty"`
	Ignored  []string            `json:"ignored,omitempty"`
}

// TriggerReport describes the trigger.
type TriggerReport struct {
	Kind            TriggerKind `json:"kind"`
	At              time.Time   `json:"at"`
	ObservedAt      time.Time   `json:"observed_at"`
	AliveObservedAt *time.Time  `json:"alive_observed_at,omitempty"`
	// Kept says that the heartbeat the trigger stands on is one this
	// authority counted before it was started again, and took up from its
	// own record: in this run it saw no heartbeat rise, AliveObservedAt
	// is absent, and the time to detect is counted from the heartbeat's
	// own time.
	Kept           bool   `json:"kept,omitempty"`
	EvidenceSHA256 string `json:"evidence_sha256"`
	// PrimaryMeasurementHex is what the record's TEE report attests, when
	// the policy pins the primary.
	PrimaryMeasurementHex string          `json:"primary_measurement_hex,omitempty"`
	Tripped               []sentinel.Trip `json:"tripped,omitempty"`
	ReportedLast          *sentinel.Link  `json:"reported_last,omitempty"`
}

// DecisionReport is the recorded decision.
type DecisionReport struct {
	Decision   string           `json:"decision,omitempty"`
	Reason     string           `json:"reason,omitempty"`
	DecisionID ids.DecisionID   `json:"decision_id,omitempty"`
	AuditID    ids.AuditEventID `json:"audit_id,omitempty"`
	DecidedAt  time.Time        `json:"decided_at"`
	// StopSerial, under a policy that names a fleet, is the serial of the
	// operator's stop list a trigger was not acted on under (ADR 0045,
	// decision 3); and BoundUntil until when a closed decision of the turn
	// binds the custodian that declined it (Progress.Bound).
	StopSerial uint64    `json:"stop_serial,omitempty"`
	BoundUntil time.Time `json:"bound_until,omitzero"`
}

// GenomeReport is the genome chosen.
type GenomeReport struct {
	Generation    uint64    `json:"generation"`
	Bundle        string    `json:"bundle"`
	BundleSHA256  string    `json:"bundle_sha256"`
	BundleBytes   int64     `json:"bundle_bytes"`
	KeyID         string    `json:"key_id"`
	PayloadSHA256 string    `json:"payload_sha256"`
	TreeSHA256    string    `json:"tree_sha256"`
	SealedAt      time.Time `json:"sealed_at"`
	ChainEnd      *uint64   `json:"chain_end,omitempty"`
}

// ReleaseReport is the key release to the standby.
type ReleaseReport struct {
	RequestID              ids.RequestID    `json:"request_id"`
	TokenID                ids.DecisionID   `json:"token_id"`
	DestinationKind        string           `json:"destination_kind"`
	DestinationMeasurement string           `json:"destination_measurement_hex"`
	PolicyVersion          string           `json:"policy_version"`
	AuthorizedAt           time.Time        `json:"authorized_at"`
	AuditID                ids.AuditEventID `json:"audit_id"`
}

// RestoreReport is the standby's confirmed restore.
type RestoreReport struct {
	KeyReceivedAt  time.Time        `json:"key_received_at"`
	RestoredAt     time.Time        `json:"restored_at"`
	RestoreSeconds float64          `json:"restore_seconds"`
	Files          int              `json:"files"`
	Bytes          int64            `json:"bytes"`
	TreeSHA256     string           `json:"tree_sha256"`
	Gate           *receipt.Gate    `json:"gate,omitempty"`
	RequiredGate   string           `json:"required_gate,omitempty"`
	ReceiptSHA256  string           `json:"receipt_sha256"`
	ConfirmedAt    time.Time        `json:"confirmed_at"`
	AuditID        ids.AuditEventID `json:"audit_id"`
}

// Timing is how long the failover took and how much state it lost.
type Timing struct {
	// RPOSeconds: the trigger less the chosen genome's seal time, both by
	// the primary's clock — the state the restored genome does not hold.
	// For a custodian the trigger's word is the sentinel's last as it knew
	// it when it vouched: a later word the standby named, when its own
	// copy of the outbox was behind (ADR 0042, decision 6).
	RPOSeconds float64 `json:"rpo_seconds"`
	// DetectSeconds: for a lost heartbeat, from the last heartbeat seen to
	// the trigger, by the release authority's clock (the timeout, plus up
	// to one poll); for a compromise report, from the sentinel's detection
	// to the executor seeing the report, across both clocks.
	DetectSeconds float64 `json:"detect_seconds"`
	// ReleaseSeconds: trigger observed to key release authorised.
	ReleaseSeconds float64 `json:"release_seconds"`
	// RestoreSeconds and GateSeconds: on the standby, by its clock.
	RestoreSeconds float64 `json:"restore_seconds"`
	GateSeconds    float64 `json:"gate_seconds,omitempty"`
	// FailoverSeconds: trigger observed to restore confirmed, by the
	// release authority's clock.
	FailoverSeconds float64 `json:"failover_seconds"`
	// RTOSeconds: DetectSeconds plus FailoverSeconds — from the failure
	// the trigger records to a confirmed, gated restore on the standby.
	RTOSeconds float64 `json:"rto_seconds"`
}

func newReport(p Policy, sid string, t Trigger, evidence []byte, ignored []string) Report {
	rep := Report{
		PolicySerial: p.Serial,
		PolicySHA256: hex.EncodeToString(p.Digest()),
		Sentinel:     sid,
		Trigger: &TriggerReport{
			Kind:           t.Kind,
			At:             t.At,
			ObservedAt:     t.ObservedAt,
			Kept:           t.Kept,
			EvidenceSHA256: hex.EncodeToString(evidence),
			ReportedLast:   t.reportedLast(),
		},
		Ignored: ignored,
	}
	if !t.AliveObservedAt.IsZero() {
		at := t.AliveObservedAt
		rep.Trigger.AliveObservedAt = &at
	}
	if len(t.PrimaryMeasurement) > 0 {
		rep.Trigger.PrimaryMeasurementHex = hex.EncodeToString(t.PrimaryMeasurement)
	}
	if t.Compromise != nil {
		rep.Trigger.Tripped = t.Compromise.Tripped
	}
	return rep
}

func (r Report) fail(err error) Report {
	r.Status, r.Error = StatusFailed, err.Error()
	return r
}

func genomeReport(c Choice) *GenomeReport {
	return &GenomeReport{
		Generation:    c.Record.Generation,
		Bundle:        c.Record.Bundle,
		BundleSHA256:  c.Record.BundleSHA256,
		BundleBytes:   c.Record.BundleBytes,
		KeyID:         c.Record.KeyID,
		PayloadSHA256: c.Record.PayloadSHA256,
		TreeSHA256:    c.Expected.TreeSHA256,
		SealedAt:      c.Record.SealedAt,
		ChainEnd:      c.ChainEnd,
	}
}

func restoreReport(c kms.ConfirmResult, required string) *RestoreReport {
	rc := c.Receipt
	return &RestoreReport{
		KeyReceivedAt:  rc.KeyReceivedAt,
		RestoredAt:     rc.RestoredAt,
		RestoreSeconds: rc.RestoreSeconds,
		Files:          rc.Files,
		Bytes:          rc.Bytes,
		TreeSHA256:     rc.TreeSHA256,
		Gate:           rc.Gate,
		RequiredGate:   required,
		ReceiptSHA256:  hex.EncodeToString(c.ReceiptSHA256),
		ConfirmedAt:    c.ConfirmedAt,
		AuditID:        c.AuditID,
	}
}

func timing(t Trigger, c Choice, authorizedAt time.Time, confirmed kms.ConfirmResult) *Timing {
	tm := &Timing{
		RPOSeconds:      c.RPO.Seconds(),
		ReleaseSeconds:  authorizedAt.Sub(t.ObservedAt).Seconds(),
		RestoreSeconds:  confirmed.Receipt.RestoreSeconds,
		FailoverSeconds: confirmed.ConfirmedAt.Sub(t.ObservedAt).Seconds(),
	}
	if g := confirmed.Receipt.Gate; g != nil {
		tm.GateSeconds = g.BackendSeconds
	}
	switch {
	case t.Kind == TriggerHeartbeatTimeout && !t.AliveObservedAt.IsZero():
		tm.DetectSeconds = t.ObservedAt.Sub(t.AliveObservedAt).Seconds()
	default:
		tm.DetectSeconds = max(0, t.ObservedAt.Sub(t.At).Seconds())
	}
	tm.RTOSeconds = tm.DetectSeconds + tm.FailoverSeconds
	return tm
}
