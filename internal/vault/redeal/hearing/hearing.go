// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hearing is how the custodians of a policy hear each other, and
// how one of them comes to hold another lost (ADR 0042, decision 8).
//
// Each custodian asks every other, at the endpoint the policy gives, with
// a number of its own. It has heard the other when the answer is that
// custodian's: under the signing key the policy names for it, under the
// report of its TEE at a measurement the policy pins, to this asker and to
// this number (internal/vault/redeal/statement). Nothing else is an answer.
//
// What a custodian counts is its own questions. The silence of another
// begins at the first question it did not answer, and the custodian holds
// it lost at a later question, still unanswered, asked longer after that
// first one than the policy says. A custodian that did not ask heard
// nothing, and that is not the other's silence: when more than half the
// policy's time lies between two of its questions — it was stopped, or
// could not ask — the count begins again. So does it at an answer that
// could not be checked for a reason that is not the other's: the maker of
// its chip was not reached (tee.ErrUnreachable). Such an answer is neither
// heard nor silence. A chip maker that does not answer does not answer any
// custodian, and they would all hold each other lost at once.
//
// That a custodian is there does not depend on the policy it is under. The
// operator's next policy reaches the custodians one after another, and
// while it is on some and not on others they go on hearing each other: a
// custodian tells a custodian of its set that it is there whatever policy
// the question names, saying which it is under itself, and the asker takes
// the answer of the machine its own policy names — that key, a measurement
// it pins for it, its own number — under whatever policy and in whatever
// place the answer says. Nothing else crosses from one policy to another:
// what a custodian holds lost it says under its own policy, to a custodian
// under the same, and a decision is of custodians under one policy.
//
// A holding is on the custodian's audit log before it says so to anyone,
// and so is its end: the other answered again, or this custodian was
// started again and counts from its start. A holding on silence does not
// outlive the run that made it.
//
// The operator's signature removes a custodian too (ADR 0042, decision
// 8). A custodian an attacker holds whole answers as it always did, and
// its silence never comes; the operator's stop list removes it: the
// machine in a place of the set, under the policy (Config.Removals).
// Every custodian that reads the removal holds that machine lost on it.
// Such a holding is the operator's, and not this custodian's count: the
// machine's answers do not end it, and it outlives the run that made it,
// as the removal does. It ends when a newer list of the operator's no
// longer removes the machine, or when a re-dealing replaced it. A list
// older than the one the custodian went by is not taken, nor another list
// of that serial. And what a custodian the operator removed says counts in
// no decision about another.
//
// One holding starts nothing. When the custodian that holds another lost
// is to act on it, it asks the others, each with a new number, whether
// they hold the same one lost, and takes their statements to those
// numbers: as many holdings as the threshold, its own among them, by
// custodians of the set that the operator has not removed, are the
// decision (Decide). No statement is kept for a later one.
//
// A custodian answers a custodian of its set and no one else — a question
// is under its asker's signing key — so that its TEE reports for nobody
// who merely asks, and it answers one asker's questions of one kind no
// more often than a pace.
package hearing

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// Member is a custodian of the set in force: the machine the operator's
// policy names in that place.
type Member struct {
	// Place is its place among the custodians, from 1.
	Place uint32
	// ID and Key are the signing key ID and the signing key the policy
	// names for it.
	ID  string
	Key crypto.SuitePublicKey
	// Endpoint is where it is asked.
	Endpoint string
	// Verifier verifies the reports of its TEE, and Measurements (hex) are
	// those the policy pins for it.
	Verifier     tee.Verifier
	Measurements []string
}

// Asker carries a question to the machine at an endpoint and brings its
// answer back, both as they are.
type Asker interface {
	Ask(ctx context.Context, endpoint string, question []byte) ([]byte, error)
}

// Config wires a custodian's hearing.
type Config struct {
	// PolicySerial and PolicySHA256 name the operator's policy.
	PolicySerial uint64
	PolicySHA256 string
	// Threshold is the policy's: how many holdings are the decision that a
	// custodian is lost.
	Threshold int
	// LostAfter is how long a custodian goes without an answer of another
	// before it holds it lost: the policy's.
	LostAfter time.Duration
	// Members are the custodians of the set in force, and Me the place of
	// this one among them.
	Members []Member
	Me      uint32
	// Key and Sign are this custodian's signing key, as the policy names
	// it, and Chip its TEE: its questions are signed, and its answers are
	// signed and under its TEE's report.
	Key      crypto.SuitePublicKey
	Sign     func(msg []byte) ([]byte, error)
	Chip     tee.Producer
	ChipKind tee.Provider
	// Ask carries this custodian's questions.
	Ask   Asker
	Clock shared_time.Clock
	// Journal opens this custodian's audit log, verified end to end, for
	// the time of act: act reads what is on it and appends to it.
	Journal func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error
	// Acts runs what changes this custodian's log: one such thing at a
	// time on its host. Nil runs act as it is. A host whose log is not
	// free now does not keep the round waiting: it returns an error that
	// wraps ErrLater, and the record is made at a later round, on what the
	// custodian has heard by then.
	Acts func(act func() error) error
	// Every is the time between two rounds of questions, and Timeout how
	// long an answer is waited for; zero selects a sixth of LostAfter for
	// each. A round, its answers and the answers of a decision take at
	// most half of LostAfter together, so that a custodian that asks at
	// its pace never begins its count again by itself.
	Every   time.Duration
	Timeout time.Duration
	// AnswerEvery is the least time between two answers to one asker's
	// questions of one kind; zero selects half of Every, and a second at
	// the most.
	AnswerEvery time.Duration
	// Nonce gives the number of a question; the system's randomness when
	// nil.
	Nonce func(n int) ([]byte, error)
	Log   *slog.Logger
	// Removals reads the operator's stop list as it stands, verified under
	// the operator's key, and gives what it removes (ADR 0042, decision 8).
	// It is read at every round. Nil: this custodian reads no removal.
	Removals func() (Removals, error)
	// Before is the hearing this one follows in the same run, of the set
	// that was in force before this one — a re-dealing has replaced a
	// member —, under the same policy and of the same custodian. Its
	// rounds of questions have ended. Of each member that stays, in its
	// place and by its signing key ID, what that hearing knew goes on here:
	// when the member last answered, its count of the member's silence,
	// and its holding of it lost; and the stop list that hearing went by.
	// A holding of a machine that is no member any more ends, as replaced.
	// What that hearing owed the log, this one owes, and the log is not
	// read again: what is open on it is that hearing's. Without Before,
	// what the log holds open from a run before ends, as restarted — but a
	// holding on the operator's removal of a member of this policy's set,
	// which goes on, and one of a machine that is no member any more, which
	// ends as replaced.
	Before *Hearing
}

// Removals are the operator's removals of custodians as its stop list has
// them: the list by its serial and digest (lowercase hex), and by the name
// and the digest of the key that it is signed with (revocation.Under), and
// its removals.
type Removals struct {
	Serial    uint64
	SHA256    string
	KeyID     string
	KeySHA256 string
	Of        []Removal
}

// Removal is one: of the machine with that signing key ID, in that place
// of the set of the policy of that serial and digest.
type Removal struct {
	PolicySerial uint64
	PolicySHA256 string
	Place        uint32
	ID           string
}

// What a question to this custodian is refused with.
var (
	// ErrNotTaken: the question is not one this custodian takes — it does
	// not read as a question, is of no other custodian of its set, is
	// under another policy, is to another machine, or is not under its
	// asker's signature.
	ErrNotTaken = errors.New("hearing: the question is not taken")
	// ErrNotLost: this custodian does not hold that custodian lost.
	ErrNotLost = errors.New("hearing: this custodian does not hold that custodian lost")
	// ErrTooSoon: the asker was answered a question of this kind less than
	// the pace ago.
	ErrTooSoon = errors.New("hearing: the asker was answered too recently")
	// ErrNotServed: this custodian answers no question of that kind.
	ErrNotServed = errors.New("hearing: this custodian answers no such question")
	// ErrUndecided: fewer custodians than the threshold hold that
	// custodian lost.
	ErrUndecided = errors.New("hearing: fewer custodians than the threshold hold that custodian lost")
)

// ErrLater is what a host's Acts returns when this custodian's audit log
// is not free now — a failover is being carried out on it — and what the
// custodian hears of the others is to be recorded at a later round. It is
// no trouble of the log's: Run says it once, and not as an error.
var ErrLater = errors.New("hearing: this custodian's audit log is not free now")

// The grounds of a holding and of its end, as the audit log names them.
const (
	// GroundSilence: the custodian did not answer for longer than the
	// policy says.
	GroundSilence = "silence"
	// GroundAnswered: the custodian answered again.
	GroundAnswered = "answered"
	// GroundRestarted: this custodian was started again, and counts the
	// other's silence from its start.
	GroundRestarted = "restarted"
	// GroundReplaced: the custodian held lost is no member of the set this
	// custodian hears any more: a re-dealing replaced it (Config.Before).
	GroundReplaced = "replaced"
	// GroundOperator: the operator's stop list removes the custodian. Its
	// answers do not end such a holding, and a restart does not.
	GroundOperator = "operator"
	// GroundWithdrawn: a newer stop list of the operator's no longer
	// removes the custodian held lost on its removal.
	GroundWithdrawn = "withdrawn"
)

// maxReason bounds a reason on a record.
const maxReason = 256

// lostPayload is the JSON payload of a KindCustodianLost audit event of a
// holding on silence, and what a custodian knows of any holding.
type lostPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Index is this custodian's place; Subject and SubjectKey are the
	// place and the signing key ID of the custodian it holds lost.
	Index      uint32 `json:"index"`
	Subject    uint32 `json:"subject"`
	SubjectKey string `json:"subject_key"`
	Ground     string `json:"ground"`
	// LostAfterMS is the policy's time, in milliseconds. UnansweredFrom and
	// UnansweredTo are when this custodian asked the first and the last of
	// the Questions the other did not answer, one after another with no
	// answer between them and no more than half the policy's time between
	// two; LastHeard is when it asked the question the other last answered,
	// when it answered any in this run; Reason is why the last went
	// unanswered.
	LostAfterMS    int64      `json:"lost_after_ms"`
	UnansweredFrom time.Time  `json:"unanswered_from"`
	UnansweredTo   time.Time  `json:"unanswered_to"`
	Questions      int        `json:"questions"`
	LastHeard      *time.Time `json:"last_heard,omitempty"`
	Reason         string     `json:"reason"`
	// Removal is the stop list of the operator's a holding on its removal
	// stands on (removedPayload): a record of such a holding has it, and
	// none of the fields of silence.
	Removal *removalRef `json:"removal,omitempty"`
	HeldAt  time.Time   `json:"held_at"`
}

// removalRef names a stop list of the operator's by its serial and digest,
// and by who signed it.
type removalRef struct {
	ListSerial    uint64 `json:"list_serial"`
	ListSHA256    string `json:"list_sha256"`
	ListKeyID     string `json:"list_key_id,omitempty"`
	ListKeySHA256 string `json:"list_key_sha256,omitempty"`
}

// removedPayload is the JSON payload of a KindCustodianLost audit event of
// a holding on the operator's removal: the list that removes the custodian
// in place of the count of its silence.
type removedPayload struct {
	PolicySerial uint64     `json:"policy_serial"`
	PolicySHA256 string     `json:"policy_sha256"`
	Index        uint32     `json:"index"`
	Subject      uint32     `json:"subject"`
	SubjectKey   string     `json:"subject_key"`
	Ground       string     `json:"ground"`
	Removal      removalRef `json:"removal"`
	HeldAt       time.Time  `json:"held_at"`
}

// heardPayload is the JSON payload of a KindCustodianHeard audit event:
// the end of a holding.
type heardPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	Index        uint32 `json:"index"`
	Subject      uint32 `json:"subject"`
	SubjectKey   string `json:"subject_key"`
	// LostAt is the held_at of the holding this ends.
	LostAt time.Time `json:"lost_at"`
	Ground string    `json:"ground"`
	// HeardAt is when this custodian asked the question the other
	// answered, when the ground is that it answered.
	HeardAt *time.Time `json:"heard_at,omitempty"`
	// Removal is the operator's newer stop list that no longer removes the
	// custodian, when the ground is that it was withdrawn.
	Removal *removalRef `json:"removal,omitempty"`
	EndedAt time.Time   `json:"ended_at"`
}

// peer is what this custodian knows of another.
type peer struct {
	m Member
	// asked is when this custodian last asked it and had its answer or
	// none; heard, when it asked the question the other last answered.
	asked, heard time.Time
	// The questions it has not answered since, one after another: when the
	// first and the last were asked, how many, and why the last went
	// unanswered.
	from, to   time.Time
	unanswered int
	why        string
	// lost: this custodian holds it lost, and holding is the record of it.
	lost    bool
	holding lostPayload
	// said is what the log was last told of it beside the records: each
	// thing once.
	said string
}

// ending is the end of a holding that is owed to the audit log.
type ending struct {
	of      lostPayload
	ground  string
	heardAt *time.Time
	removal *removalRef
}

// paced names what an asker is answered at a pace: its questions of one
// kind, about one custodian.
type paced struct {
	asker   string
	about   string
	subject uint32
}

// numbered is a question this custodian answered: its asker's, by its
// number.
type numbered struct {
	asker, number string
}

// Hearing is one custodian's hearing of the others.
type Hearing struct {
	cfg   Config
	me    Member
	maker statement.Maker
	log   *slog.Logger
	// faults is what the log was told of the answers that this custodian could
	// not make (ServeHTTP).
	faults trouble.Kinds

	// peers are the other custodians of the set by place, order their
	// places in order, and byID the same custodians by signing key ID.
	// None of the three changes after New.
	peers map[uint32]*peer
	order []uint32
	byID  map[string]Member

	// round is held by a round of questions and by a decision: one at a
	// time, and one that waits for it goes when its ctx ends (lockRound). It
	// guards went and listSaid.
	round chan struct{}
	// went is the operator's stop list this custodian went by last — its
	// serial and digest, from its log when it starts —: one older is not
	// taken, nor another of that serial. listSaid is what the log was last
	// told of the list: each thing once.
	went     removalRef
	listSaid string
	// mu guards what the peers hold beside m, the ends owed to the log,
	// the pace of the answers and the questions answered.
	mu       sync.Mutex
	ends     []ending
	answered map[paced]time.Time
	// numbers are the questions answered within two rounds, by when: a
	// question is answered once (Answer).
	numbers map[numbered]time.Time
}

// AnswerWait is how long a custodian waits for another's answer when its
// configuration does not say (Config.Timeout): a sixth of the time after
// which a silent custodian is held lost. The machines of a re-dealing wait
// for each other as long (failover.Custody.AnswerWait).
func AnswerWait(lostAfter time.Duration) time.Duration {
	return lostAfter / 6
}

// New checks the wiring, finds this custodian among the set, and reads
// from its audit log the holdings an earlier run left open: their ends are
// owed to the log, and are put on it by the first round.
func New(cfg Config) (*Hearing, error) {
	switch {
	case cfg.PolicySerial == 0 || cfg.PolicySHA256 == "":
		return nil, errors.New("hearing: the policy's serial and digest required")
	case cfg.Sign == nil || cfg.Chip == nil || cfg.ChipKind == "" || cfg.Ask == nil || cfg.Clock == nil || cfg.Journal == nil:
		return nil, errors.New("hearing: a custodian's signing key, TEE, way to the others, clock and audit log required")
	case cfg.Threshold < keyshare.MinThreshold || cfg.Threshold > len(cfg.Members):
		return nil, fmt.Errorf("hearing: a threshold of %d among %d custodians", cfg.Threshold, len(cfg.Members))
	case cfg.LostAfter <= 0:
		return nil, errors.New("hearing: the time after which a custodian is held lost must be positive")
	}
	if cfg.Every == 0 {
		cfg.Every = cfg.LostAfter / 6
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = AnswerWait(cfg.LostAfter)
	}
	if cfg.AnswerEvery == 0 {
		cfg.AnswerEvery = min(cfg.Every/2, time.Second)
	}
	switch {
	case cfg.Every <= 0 || cfg.Timeout <= 0 || cfg.AnswerEvery < 0:
		return nil, errors.New("hearing: the pace of the questions and the wait for an answer must be positive, and the pace of the answers not negative")
	case cfg.Every+2*cfg.Timeout > cfg.LostAfter/2:
		return nil, fmt.Errorf("hearing: a round every %s and %s for an answer: a round, its answers and a decision's take at most half of the %s after which a custodian is held lost, or a custodian that asks at its pace would begin its count again by itself",
			cfg.Every, cfg.Timeout, cfg.LostAfter)
	case cfg.AnswerEvery >= cfg.Every:
		return nil, fmt.Errorf("hearing: one answer in %s to a custodian that asks every %s: it would be refused at its own pace", cfg.AnswerEvery, cfg.Every)
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Nonce == nil {
		cfg.Nonce = func(n int) ([]byte, error) {
			b := make([]byte, n)
			_, err := rand.Read(b)
			return b, err
		}
	}
	h := &Hearing{cfg: cfg, peers: map[uint32]*peer{}, byID: map[string]Member{}, answered: map[paced]time.Time{}, numbers: map[numbered]time.Time{},
		round: make(chan struct{}, 1)}
	found := false
	places, names := map[uint32]bool{}, map[string]bool{}
	for _, m := range cfg.Members {
		switch {
		case m.Place < 1 || m.Place > keyshare.MaxShares:
			return nil, fmt.Errorf("hearing: a custodian in place %d; a place is 1 to %d", m.Place, keyshare.MaxShares)
		case m.ID == "" || len(m.ID) > statement.MaxMachineID:
			return nil, fmt.Errorf("hearing: custodian %d is named by a signing key ID of 1 to %d bytes", m.Place, statement.MaxMachineID)
		case places[m.Place] || names[m.ID]:
			return nil, fmt.Errorf("hearing: custodian %d (%s) has the place or the signing key ID of another", m.Place, m.ID)
		}
		places[m.Place], names[m.ID] = true, true
		if m.Place == cfg.Me {
			h.me, found = m, true
			continue
		}
		if m.Endpoint == "" || m.Verifier == nil || len(m.Measurements) == 0 {
			return nil, fmt.Errorf("hearing: custodian %d: its endpoint, a verifier for its TEE and the measurements the policy pins for it required", m.Place)
		}
		h.peers[m.Place], h.byID[m.ID] = &peer{m: m}, m
		h.order = append(h.order, m.Place)
	}
	switch {
	case !found:
		return nil, fmt.Errorf("hearing: this custodian's place, %d, is none of the set's", cfg.Me)
	case !bytes.Equal(h.me.Key.Bytes, cfg.Key.Bytes) || h.me.Key.Suite != cfg.Key.Suite:
		return nil, fmt.Errorf("hearing: the policy names another signing key for %s than the one this custodian signs under", h.me.ID)
	}
	slices.Sort(h.order)
	h.maker = statement.Maker{Place: h.me.Place, Key: cfg.Key, Sign: cfg.Sign, Producer: cfg.Chip, Kind: cfg.ChipKind}
	h.log = cfg.Log.With(slog.Uint64("policy_serial", cfg.PolicySerial), slog.Uint64("custodian", uint64(h.me.Place)))
	if b := cfg.Before; b != nil {
		switch {
		case b.cfg.PolicySerial != cfg.PolicySerial || b.cfg.PolicySHA256 != cfg.PolicySHA256:
			return nil, errors.New("hearing: the hearing before is under another policy: a hearing goes on from one under the same policy alone")
		case b.me.ID != h.me.ID:
			return nil, fmt.Errorf("hearing: the hearing before is %s's, and this one %s's", b.me.ID, h.me.ID)
		}
		h.takeOver(b)
		return h, nil
	}

	// The holdings on the log that nothing on it ends, in the order they
	// were made.
	var open []lostPayload
	closed := func(subjectKey string) {
		open = slices.DeleteFunc(open, func(o lostPayload) bool { return o.SubjectKey == subjectKey })
	}
	err := cfg.Journal(func(events []audit_event.AuditEvent, _ func(audit_event.Kind, []byte) error) error {
		for _, e := range events {
			switch e.Kind {
			case audit_event.KindCustodianLost:
				var p lostPayload
				if err := json.Unmarshal(e.Payload, &p); err != nil {
					return fmt.Errorf("hearing: audit event %s does not decode: %w", e.EventID, err)
				}
				closed(p.SubjectKey)
				open = append(open, p)
				h.wentBy(p.Removal)
			case audit_event.KindCustodianHeard:
				var p heardPayload
				if err := json.Unmarshal(e.Payload, &p); err != nil {
					return fmt.Errorf("hearing: audit event %s does not decode: %w", e.EventID, err)
				}
				closed(p.SubjectKey)
				h.wentBy(p.Removal)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, o := range open {
		ground := GroundRestarted
		if o.Ground == GroundOperator && o.PolicySerial == cfg.PolicySerial && o.PolicySHA256 == cfg.PolicySHA256 {
			// The operator's removal outlives the run, and so does a holding
			// on it, of a member of the set: the stop list read at the first
			// round goes on with it. A machine that is no member any more was
			// replaced.
			if p := h.peers[o.Subject]; p != nil && p.m.ID == o.SubjectKey {
				p.lost, p.holding, p.said = true, o, "lost"
				continue
			}
			ground = GroundReplaced
		}
		h.ends = append(h.ends, ending{of: o, ground: ground})
	}
	return h, nil
}

// wentBy takes the stop list a record of this custodian's names as one it
// went by, when it is the newest so far: a record names a list it took.
func (h *Hearing) wentBy(ref *removalRef) {
	if ref != nil && ref.ListSerial >= h.went.ListSerial {
		h.went = *ref
	}
}

// takeOver has this hearing go on from the one before it in the same run
// (Config.Before), whose rounds have ended: no pass of it runs while what
// it knew is taken over, and none is to run after.
func (h *Hearing) takeOver(b *Hearing) {
	b.round <- struct{}{}
	defer b.unlockRound()
	b.mu.Lock()
	defer b.mu.Unlock()
	// What it owed the log first, in its order; then the ends of the
	// holdings of the machines that are no members any more.
	h.ends = append(h.ends, b.ends...)
	b.ends = nil
	for _, place := range b.order {
		was := b.peers[place]
		if p, stays := h.peers[place]; stays && p.m.ID == was.m.ID {
			m := p.m
			*p = *was
			p.m = m
			continue
		}
		if was.lost {
			h.ends = append(h.ends, ending{of: was.holding, ground: GroundReplaced})
			was.lost = false
		}
	}
	maps.Copy(h.answered, b.answered)
	h.went, h.listSaid = b.went, b.listSaid
}

// Every is the time between two rounds of questions.
func (h *Hearing) Every() time.Duration { return h.cfg.Every }

// Me is this custodian's place.
func (h *Hearing) Me() uint32 { return h.me.Place }

// outcome is what came of one question whether a custodian is there.
type outcome int

const (
	// heard: its answer came.
	heard outcome = iota
	// silent: it was asked, and no answer of its own came.
	silent
	// unasked: this custodian could not ask, or could not check what came
	// for a reason that is not the other's. Not the other's silence.
	unasked
)

type result struct {
	at  time.Time
	how outcome
	why string
	// under names the policy a custodian that was heard says it is under,
	// when that is another than this custodian's.
	under string
}

// errNotAsked says that this custodian could not make its question.
var errNotAsked = errors.New("the question could not be made")

// exchange is one question as it was sent, when, and what came back.
type exchange struct {
	q      statement.Question
	raw    []byte
	answer []byte
	at     time.Time
}

// question asks the custodian to: a number of this custodian's own, the
// question under its signing key, and what came back as it came, waited
// for no longer than the timeout. An error that wraps errNotAsked says
// that the question was not made; any other, that no answer came.
func (h *Hearing) question(ctx context.Context, to Member, about string, subject uint32) (exchange, error) {
	x := exchange{at: h.cfg.Clock.Now()}
	number, err := h.cfg.Nonce(statement.NumberSize)
	if err == nil {
		x.q, err = statement.SignQuestion(statement.Question{
			PolicySerial: h.cfg.PolicySerial, PolicySHA256: h.cfg.PolicySHA256,
			From: h.me.ID, SigningKey: statement.KeyDigest(h.cfg.Key), Place: h.me.Place,
			To: to.ID, About: about, Subject: subject, Number: number, At: x.at.UTC(),
		}, h.cfg.Key, h.cfg.Sign)
	}
	if err == nil {
		x.raw, err = statement.EncodeQuestion(x.q)
	}
	if err != nil {
		return x, fmt.Errorf("%w: %w", errNotAsked, err)
	}
	ctx, cancel := context.WithTimeout(ctx, h.cfg.Timeout)
	defer cancel()
	x.answer, err = h.cfg.Ask.Ask(ctx, to.Endpoint, x.raw)
	return x, err
}

// check is what the answer of the custodian asked is held to: the policy,
// that custodian as the policy names it, and the question.
func (h *Hearing) check(m Member, q statement.Question) statement.AnswerCheck {
	return statement.AnswerCheck{Question: q, Check: statement.Check{
		PolicySerial: h.cfg.PolicySerial, PolicySHA256: h.cfg.PolicySHA256,
		From: m.ID, Place: m.Place, Key: m.Key, Verifier: m.Verifier, Measurements: m.Measurements,
	}}
}

// under reads which policy an answer says it is under, and in which place
// its machine stands there, before anything of the answer is believed.
func under(answer []byte) (serial uint64, digest string, place uint32, ok bool) {
	var says struct {
		PolicySerial uint64 `json:"policy_serial"`
		PolicySHA256 string `json:"policy_sha256"`
		Place        uint32 `json:"place"`
	}
	if len(answer) > statement.MaxBytes || json.Unmarshal(answer, &says) != nil {
		return 0, "", 0, false
	}
	return says.PolicySerial, says.PolicySHA256, says.Place, true
}

// here asks one custodian whether it is there. Its answer is held to the
// machine this custodian's policy names — its signing key, a measurement
// pinned for it — and to the question's number, under the policy and in
// the place the answer itself says: the custodian may be under the
// operator's next policy already, or still under the one before.
func (h *Hearing) here(ctx context.Context, to Member) result {
	x, err := h.question(ctx, to, statement.AboutHere, 0)
	other := ""
	if err == nil {
		check := h.check(to, x.q)
		if serial, digest, place, ok := under(x.answer); ok {
			if serial != check.PolicySerial || digest != check.PolicySHA256 {
				other = fmt.Sprintf("policy serial %d (%s)", serial, short(digest))
			}
			check.PolicySerial, check.PolicySHA256, check.Place = serial, digest, place
		}
		_, err = statement.ParseHere(x.answer, check)
	}
	switch {
	case err == nil:
		return result{at: x.at, how: heard, under: other}
	case errors.Is(err, errNotAsked), errors.Is(err, tee.ErrUnreachable):
		return result{at: x.at, how: unasked, why: bounded(err.Error())}
	default:
		// No signed answer is silence, and so is a refusal over HTTP — 403,
		// 404, 429, 500: it is signed by nobody, and whoever stands between
		// this custodian and the other could give one for a machine that
		// is gone and keep it from being held lost; taken as silence it
		// gives them nothing they lack, for they can drop the answer. A
		// question of this custodian's is not refused for another's replay
		// of it: the machine asked takes a question once, and in its round
		// (Answer; finding A4-6).
		return result{at: x.at, how: silent, why: bounded(err.Error())}
	}
}

// Pass is one round. Every other custodian of the set is asked whether it
// is there, all at once; the answers are counted; the operator's stop list
// is read; and what follows is put on the audit log — the end of a holding
// first, then a holding on a removal, then one on silence — before this
// custodian goes by it. A round that was called off counts nothing. An
// error is of this custodian's log: what could not be recorded is tried
// again at the next round, and nothing is said of a holding that is not on
// the log.
func (h *Hearing) Pass(ctx context.Context) error {
	if err := h.lockRound(ctx); err != nil {
		return err
	}
	defer h.unlockRound()
	results := make([]result, len(h.order))
	var wg sync.WaitGroup
	for i, place := range h.order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = h.here(ctx, h.peers[place].m)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	var due []uint32
	h.mu.Lock()
	for i, place := range h.order {
		if h.count(h.peers[place], results[i]) {
			due = append(due, place)
		}
	}
	h.mu.Unlock()
	removed, ref := h.removals()
	if err := h.end(); err != nil {
		return err
	}
	for _, place := range removed {
		if err := h.holdRemoved(h.peers[place], ref); err != nil {
			return err
		}
	}
	for _, place := range due {
		if err := h.hold(h.peers[place]); err != nil {
			return err
		}
	}
	return nil
}

// removals reads the operator's stop list as it stands, and says what it
// asks of this custodian: to hold lost the members of the set it removes
// under this custodian's policy — the machine in that place, by its signing
// key ID — and does not hold lost yet, and the list they are held lost on;
// and to hold lost no longer, on a removal, a member the list no longer
// removes, whose end it puts with the ends owed to the log. A list that
// cannot be read, that is older than the one this custodian went by, or
// that is another of its serial asks nothing: what this custodian holds
// stays as it is, and the log is told why, once. Called under round.
func (h *Hearing) removals() ([]uint32, removalRef) {
	if h.cfg.Removals == nil {
		return nil, removalRef{}
	}
	list, err := h.cfg.Removals()
	switch {
	case err != nil:
		why := bounded(err.Error())
		h.sayList("unread: "+why, func() {
			h.log.Warn("the operator's stop list could not be read; what this custodian holds on its removals stays as it is", slog.String("reason", why))
		})
		return nil, removalRef{}
	case list.Serial < h.went.ListSerial:
		h.sayList(fmt.Sprintf("older: %d", list.Serial), func() {
			h.log.Warn("the operator's stop list is older than the one this custodian went by, and is not taken", slog.Uint64("list_serial", list.Serial), slog.Uint64("went_by", h.went.ListSerial))
		})
		return nil, removalRef{}
	case list.Serial == h.went.ListSerial && list.SHA256 != h.went.ListSHA256:
		h.sayList(fmt.Sprintf("another: %d %s", list.Serial, short(list.SHA256)), func() {
			h.log.Warn("the operator's stop list is another than the one this custodian went by under the same serial, and is not taken", slog.Uint64("list_serial", list.Serial),
				slog.String("list_sha256", short(list.SHA256)), slog.String("went_by", short(h.went.ListSHA256)))
		})
		return nil, removalRef{}
	}
	ref := removalRef{ListSerial: list.Serial, ListSHA256: list.SHA256, ListKeyID: list.KeyID, ListKeySHA256: list.KeySHA256}
	h.went = ref
	named, me := map[uint32]bool{}, false
	for _, r := range list.Of {
		switch {
		case r.PolicySerial != h.cfg.PolicySerial || r.PolicySHA256 != h.cfg.PolicySHA256:
		case r.Place == h.me.Place && r.ID == h.me.ID:
			me = true
		case h.peers[r.Place] != nil && h.peers[r.Place].m.ID == r.ID:
			named[r.Place] = true
		}
	}
	said := ""
	if me {
		said = "removes this custodian"
	}
	h.sayList(said, func() {
		h.log.Warn("the operator's stop list removes this custodian: the others hold it lost, and replace it", slog.Uint64("list_serial", list.Serial))
	})
	var hold []uint32
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, place := range h.order {
		p := h.peers[place]
		switch {
		case named[place] && !p.lost:
			hold = append(hold, place)
		case !named[place] && p.lost && p.holding.Ground == GroundOperator:
			// It holds the other lost no longer from this list on, whatever
			// the log can be told now: the end is owed to the log.
			p.lost = false
			h.ends = append(h.ends, ending{of: p.holding, ground: GroundWithdrawn, removal: &ref})
		}
	}
	return hold, ref
}

// sayList tells the log what came of reading the operator's stop list
// when it is not what it was told last; nothing when what is empty.
func (h *Hearing) sayList(what string, say func()) {
	if h.listSaid == what {
		return
	}
	h.listSaid = what
	if what != "" {
		say()
	}
}

// holdRemoved puts on the audit log that this custodian holds the other
// lost on the operator's removal, and holds it lost once the record is
// there: one it does not hold lost (removals). Called under round.
func (h *Hearing) holdRemoved(p *peer, ref removalRef) error {
	payload := removedPayload{
		PolicySerial: h.cfg.PolicySerial, PolicySHA256: h.cfg.PolicySHA256, Index: h.me.Place,
		Subject: p.m.Place, SubjectKey: p.m.ID, Ground: GroundOperator, Removal: ref,
		HeldAt: h.cfg.Clock.Now().UTC(),
	}
	return h.record(audit_event.KindCustodianLost, payload, func() {
		h.mu.Lock()
		p.lost, p.said = true, "lost"
		p.holding = lostPayload{
			PolicySerial: payload.PolicySerial, PolicySHA256: payload.PolicySHA256, Index: payload.Index,
			Subject: payload.Subject, SubjectKey: payload.SubjectKey, Ground: GroundOperator, Removal: &ref, HeldAt: payload.HeldAt,
		}
		h.mu.Unlock()
		h.log.Warn("this custodian holds a custodian lost: the operator's stop list removes it", slog.Uint64("of", uint64(p.m.Place)),
			slog.String("signing_key_id", p.m.ID), slog.Uint64("list_serial", ref.ListSerial))
	})
}

// count takes what came of one question into what this custodian knows of
// the other, and says whether the other has gone unanswered for longer
// than the policy says: what it is held lost on — once, and not when it is
// held lost already (hold). Called under mu.
func (h *Hearing) count(p *peer, r result) bool {
	who := slog.Uint64("of", uint64(p.m.Place))
	switch r.how {
	case heard:
		first := p.heard.IsZero()
		p.asked, p.heard = r.at, r.at
		p.from, p.to, p.unanswered, p.why = time.Time{}, time.Time{}, 0, ""
		if p.lost && p.holding.Ground == GroundOperator {
			// The operator removed it: that it answers ends nothing.
			if p.said != "removed" {
				p.said = "removed"
				h.log.Warn("a custodian the operator removed answers; this custodian holds it lost all the same, on the removal", who)
			}
			return false
		}
		if p.lost {
			// It holds the other lost no longer from this answer on, whatever
			// the log can be told now: the end is owed to the log.
			p.lost = false
			at := r.at.UTC()
			h.ends = append(h.ends, ending{of: p.holding, ground: GroundAnswered, heardAt: &at})
		}
		said := ""
		if r.under != "" {
			said = "under " + r.under
		}
		switch {
		case said != "" && p.said != said:
			h.log.Warn("a custodian answers under another policy than this custodian's: they hear each other, and decide nothing together until they are under one", who, slog.String("its_policy", r.under))
		case first:
			// Said once for each custodian in a run: its first answer.
			h.log.Info("this custodian hears a custodian", who)
		case said == "" && strings.HasPrefix(p.said, "under "):
			h.log.Info("a custodian answers under this custodian's policy", who)
		case said == "" && p.said != "":
			h.log.Info("a custodian answers again", who)
		}
		p.said = said
		return false
	case unasked:
		p.from, p.to, p.unanswered = time.Time{}, time.Time{}, 0
		if said := "unasked: " + r.why; p.said != said {
			p.said = said
			h.log.Warn("a custodian could not be asked, or its answer could not be checked; that is not its silence, and the count of it begins again", who, slog.String("reason", r.why))
		}
		return false
	}
	if p.unanswered == 0 || r.at.Sub(p.asked) > h.cfg.LostAfter/2 {
		// The count begins at the first question the other did not answer,
		// and again when this custodian itself went without asking for more
		// than half the policy's time.
		p.from, p.unanswered = r.at, 0
	}
	p.asked, p.to, p.why = r.at, r.at, r.why
	p.unanswered++
	if said := "silent"; p.said != said && !p.lost {
		p.said = said
		h.log.Warn("a custodian did not answer; it is held lost when it has not answered for longer than the policy says", who,
			slog.String("lost_after", h.cfg.LostAfter.String()), slog.String("reason", r.why))
	}
	return r.at.Sub(p.from) > h.cfg.LostAfter
}

// hold puts on the audit log that this custodian holds the other lost on
// its silence, and holds it lost once the record is there; nothing when it
// holds it lost already — on its silence at an earlier round, or on the
// operator's removal since the count. A holding is recorded once.
func (h *Hearing) hold(p *peer) error {
	h.mu.Lock()
	if p.lost {
		h.mu.Unlock()
		return nil
	}
	payload := lostPayload{
		PolicySerial: h.cfg.PolicySerial, PolicySHA256: h.cfg.PolicySHA256, Index: h.me.Place,
		Subject: p.m.Place, SubjectKey: p.m.ID, Ground: GroundSilence,
		LostAfterMS: h.cfg.LostAfter.Milliseconds(), UnansweredFrom: p.from.UTC(), UnansweredTo: p.to.UTC(),
		Questions: p.unanswered, Reason: p.why,
	}
	if !p.heard.IsZero() {
		last := p.heard.UTC()
		payload.LastHeard = &last
	}
	h.mu.Unlock()
	// Dated when it is recorded.
	payload.HeldAt = h.cfg.Clock.Now().UTC()
	return h.record(audit_event.KindCustodianLost, payload, func() {
		h.mu.Lock()
		p.lost, p.holding, p.said = true, payload, "lost"
		h.mu.Unlock()
		h.log.Warn("this custodian holds a custodian lost", slog.Uint64("of", uint64(p.m.Place)), slog.String("signing_key_id", p.m.ID),
			slog.Int("questions", payload.Questions), slog.Time("unanswered_from", payload.UnansweredFrom))
	})
}

// end puts on the audit log the ends of holdings that are owed to it,
// oldest first.
func (h *Hearing) end() error {
	for {
		h.mu.Lock()
		if len(h.ends) == 0 {
			h.mu.Unlock()
			return nil
		}
		e := h.ends[0]
		h.mu.Unlock()
		payload := heardPayload{
			PolicySerial: e.of.PolicySerial, PolicySHA256: e.of.PolicySHA256, Index: e.of.Index,
			Subject: e.of.Subject, SubjectKey: e.of.SubjectKey, LostAt: e.of.HeldAt,
			Ground: e.ground, HeardAt: e.heardAt, Removal: e.removal, EndedAt: h.cfg.Clock.Now().UTC(),
		}
		err := h.record(audit_event.KindCustodianHeard, payload, func() {
			h.mu.Lock()
			h.ends = h.ends[1:]
			h.mu.Unlock()
			h.log.Info("this custodian holds a custodian lost no longer", slog.Uint64("of", uint64(payload.Subject)), slog.String("ground", payload.Ground))
		})
		if err != nil {
			return err
		}
	}
}

// record appends one event to the custodian's audit log, followed by what
// this custodian does once it is there: a record that is not on the log
// has no effect.
func (h *Hearing) record(kind audit_event.Kind, payload any, then func()) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("hearing: %s: %w", kind, err)
	}
	act := func() error {
		return h.cfg.Journal(func(_ []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			if err := emit(kind, raw); err != nil {
				return err
			}
			then()
			return nil
		})
	}
	if h.cfg.Acts != nil {
		err = h.cfg.Acts(act)
	} else {
		err = act()
	}
	if err != nil {
		return fmt.Errorf("hearing: %s could not be put on this custodian's audit log: %w", kind, err)
	}
	return nil
}

// Holding is a custodian this one holds lost.
type Holding struct {
	Place uint32
	// ID is its signing key ID in the policy.
	ID string
	// Held is when this custodian recorded that it holds it lost.
	Held time.Time
}

// Lost returns the custodians this one holds lost now, in the order of
// their places.
func (h *Hearing) Lost() []Holding {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []Holding
	for _, place := range h.order {
		if p := h.peers[place]; p.lost {
			out = append(out, Holding{Place: place, ID: p.m.ID, Held: p.holding.HeldAt})
		}
	}
	return out
}

// Answer answers a question as it came: of another custodian of the set,
// to this custodian, under the signing key this custodian's policy names
// for the asker. Asked whether it is there, it says that it is, whatever
// policy the asker is under. Asked whether it holds a custodian lost — a
// question it takes only under its own policy — it says so when it does,
// and refuses with ErrNotLost when it does not. The answer is under its
// signing key and the report of its TEE, to the asker and the asker's
// number, and one asker's questions of one kind are answered no more often
// than the pace.
//
// A question is answered once, and in its round (finding A4-6): one dated
// more than a round (Every) from this custodian's clock, either way, is not
// taken, nor one of a number this custodian answered within two rounds —
// whoever recorded it presents it again. Neither is charged to the asker's
// pace: a question recorded once does not keep the asker's own of the
// round unanswered, and this custodian silent to it.
func (h *Hearing) Answer(raw []byte) ([]byte, error) {
	peeked, err := statement.PeekQuestion(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotTaken, err)
	}
	asker, ok := h.byID[peeked.From]
	if !ok {
		return nil, fmt.Errorf("%w: %s is no other custodian of this custodian's set", ErrNotTaken, bounded(peeked.From))
	}
	check := statement.QuestionCheck{
		PolicySerial: h.cfg.PolicySerial, PolicySHA256: h.cfg.PolicySHA256, To: h.me.ID,
		From: asker.ID, Place: asker.Place, Key: asker.Key,
	}
	if peeked.About == statement.AboutHere {
		// Whether it is there, this custodian tells the machine its policy
		// names — that signing key — whatever policy that machine is under,
		// and whatever place it has there.
		check.PolicySerial, check.PolicySHA256, check.Place = peeked.PolicySerial, peeked.PolicySHA256, peeked.Place
	}
	q, err := statement.ParseQuestion(raw, check)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotTaken, err)
	}
	var subject *peer
	switch q.About {
	case statement.AboutHere:
	case statement.AboutLost:
		if subject = h.peers[q.Subject]; subject == nil || q.Subject == asker.Place {
			return nil, fmt.Errorf("%w: it asks about the custodian in place %d, which is the asker's own, this custodian's own or none of the set's", ErrNotTaken, q.Subject)
		}
	default:
		return nil, fmt.Errorf("%w: a question about %q", ErrNotServed, q.About)
	}
	now := h.cfg.Clock.Now()
	if d := now.Sub(q.At); d > h.cfg.Every || d < -h.cfg.Every {
		return nil, fmt.Errorf("%w: the question is dated %s, %s from this custodian's clock; it takes a question of the round it is in, within %s of it",
			ErrNotTaken, q.At.UTC().Format(time.RFC3339Nano), d.Round(time.Millisecond), h.cfg.Every)
	}
	asked := numbered{asker: asker.ID, number: string(q.Number)}
	h.mu.Lock()
	for n, at := range h.numbers {
		if now.Sub(at) > 2*h.cfg.Every {
			delete(h.numbers, n)
		}
	}
	if _, ok := h.numbers[asked]; ok {
		h.mu.Unlock()
		return nil, fmt.Errorf("%w: custodian %d's question of that number was answered already; a question is answered once", ErrNotTaken, asker.Place)
	}
	if subject != nil && !subject.lost {
		h.mu.Unlock()
		return nil, fmt.Errorf("%w: the custodian in place %d", ErrNotLost, q.Subject)
	}
	pace := paced{asker: asker.ID, about: q.About, subject: q.Subject}
	if last, ok := h.answered[pace]; ok && now.Sub(last) < h.cfg.AnswerEvery {
		h.mu.Unlock()
		return nil, fmt.Errorf("%w: custodian %d was answered %s ago, and is answered once in %s", ErrTooSoon, asker.Place, now.Sub(last).Round(time.Millisecond), h.cfg.AnswerEvery)
	}
	h.answered[pace], h.numbers[asked] = now, now
	h.mu.Unlock()
	// Dated when it is given: a report of the TEE can take long.
	if subject != nil {
		return h.maker.AnswerLost(q, subject.m.ID, h.cfg.Clock.Now())
	}
	// It says the policy it is under itself, not the one the question names.
	q.PolicySerial, q.PolicySHA256 = h.cfg.PolicySerial, h.cfg.PolicySHA256
	return h.maker.AnswerHere(q, h.cfg.Clock.Now())
}

// Statement is another custodian's statement that it holds a custodian
// lost, with the question it answers: both as they went over the wire.
type Statement struct {
	// Place is the place of the custodian that says it.
	Place    uint32
	Question []byte
	Answer   []byte
}

// Decision is the decision that a custodian is lost, as one custodian
// takes it: its own holding, and the statements of as many others as make
// the threshold with it, each to a number it made for this decision.
type Decision struct {
	// Subject and SubjectKey are the place and the signing key ID of the
	// custodian held lost.
	Subject    uint32
	SubjectKey string
	// Held is when this custodian recorded that it holds it lost.
	Held time.Time
	// Statements are those of the other custodians, in the order of their
	// places: one less than the threshold at the least.
	Statements []Statement
}

// Decide takes the decision that the custodian in the place subject is
// lost, now. This custodian holds it lost itself, or there is none; it
// asks every other custodian of the set, each with a new number, whether
// it holds the same one lost, and takes a statement only to that number,
// under that custodian's signing key and its TEE's report. A custodian it
// holds lost on the operator's removal it does not ask: what that one says
// counts in no decision. With fewer holdings than the threshold, its own
// among them, the error wraps ErrUndecided and says what each of the
// others answered, or why it was not asked.
func (h *Hearing) Decide(ctx context.Context, subject uint32) (Decision, error) {
	if err := h.lockRound(ctx); err != nil {
		return Decision{}, err
	}
	defer h.unlockRound()
	lost, ok := h.peers[subject]
	if !ok {
		return Decision{}, fmt.Errorf("hearing: no other custodian of the set is in place %d", subject)
	}
	var others []Member
	var missing []string
	h.mu.Lock()
	holds, held := lost.lost, lost.holding.HeldAt
	for _, place := range h.order {
		switch p := h.peers[place]; {
		case place == subject:
		case p.lost && p.holding.Ground == GroundOperator:
			missing = append(missing, fmt.Sprintf("custodian %d: the operator removed it, and it is not asked", place))
		default:
			others = append(others, p.m)
		}
	}
	h.mu.Unlock()
	if !holds {
		return Decision{}, fmt.Errorf("%w: the custodian in place %d; one custodian's holding is asked for before any other's", ErrNotLost, subject)
	}
	stated := make([]*Statement, len(others))
	why := make([]string, len(others))
	var wg sync.WaitGroup
	for i, m := range others {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x, err := h.question(ctx, m, statement.AboutLost, subject)
			if err == nil {
				_, err = statement.ParseLost(x.answer, h.check(m, x.q), lost.m.ID)
			}
			if err != nil {
				why[i] = fmt.Sprintf("custodian %d: %s", m.Place, bounded(err.Error()))
				return
			}
			stated[i] = &Statement{Place: m.Place, Question: x.raw, Answer: x.answer}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	d := Decision{Subject: subject, SubjectKey: lost.m.ID, Held: held}
	for i, s := range stated {
		if s == nil {
			missing = append(missing, why[i])
			continue
		}
		d.Statements = append(d.Statements, *s)
	}
	if len(d.Statements)+1 < h.cfg.Threshold {
		return Decision{}, fmt.Errorf("%w: the custodian in place %d is held lost by this custodian and %d of the others, and the threshold is %d (%s)",
			ErrUndecided, subject, len(d.Statements), h.cfg.Threshold, strings.Join(missing, "; "))
	}
	return d, nil
}

// lockRound takes the round: it waits for the round of questions or the
// decision under way, and no longer than ctx lasts. A decision taken on a
// trigger is not held behind a round of questions that waits for its
// answers (finding A9-4).
func (h *Hearing) lockRound(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case h.round <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hearing) unlockRound() { <-h.round }

// Run asks at this custodian's pace until ctx ends. What a round could not
// record is said once and tried again at the next.
func (h *Hearing) Run(ctx context.Context) {
	trouble := ""
	for {
		err := h.Pass(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			trouble = ""
		case err.Error() == trouble:
		case errors.Is(err, ErrLater):
			trouble = err.Error()
			h.log.Info("what this custodian hears of the others waits for its audit log to be free", slog.String("why", trouble))
		default:
			trouble = err.Error()
			h.log.Error("this custodian could not record what it hears of the others; it will try again", slog.String("err", trouble))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(h.cfg.Every):
		}
	}
}

// short is the head of a digest, for a line of the log.
func short(digest string) string {
	if len(digest) > 12 {
		return digest[:12]
	}
	return digest
}

// bounded cuts a reason to what a record carries.
func bounded(reason string) string { return shared_errors.Brief(reason, maxReason) }
