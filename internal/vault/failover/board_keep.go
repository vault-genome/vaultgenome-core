// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
)

// BoardConfig is what a custodian keeps its board with (ADR 0044, decision
// 4): how it asks the fleet's servers, and what it holds itself.
type BoardConfig struct {
	// Ask is this custodian as one that asks the fleet's servers what they
	// say of themselves (StatementAsk): under its signing key, with its own
	// anchors, by its own clock. Its policy is the board's.
	Ask StatementAsk
	// Fleet gives what this custodian holds of a fleet server in a turn of
	// the ring: its copy of the outbox the server's sentinel has in that
	// turn (Config.Fleet). The board reads the generations of the turn's
	// primary there, by the rules a keeper reads its chain by.
	Fleet func(server uint32, turn uint64) (outbox string)
	// Events reads this custodian's own log: the turn of the ring, its
	// primary and the compromise reports the custodian decided on are read
	// from it, and from nothing else. A log that cannot be read is an
	// error, and the board counts nothing by it: no log is no turn, and
	// an empty one would be the first.
	Events func() ([]audit_event.AuditEvent, error)
	// Stop reads the operator's stop list as it stands now
	// (KeeperConfig.Stop).
	Stop StopList
	// Unserved is told why this custodian could not give another its board
	// (ServeBoard): its log is where that belongs.
	Unserved func(what string, err error)
	// Boards carries this custodian's questions for the boards of the
	// other custodians of the set in force, by which it ranks the fleet
	// beside its own (Order). With none it asks nobody, and ranks by its
	// own.
	Boards BoardCarrier
	// Place is the place a machine of the policy's reserve holds in the
	// set in force, given it by a re-dealing (KeeperConfig.Place): the
	// board is kept by it there. Zero for a custodian the policy names, in
	// its own place.
	Place uint32
	// Every is the least time between two questions to one server, and to
	// one custodian. Zero selects a third of the rule's fresh_seconds: a
	// server stays on the board through two questions that brought
	// nothing.
	Every  time.Duration
	Logger *slog.Logger
}

// Board is a custodian's board of the fleet (ADR 0044, decision 4): for
// every server the last statement of the server the custodian verified,
// when it last asked, and what that question came to. What a line of it
// says is counted when the board is looked at (View), from that and from
// what the custodian holds itself then.
type Board struct {
	cfg BoardConfig
	p   Policy
	// me is the custodian whose board it is, in the place it holds: its
	// own, or the one a re-dealing gave a machine of the reserve.
	me    Custodian
	every time.Duration
	// patience is how long a question Tend sends has to be answered in:
	// the rule's fresh_seconds, past which an answer counts for nothing.
	patience time.Duration
	// answer is how long a question asked at a trigger has to be answered
	// in (Choose): the rule's answer_seconds.
	answer time.Duration
	log    *slog.Logger

	// pins and sentinels are every fleet server's sentinel as the policy
	// pins it, and what verifies the reports of its records: the chain of
	// whichever server is the primary of a turn is read by them.
	pins      map[uint32]SentinelPin
	sentinels map[uint32]tee.Verifier

	mu   sync.Mutex
	kept map[uint32]*boardKept
	// out is how many questions are on their way, and idle is told when
	// one comes back.
	out  int
	idle *sync.Cond
	// chain is the chain of the turn's primary as this custodian's copy of
	// its outbox held it when last read, and chainOf the turn it is of.
	chain   sentinelChain
	chainOf *uint64
	// before is the chains of the turns before the one this policy took its
	// ring up in, as this custodian's log shows them (turnsBefore); nil until
	// they are read from it.
	before []turnBefore
	// others is what the board keeps of every other custodian of the
	// policy, by its place, and gave when each was last given this board.
	others map[uint32]*boardOther
	gave   map[uint32]time.Time
}

// boardKept is what a board keeps of one server.
type boardKept struct {
	// last is the last statement of the server that verified; nil while
	// none has.
	last *AskedStatement
	// askedAt is when the server was last asked, and out is closed when
	// that question comes back: nil when none is on its way. back is when
	// the last one came back. fault is why it brought no statement — empty
	// when it brought one —, faultAt when that question was asked, and said
	// what the log was told of it.
	askedAt time.Time
	out     chan struct{}
	back    time.Time
	fault   string
	faultAt time.Time
	said    trouble.Said
	// untold is what the log was told of a compromise report of the server's
	// sentinel that the custodian cannot tell of (reportedIn).
	untold trouble.Said
}

// NewBoard is the board of the custodian that asks as cfg.Ask says, of the
// fleet its policy names. Nobody is asked yet.
func NewBoard(cfg BoardConfig) (*Board, error) {
	p := cfg.Ask.Policy
	switch {
	case !p.NamesFleet():
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: there is no board to keep", p.Serial)
	case cfg.Ask.Sign == nil || cfg.Ask.Via == nil || cfg.Ask.Anchors == nil || cfg.Ask.Clock == nil:
		return nil, errors.New("failover: a board is kept by one that asks the fleet's servers: its key to sign under, a way to the servers, what verifies their reports, and a clock")
	case cfg.Fleet == nil || cfg.Events == nil || cfg.Stop == nil:
		return nil, errors.New("failover: a board is counted by what its custodian holds itself: its copies of the fleet's outboxes (Fleet), its log (Events) and the operator's stop list (Stop)")
	case cfg.Unserved == nil:
		return nil, errors.New("failover: a board needs somebody to tell why it was not given to another custodian")
	case cfg.Every < 0:
		return nil, errors.New("failover: the time between two questions to a fleet server is not negative")
	}
	// A board is a custodian's: a fleet server asks the others for itself,
	// and keeps none. A machine of the policy's reserve keeps it in the
	// place a re-dealing gave it, as its keeper holds shares there.
	me, keeps := p.machine(cfg.Ask.Asker.Custodian)
	_, named := p.custodianAt(me.Index)
	switch {
	case !keeps:
	case named && me.Index != 0 && (cfg.Place == 0 || cfg.Place == me.Index):
	case !named && cfg.Place >= 1 && int(cfg.Place) <= len(p.Custody.Custodians):
		me.Index = cfg.Place
	default:
		keeps = false
	}
	if !keeps || (cfg.Ask.Asker != sentinel.Asker{Custodian: me.SigningKeyID, Index: me.Index}) {
		return nil, fmt.Errorf("failover: a board is kept by a custodian of policy serial %d, by its signing key and its place; %+v is none", p.Serial, cfg.Ask.Asker)
	}
	if !bytes.Equal(me.SigningPublicKey, cfg.Ask.Key.Bytes) || me.SigningKey().Suite != cfg.Ask.Key.Suite {
		return nil, fmt.Errorf("failover: the policy names another signing key for %s than the one this board asks under", me.SigningKeyID)
	}
	if len(p.Custody.Reserve) > 0 && cfg.Ask.Set == nil {
		return nil, fmt.Errorf("failover: policy serial %d names a reserve, and a re-dealing changes its set: the board reads the set in force (Ask.Set)", p.Serial)
	}
	b := &Board{cfg: cfg, p: p, me: me, every: cfg.Every, patience: p.Fleet.Rule.Fresh(), answer: p.Fleet.Rule.Answer(), log: cfg.Logger, kept: map[uint32]*boardKept{},
		pins: map[uint32]SentinelPin{}, sentinels: map[uint32]tee.Verifier{}, others: map[uint32]*boardOther{}, gave: map[uint32]time.Time{}}
	for _, c := range p.Custody.Custodians {
		if c.Index != me.Index {
			b.others[c.Index] = &boardOther{}
		}
	}
	b.idle = sync.NewCond(&b.mu)
	if b.every == 0 {
		b.every = p.Fleet.Rule.Fresh() / 3
	}
	if b.log == nil {
		b.log = slog.New(slog.DiscardHandler)
	}
	for _, s := range p.Fleet.Servers {
		// A board is of servers its custodian can verify, every one: a
		// custodian with nothing to verify a server's kind with keeps none.
		var err error
		if _, b.sentinels[s.Index], err = p.FleetVerifiers(s.Index, cfg.Ask.Anchors); err != nil {
			return nil, err
		}
		b.pins[s.Index], _ = p.sentinelOf(s.Index) // a server of the fleet has its sentinel
		b.kept[s.Index] = &boardKept{}
	}
	return b, nil
}

// Place is the place among the custodians the board is kept from: its
// custodian's own, or the one a re-dealing gave a machine of the reserve.
func (b *Board) Place() uint32 { return b.me.Index }

// Ask asks one server of the fleet what it says of itself, now — one
// question at a time —, and keeps its statement when it verifies
// (StatementAsk.Of). A question that brings none leaves the last statement
// that verified where it was — it grows old there, and the board says so —
// and the board keeps why.
func (b *Board) Ask(ctx context.Context, server uint32) error {
	b.mu.Lock()
	k, ok := b.kept[server]
	switch {
	case !ok:
		b.mu.Unlock()
		return fmt.Errorf("failover: policy serial %d names no fleet server of index %d", b.p.Serial, server)
	case k.out != nil:
		b.mu.Unlock()
		return fmt.Errorf("failover: this custodian's last question to fleet server %d is still on its way", server)
	}
	k.out, k.askedAt = make(chan struct{}), b.cfg.Ask.Clock.Now().UTC()
	b.out++
	b.mu.Unlock()
	return b.ask(ctx, server, k)
}

// ask carries a question that is marked as on its way, and keeps what it
// came to.
func (b *Board) ask(ctx context.Context, server uint32, k *boardKept) error {
	asked, err := b.cfg.Ask.Of(ctx, server)
	b.mu.Lock()
	defer b.mu.Unlock()
	close(k.out)
	k.out, k.back = nil, b.cfg.Ask.Clock.Now()
	b.out--
	b.idle.Broadcast()
	if err != nil {
		k.fault, k.faultAt = err.Error(), k.askedAt
		if k.said.New(k.fault, b.cfg.Ask.Clock.Now()) {
			b.log.Warn("a fleet server gave this custodian no statement it takes", slog.Uint64("server", uint64(server)), slog.String("reason", k.fault))
		}
		return err
	}
	k.last, k.fault = &asked, ""
	if k.said.Over() {
		b.log.Info("a fleet server gives this custodian its statement again", slog.Uint64("server", uint64(server)))
	}
	return nil
}

// brief is a line of the board on what was asked and brought nothing, in the
// room a word has for a reason. How it begins says what was asked of whom,
// and how it ends says why it brought nothing: what is too long goes from
// between them.
func brief(line string) string {
	const gone, end = " … ", 80
	if len(line) <= sentinel.MaxWordFaultReason {
		return line
	}
	begin := sentinel.MaxWordFaultReason - len(gone) - end
	return strings.ToValidUTF8(line[:begin], "") + gone + strings.ToValidUTF8(line[len(line)-end:], "")
}

// Tend asks every server of the fleet that is due a question — one never
// asked, or last asked Every ago or longer, whose last question is not
// still on its way, nor came back within the time the server answers one
// asker once in — and does not wait for the answers: a server that is
// silent holds no other server's question back. A question has the rule's
// fresh_seconds to be answered in, and is given up then: an answer that
// took longer would count for nothing. Wait waits for the questions that
// are out.
//
// A board that was given a way to the other custodians (Boards) asks each
// of them for its board so too: at the same pace, none waiting on
// another.
func (b *Board) Tend(ctx context.Context) {
	now := b.cfg.Ask.Clock.Now().UTC()
	b.mu.Lock()
	var due []uint32
	for _, s := range b.p.Fleet.Servers {
		if k := b.kept[s.Index]; k.out == nil && now.Sub(k.askedAt) >= b.every && now.Sub(k.back) >= sentinel.StatementEvery {
			k.out, k.askedAt = make(chan struct{}), now
			due = append(due, s.Index)
		}
	}
	var boards []Custodian
	if set := b.setNow(); b.cfg.Boards != nil && b.seated(set) {
		for _, c := range set {
			if k, other := b.others[c.Index]; other && !k.onItsWay && now.Sub(k.askedAt) >= b.every && now.Sub(k.back) >= BoardGiveEvery {
				k.onItsWay, k.askedAt = true, now
				boards = append(boards, c)
			}
		}
	}
	b.out += len(due) + len(boards)
	b.mu.Unlock()
	for _, to := range boards {
		go func() {
			within, cancel := context.WithTimeout(ctx, b.patience)
			defer cancel()
			_ = b.askBoard(within, to, b.others[to.Index])
		}()
	}
	for _, server := range due {
		go func() {
			within, cancel := context.WithTimeout(ctx, b.patience)
			defer cancel()
			_ = b.ask(within, server, b.kept[server])
		}()
	}
}

// Wait returns when no question is on its way: each is answered, or given
// up.
func (b *Board) Wait() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.out > 0 {
		b.idle.Wait()
	}
}

// Statement is the last statement of that server this custodian verified.
func (b *Board) Statement(server uint32) (AskedStatement, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if k, ok := b.kept[server]; ok && k.last != nil {
		return *k.last, true
	}
	return AskedStatement{}, false
}

// BoardView is a custodian's board as it stands at a moment: the turn of
// the ring by the custodian's log and the primary of that turn, and a line
// for every server of the fleet, in the order of their indices.
type BoardView struct {
	Turn    uint64
	Primary uint32
	At      time.Time
	// Newest is the newest generation of the turn's primary in this
	// custodian's own copy of its outbox, which a server's copy is counted
	// behind; nil when the copy holds none that is the sentinel's.
	Newest *sentinel.SealRecord
	Lines  []BoardLine
}

// View counts the board as it stands now (Policy.BoardLine): each server's
// last verified statement, held to what this custodian holds itself — the
// turn and its primary by its log, the generations of that primary's chain
// in its own copy of the outbox, the stop list as it reads it now, and the
// compromise reports its log shows it decided on or its own copies of the
// chains of the ring hold (reportedIn). The processor the newest
// generation was sealed on is the one the last statement of the turn's
// primary names. A server with no statement that counts is said with what
// its last question came to.
func (b *Board) View() (BoardView, error) {
	events, err := b.events()
	if err != nil {
		return BoardView{}, err
	}
	return b.viewBy(events)
}

// viewBy is View by this custodian's log as events has it.
func (b *Board) viewBy(events []audit_event.AuditEvent) (BoardView, error) {
	own, turn, kept, err := b.counted(events)
	if err != nil {
		return BoardView{}, err
	}
	if of := kept[own.Primary].last; of != nil && of.Statement.Machine != nil {
		own.SealedOn = of.Statement.Machine.ProcessorModel
	}
	view := BoardView{Turn: turn, Primary: own.Primary, At: own.Now, Newest: own.Newest}
	for _, s := range b.p.Fleet.Servers {
		k := kept[s.Index]
		line, err := b.p.BoardLine(s.Index, k.last, own)
		if err != nil {
			return BoardView{}, err
		}
		if line.Failed == FilterStatement && k.fault != "" {
			line.Why = brief(fmt.Sprintf("%s; its last question, %s ago, brought none: %s", line.Why, own.Now.Sub(k.faultAt).Round(time.Millisecond), k.fault))
		}
		view.Lines = append(view.Lines, line)
	}
	return view, nil
}

// events is this custodian's log as it stands now, which its board is
// counted by.
func (b *Board) events() ([]audit_event.AuditEvent, error) {
	events, err := b.cfg.Events()
	if err != nil {
		return nil, fmt.Errorf("failover: this custodian's log, which its board is counted by: %w", err)
	}
	return events, nil
}

// counted is what this custodian counts its board by as it stands now —
// the turn of the ring and its primary by its log, the generations of
// that primary's chain in its own copy of the outbox, the stop list as it
// reads it then, the compromise reports its log shows it decided on or its
// own copies of the chains of the ring hold (reportedIn), and the moves its
// log shows to have come to nothing on a server (cameToNothing) — and the last
// statement it verified of each server, as the board keeps them: taken
// with the board free to take answers.
func (b *Board) counted(events []audit_event.AuditEvent) (BoardOwn, uint64, map[uint32]boardKept, error) {
	pr, err := ReadProgress(b.p, events)
	if err != nil {
		return BoardOwn{}, 0, nil, err
	}
	before, err := b.turnsBefore(events)
	if err != nil {
		return BoardOwn{}, 0, nil, err
	}
	reported := compromiseReported(b.p, events)
	untold := b.reportedIn(*pr.Ring, before, reported)
	turn, primary := pr.Ring.Turn, pr.Ring.Primary
	b.mu.Lock()
	b.sayUntold(untold)
	records, err := b.generations(turn, primary)
	kept := make(map[uint32]boardKept, len(b.kept))
	for server, k := range b.kept {
		kept[server] = *k
	}
	b.mu.Unlock()
	if err != nil {
		return BoardOwn{}, 0, nil, fmt.Errorf("failover: this custodian's copy of the outbox of fleet server %d, the primary of turn %d: %w", primary, turn, err)
	}
	byGeneration := make(map[uint64]sentinel.SealRecord, len(records))
	for _, rec := range records {
		byGeneration[rec.Generation] = rec
	}
	now := b.cfg.Ask.Clock.Now().UTC()
	undone := cameToNothing(b.p, events, now)
	own := BoardOwn{
		Now: now, Primary: primary,
		Record: func(g uint64) (sentinel.SealRecord, bool) { rec, ok := byGeneration[g]; return rec, ok },
		Stop:   b.cfg.Stop,
		Compromised: func(server uint32) string {
			if reported[server] {
				return "its sentinel reported a compromise"
			}
			return brief(untold[server])
		},
		CameToNothing: func(server uint32) string { return undone[server] },
	}
	if n := len(records); n > 0 {
		own.Newest = &records[n-1]
	}
	return own, turn, kept, nil
}

// generations is the chain of the turn's primary as this custodian's own
// copy of its outbox holds it now: the generations under the sentinel's
// key, no newer than its last heartbeat, attested under the server's chip
// as the policy pins it, oldest first (sentinelChain) — the one rule a
// keeper reads its chain by. A turn's chain is read from its beginning.
// The board's lock is held.
func (b *Board) generations(turn uint64, primary uint32) ([]sentinel.SealRecord, error) {
	if b.chainOf == nil || *b.chainOf != turn {
		b.chain, b.chainOf = sentinelChain{}, &turn
	}
	of := b.p.RingChain(turn)
	src := chainSource{outbox: b.cfg.Fleet(primary, turn), pin: b.pins[primary], verifier: b.sentinels[primary], turn: &of}
	if _, _, err := b.chain.read(src); err != nil {
		return nil, err
	}
	return b.chain.trusted, nil
}

// turnBefore is the chain of a turn before the one a policy took its ring up
// in: the turn, and the server of the policy's fleet whose sentinel sealed it.
type turnBefore struct {
	turn   uint64
	server uint32
}

// turnsBefore is the chains of the turns before the one this policy took its
// ring up in whose sentinels are servers' of this policy's fleet still, by this
// custodian's log (chainsShown). They are read from it once: of a turn before
// that it had no part in, it holds no copy.
func (b *Board) turnsBefore(events []audit_event.AuditEvent) ([]turnBefore, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.before != nil {
		return b.before, nil
	}
	before := []turnBefore{}
	err := b.p.chainsShown(events, func(c chainShown) error {
		if c.turn == nil || *c.turn >= b.p.RingFrom() {
			return nil
		}
		if of := (turnBefore{*c.turn, b.p.serverOf(c.sentinel)}); of.server != 0 && !slices.Contains(before, of) {
			before = append(before, of)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	b.before = before
	return before, nil
}

// reportedIn adds to reported the fleet servers whose sentinel's compromise
// report this custodian's own copy of a chain of the ring holds (reports): of
// each turn the ring was in, its primary's chain in it — before, the turns
// before this policy, among them —, and of the turn it is in. So a report its
// sentinel wrote after the genome moved away from it counts as the copies
// carry it (ADR 0044, decisions 6 and 7), whatever the move was made on.
//
// It returns, by server of which no copy holds one, why it is not known of a
// report in those copies whether it is one.
func (b *Board) reportedIn(ring Ring, before []turnBefore, reported map[uint32]bool) map[uint32]string {
	untold := map[uint32]string{}
	in := append(slices.Clone(before), turnBefore{ring.Turn, ring.Primary})
	for _, m := range ring.Moves {
		in = append(in, turnBefore{m.Turn, m.From})
	}
	for _, of := range in {
		if reported[of.server] {
			continue
		}
		switch is, err := b.reports(of.server, of.turn); {
		case err != nil:
			untold[of.server] = fmt.Sprintf("this custodian cannot tell whether its sentinel reported a compromise in turn %d: %v", of.turn, err)
		case is:
			reported[of.server] = true
			delete(untold, of.server)
		}
	}
	return untold
}

// sayUntold says in the log of which server's sentinel this custodian cannot
// tell whether it reported a compromise, and that it can again. The board's
// lock is held.
func (b *Board) sayUntold(untold map[uint32]string) {
	for _, s := range b.p.Fleet.Servers {
		switch said, why := &b.kept[s.Index].untold, untold[s.Index]; {
		case why == "" && said.Over():
			b.log.Info("this custodian can tell of the compromise report again", slog.Uint64("server", uint64(s.Index)))
		case why != "" && said.New(why, b.cfg.Ask.Clock.Now()):
			b.log.Error("a compromise report is there that this custodian cannot tell of: it chooses that server for no move", slog.Uint64("server", uint64(s.Index)), slog.String("reason", why))
		}
	}
}

// reports says whether this custodian's own copy of the chain of a turn holds a
// compromise report of that server's sentinel: under its key, and of that turn
// of the ring (Policy.RingChain). One made under this policy is held to what
// the policy pins for that sentinel, as the watch of the turn reads it: its
// arming, its chip and its measurement. One made under a policy before was held
// to that policy's pins as the copy took it (copies.Copier), and is not held to
// this one's: a machine, an image or an arming changed since takes no report
// back. An error where that is not known: a file is there that does not read, or
// the maker of the sentinel's chip does not answer.
func (b *Board) reports(server uint32, turn uint64) (bool, error) {
	pin := b.pins[server] // a server of the ring is one of the fleet (readRingProgress)
	c, raw, err := sentinel.ReadCompromise(b.cfg.Fleet(server, turn), pin.Key)
	switch {
	case errors.Is(err, sentinel.ErrAbsent):
		return false, nil
	case err != nil && raw == nil:
		return false, err
	case err != nil: // it reads, and this sentinel signed no such thing
		return false, nil
	}
	switch named := c.Turn(); {
	case !b.p.RingChain(turn).Has(named):
		return false, nil
	case named.PolicySerial != b.p.Serial:
		return true, nil
	case pin.CountsArming(c.Arming) != nil:
		return false, nil
	}
	m, err := c.Attested(b.sentinels[server])
	if errors.Is(err, tee.ErrUnreachable) {
		return false, err
	}
	return err == nil && pin.Allows(m), nil
}

// compromiseReported is the fleet servers whose sentinels reported a
// compromise in the ring, by a custodian's own log: every trigger a
// custodian decides on, to move or to decline, is on its log with its kind
// and the sentinel it came from (KindFailoverDecided); and where it
// released nothing and followed the others, the alarm their words named is
// on the record of that (KindChainContinued) — one word that names a
// compromise is enough. A server lost by its silence is not among them,
// and may be chosen again once it answers (ADR 0044, decision 6). The log
// is one ReadProgress read: every such record on it decodes.
//
// A record made under a policy before counts as one of this policy's, where
// the ring has gone round under both (Policy.RingChain): a policy is signed
// anew for many reasons, and none of them says that the server is clean. The
// report is of the sentinel by its key, so a server the operator trusts again
// is named with a new one.
func compromiseReported(p Policy, events []audit_event.AuditEvent) map[uint32]bool {
	of := map[string]uint32{}
	for _, s := range p.Fleet.Servers {
		_, id := s.SentinelKey()
		of[id] = s.Index
	}
	ring := p.RingChain(0)
	inTheRing := func(serial uint64, digest []byte, turn *uint64) bool {
		if turn == nil {
			return false
		}
		ring.Turn = *turn
		return ring.Has(&sentinel.RingTurn{PolicySerial: serial, PolicySHA256: hex.EncodeToString(digest), Turn: *turn})
	}
	reported := map[uint32]bool{}
	for _, e := range events {
		switch e.Kind {
		case audit_event.KindFailoverDecided:
			var d decidedPayload
			if json.Unmarshal(e.Payload, &d) != nil || !inTheRing(d.PolicySerial, d.PolicySHA256, d.Turn) || d.Trigger != TriggerCompromise {
				continue
			}
			if server, ok := of[d.Sentinel]; ok {
				reported[server] = true
			}
		case audit_event.KindChainContinued:
			var c continuedPayload
			if json.Unmarshal(e.Payload, &c) != nil || !inTheRing(c.PolicySerial, c.PolicySHA256, c.Turn) {
				continue
			}
			for _, w := range c.FollowedBy {
				if w.Cause == nil || TriggerKind(w.Cause.Trigger) != TriggerCompromise {
					continue
				}
				if server, ok := of[w.Cause.Sentinel]; ok {
					reported[server] = true
				}
			}
		}
	}
	return reported
}

// setNow is the set in force as this board's machine holds it now, as
// its asking reads it (StatementAsk.Set): the set it is given to and
// taken from, and whose words a primary's statement is held to. The
// policy's own set when the asking reads none.
func (b *Board) setNow() []Custodian {
	if b.cfg.Ask.Set == nil {
		return b.p.Custody.Custodians
	}
	set, _ := b.cfg.Ask.Set()
	return set
}

// seated says whether this board's machine holds its place in a set: a
// machine a later re-dealing replaced gives and asks for no board.
func (b *Board) seated(set []Custodian) bool {
	c, ok := memberAt(set, b.me.Index)
	return ok && c.SigningKeyID == b.me.SigningKeyID
}
