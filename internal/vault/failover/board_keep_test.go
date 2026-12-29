// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	hostmachine "github.com/vault-genome/vaultgenome-core/internal/shared/machine"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// questions is the way a board's custodian asks by, with the questions
// counted by where they went, and those to one endpoint held back until
// they are let go.
type questions struct {
	via  StatementAsker
	mu   sync.Mutex
	sent map[string]int
	held string
	free chan struct{}
}

func (q *questions) FetchStatement(ctx context.Context, endpoint string, query []byte, limit int64) ([]byte, error) {
	q.mu.Lock()
	q.sent[endpoint]++
	hold, free := endpoint == q.held, q.free
	q.mu.Unlock()
	if hold {
		select {
		case <-free:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return q.via.FetchStatement(ctx, endpoint, query, limit)
}

// holds has the answers of one endpoint held back from now on.
func (q *questions) holds(endpoint string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.held, q.free = endpoint, make(chan struct{})
}

// to is how many questions went to fleet server i.
func (q *questions) to(r *ring, i uint32) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.sent[r.pol.Fleet.Servers[i-1].Endpoint]
}

// board is the board of custodian i of the ring: it asks under its own
// key, by via when one is given (boardAs).
func (r *ring) board(i int, via StatementAsker, edit ...func(*BoardConfig)) *Board {
	r.t.Helper()
	ask := r.asksAs(i)
	if via != nil {
		ask.Via = via
	}
	return r.boardAs(r.custodians[i-1], fmt.Sprintf("custodian-%d", i), ask, edit...)
}

// boardAs is the board of a machine of the ring that asks so: it counts by
// its own log, its own stop list and what the drill gives the holder as
// its copy of an outbox (holderOutbox).
func (r *ring) boardAs(c *custodian, holder string, ask StatementAsk, edit ...func(*BoardConfig)) *Board {
	r.t.Helper()
	cfg := BoardConfig{Ask: ask, Events: logOf(c),
		Fleet:    func(server uint32, turn uint64) string { return r.holderOutbox(holder, server, turn) },
		Stop:     func() (revocation.List, error) { return c.stop, nil },
		Unserved: func(what string, err error) { r.t.Errorf("%s: %v", what, err) }}
	for _, e := range edit {
		e(&cfg)
	}
	b, err := NewBoard(cfg)
	must(r.t, err)
	return b
}

// What a server and a custodian did not give is in the custodian's log once,
// with the reason to its end, and again when it is over; the board says how a
// long reason begins and how it ends.
func TestBoard_SaysWhatBroughtNothing(t *testing.T) {
	r, g, _ := threeBoards(t)
	ctx := t.Context()
	broken := errors.New("a long way, " + strings.Repeat("and longer, ", 40) + "and at its end: connection refused")
	way := &refusing{via: r.asksAs(1).Via}
	var log lockedBuffer
	b := r.board(1, way, func(cfg *BoardConfig) {
		cfg.Boards, cfg.Logger = g, slog.New(slog.NewTextHandler(&log, nil))
	})
	lies := func(lie func(context.Context, []byte) ([]byte, error)) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.lies[2] = lie
	}
	way.with(broken)
	lies(func(context.Context, []byte) ([]byte, error) { return nil, broken })
	for range 3 {
		if err := b.Ask(ctx, 2); !errors.Is(err, broken) {
			t.Fatalf("a question to a server that brings nothing: %v", err)
		}
		if err := b.AskBoard(ctx, 2); !errors.Is(err, broken) {
			t.Fatalf("a question for a board that brings nothing: %v", err)
		}
		r.pass(r.pol.Fleet.Rule.Fresh())
	}
	v, err := b.View()
	must(t, err)
	o, err := b.Order()
	must(t, err)
	for of, why := range map[string]string{"server 2": v.Lines[1].Why, "custodian 2": o.Others[0].Why} {
		if len(why) > sentinel.MaxWordFaultReason || !strings.Contains(why, "gave no ") || !strings.Contains(why, ": a long way, ") || !strings.HasSuffix(why, "and at its end: connection refused") {
			t.Errorf("the board says of %s, in %d bytes: %s", of, len(why), why)
		}
	}
	way.with(nil)
	lies(nil)
	for range 2 {
		must(t, b.Ask(ctx, 2))
		must(t, b.AskBoard(ctx, 2))
		r.pass(BoardGiveEvery)
	}
	for _, line := range []string{
		`level=WARN msg="a fleet server gave this custodian no statement it takes" server=2 reason="failover: fleet server 2 gave no statement: ` + broken.Error() + `"`,
		`level=INFO msg="a fleet server gives this custodian its statement again" server=2`,
		`level=WARN msg="a custodian gave this custodian no board it takes" custodian=2 reason="failover: custodian 2 gave no board: ` + broken.Error() + `"`,
		`level=INFO msg="a custodian gives this custodian its board again" custodian=2`,
	} {
		if n := strings.Count(log.String(), line); n != 1 {
			t.Errorf("the log says %d times %s:\n%s", n, line, log.String())
		}
	}
}

// logOf is custodian c's log as its board reads it (BoardConfig.Events):
// the drill keeps it in memory, and it is always read.
func logOf(c *custodian) func() ([]audit_event.AuditEvent, error) {
	return func() ([]audit_event.AuditEvent, error) { return c.audit.Events(), nil }
}

// machinesSaid has the three servers of the ring say what machines they
// are: the first two of one processor, the third of another.
func (r *ring) machinesSaid() {
	same := hostmachine.Resources{Processors: 8, ProcessorModel: "AMD EPYC 7B13", MemoryBytes: 32 << 30, MemoryFreeBytes: 24 << 30, RoomBytes: 500 << 30, RoomFreeBytes: 400 << 30}
	other := same
	other.ProcessorModel = "Intel(R) Xeon(R) Platinum 8481C"
	r.machines.Store(uint32(1), same)
	r.machines.Store(uint32(2), same)
	r.machines.Store(uint32(3), other)
}

// A custodian keeps the fleet on its board: it asks every server what it
// says of itself, each for itself and at its own pace, and counts each
// server's line from the statement it verified and from what it holds
// itself — the turn and its primary by its own log, the generations in
// its own copy of the primary's outbox, its own clock.
func TestBoard_ACustodianKeepsTheFleetOnItsBoard(t *testing.T) {
	r := newRing(t)
	ks, _, _, gen0 := r.atWork()
	r.machinesSaid()
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	sent := &questions{via: r.custodians[0].transport, sent: map[string]int{}}
	b := r.board(1, sent)
	ctx := t.Context()

	// Nobody asked yet: the turn and its primary are the log's, and no
	// server has a statement.
	v, err := b.View()
	must(t, err)
	if v.Turn != 0 || v.Primary != 1 || len(v.Lines) != 3 || v.Lines[0].Failed != FilterPrimary ||
		v.Lines[1].Failed != FilterStatement || v.Lines[1].Why != "no statement of it was verified" || v.Lines[2].Failed != FilterStatement {
		t.Fatalf("the board before anyone is asked: %+v", v)
	}
	if _, ok := b.Statement(2); ok {
		t.Fatal("the board holds a statement of a server it has not asked")
	}

	// Asked: the server of the same processor as the primary, with the
	// newest generation whole, has every part; the server of another
	// processor all but that one.
	b.Tend(ctx)
	b.Wait()
	v, err = b.View()
	must(t, err)
	one, two, three := v.Lines[0], v.Lines[1], v.Lines[2]
	if one.Server != 1 || one.Failed != FilterPrimary || one.Score != 0 {
		t.Errorf("the primary of the turn on the board: %+v", one)
	}
	for _, c := range []struct {
		line      BoardLine
		server    uint32
		processor int
		score     int
	}{{two, 2, 20000, 100}, {three, 3, 0, 80}} {
		l := c.line
		if l.Server != c.server || l.Failed != "" || l.Score != c.score || l.Parts.Copy != 40000 || l.Parts.Headroom != 20000 || l.Parts.Processor != c.processor ||
			l.Parts.Answer < 19000 || l.Parts.Answer > 20000 || l.Whole == nil || *l.Whole != gen0.Generation || l.Lag != 0 || l.EvidenceSHA256 == "" {
			t.Errorf("fleet server %d on the board: %+v", c.server, l)
		}
	}
	if s, ok := b.Statement(2); !ok || s.Statement.Server != 2 || s.Statement.Whole == nil || s.Statement.Whole.Generation != gen0.Generation {
		t.Errorf("the statement the board holds of fleet server 2: %+v, %v", s, ok)
	}
	for s := uint32(1); s <= 3; s++ {
		if n := sent.to(r, s); n != 1 {
			t.Errorf("fleet server %d was asked %d times in one round", s, n)
		}
	}

	// At once again, and before the pace has passed: nobody is asked.
	b.Tend(ctx)
	b.Wait()
	r.pass(b.every - time.Second)
	b.Tend(ctx)
	b.Wait()
	for s := uint32(1); s <= 3; s++ {
		if n := sent.to(r, s); n != 1 {
			t.Errorf("fleet server %d was asked %d times before the pace had passed", s, n)
		}
	}

	// The primary seals another generation. What the board holds of the
	// servers names the one before: by this custodian's own records it is
	// behind by the time between the two, and by nothing a server said.
	r.wordsTaken(1, 0, ks)
	writeModel(t, r.state, "weights v2", 1.5, -2)
	gen1 := r.sealed(1, 0, 1)
	behind := gen1.SealedAt.Sub(gen0.SealedAt)
	r.until("the board's custodian to hold the record of generation 1", func() bool {
		v, err = b.View()
		must(t, err)
		return v.Lines[1].Lag > 0
	})
	if l := v.Lines[1]; l.Failed != "" || l.Lag != behind || *l.Whole != gen0.Generation || l.Parts.Copy >= 40000 {
		t.Errorf("a server a generation behind: %+v; the two were sealed %s apart", l, behind)
	}

	// The pace has passed: every server is asked again, and says the new
	// generation.
	r.pass(time.Second)
	r.until("the servers to hold generation 1 whole", func() bool {
		r.pass(b.every)
		b.Tend(ctx)
		b.Wait()
		s, ok := b.Statement(2)
		return ok && s.Statement.Whole != nil && s.Statement.Whole.Generation == gen1.Generation
	})
	v, err = b.View()
	must(t, err)
	if l := v.Lines[1]; l.Failed != "" || l.Lag != 0 || *l.Whole != gen1.Generation || l.Parts.Copy != 40000 {
		t.Errorf("a server with the new generation: %+v", l)
	}
	if n := sent.to(r, 2); n < 2 {
		t.Errorf("fleet server 2 was asked %d times over two rounds", n)
	}

	// Nobody asks any more: the statements grow old on the board, by the
	// custodian's clock.
	r.pass(r.pol.Fleet.Rule.Fresh() + time.Second)
	v, err = b.View()
	must(t, err)
	if l := v.Lines[1]; l.Failed != FilterStatement || !strings.Contains(l.Why, "ago; at most 1m0s") || l.Score != 0 {
		t.Errorf("a statement older than the rule lets: %+v", l)
	}
}

// A server that is silent holds no other server's question back, is not
// asked again while its question is out, and is on the board with what its
// last question came to. A statement that verified stays on the board
// through a question that brought none, until it is too old.
func TestBoard_AServerThatDoesNotAnswer(t *testing.T) {
	r := newRing(t)
	r.atWork()
	r.machinesSaid()
	r.receives(1, 0, 1)
	r.receives(2, 0, 1)
	r.receives(3, 0, 1)
	sent := &questions{via: r.custodians[0].transport, sent: map[string]int{}, held: r.pol.Fleet.Servers[2].Endpoint, free: make(chan struct{})}
	b := r.board(1, sent)
	ctx := t.Context()

	// The question to server 3 is held on its way: the others answer.
	b.Tend(ctx)
	r.until("the servers that answer to be on the board", func() bool {
		_, one := b.Statement(1)
		_, two := b.Statement(2)
		return one && two
	})
	if _, ok := b.Statement(3); ok {
		t.Fatal("a statement of the server whose answer is held back")
	}
	soon, cancel := context.WithTimeout(ctx, 2*time.Second)
	if err := b.Ask(soon, 3); err == nil || !strings.Contains(err.Error(), "is still on its way") {
		t.Errorf("a second question to a server whose first is out: %v", err)
	}
	cancel()
	// A round later the others are asked again, and the silent one is not.
	r.pass(b.every)
	b.Tend(ctx)
	r.until("the second round's questions", func() bool { return sent.to(r, 1) == 2 && sent.to(r, 2) == 2 })
	v, err := b.View()
	must(t, err)
	if v.Lines[1].Failed != "" || v.Lines[2].Failed != FilterStatement || v.Lines[2].Why != "no statement of it was verified" {
		t.Errorf("the board while one server is silent: %+v", v.Lines)
	}
	close(sent.free)
	b.Wait()
	// No question is on its way any more: each that was sent is counted.
	if n := sent.to(r, 3); n != 1 {
		t.Errorf("the silent server was asked %d times while its question was out", n)
	}
	if _, ok := b.Statement(3); !ok {
		t.Fatal("the answer let go was not taken")
	}

	// Server 2 stops answering. Its last statement stays, and counts while
	// it is fresh; then the board says what the last question came to.
	answering := r.sites[1].routes.Load()
	r.sites[1].routes.Store(http.NewServeMux())
	r.pass(b.every)
	if err := b.Ask(ctx, 2); err == nil || !strings.Contains(err.Error(), "fleet server 2 gave no statement") {
		t.Fatalf("a question to a server that answers nothing: %v", err)
	}
	if err := b.Ask(ctx, 9); err == nil || !strings.Contains(err.Error(), "names no fleet server of index 9") {
		t.Errorf("a question to a server the fleet has not: %v", err)
	}
	v, err = b.View()
	must(t, err)
	if l := v.Lines[1]; l.Failed != "" || l.Score == 0 || l.Why != "" {
		t.Errorf("a server whose last statement is fresh, after a question that brought none: %+v", l)
	}
	r.pass(r.pol.Fleet.Rule.Fresh())
	v, err = b.View()
	must(t, err)
	if l := v.Lines[1]; l.Failed != FilterStatement || !strings.Contains(l.Why, "ago; at most 1m0s; its last question, 1m0") ||
		!strings.Contains(l.Why, "s ago, brought none: failover: fleet server 2 gave no statement") {
		t.Errorf("a server that stopped answering, once its statement is old: %+v", l)
	}

	// It answers again: the board holds its statement, and says nothing
	// more of the question that brought none — also when this statement
	// has grown old in its turn.
	r.sites[1].routes.Store(answering)
	must(t, b.Ask(ctx, 2))
	v, err = b.View()
	must(t, err)
	if l := v.Lines[1]; l.Failed != "" || l.Why != "" {
		t.Errorf("a server that answers again: %+v", l)
	}
	r.pass(r.pol.Fleet.Rule.Fresh() + time.Second)
	v, err = b.View()
	must(t, err)
	if l := v.Lines[1]; l.Failed != FilterStatement || !strings.HasSuffix(l.Why, "ago; at most 1m0s") {
		t.Errorf("a statement grown old after a question that brought none before it: %+v", l)
	}

	// A question Tend sends is given up when the time it has is over: the
	// server that never answers is on the board with that.
	held := &questions{via: r.custodians[1].transport, sent: map[string]int{}, held: r.pol.Fleet.Servers[2].Endpoint, free: make(chan struct{})}
	patient := r.board(2, held)
	patient.patience = 50 * time.Millisecond
	patient.Tend(ctx)
	patient.Wait()
	v, err = patient.View()
	must(t, err)
	if l := v.Lines[2]; l.Failed != FilterStatement || !strings.Contains(l.Why, "brought none: failover: fleet server 3 gave no statement: context deadline exceeded") {
		t.Errorf("a server whose answer did not come in the time a question has: %+v", l)
	}
	if b.patience != r.pol.Fleet.Rule.Fresh() {
		t.Errorf("a question has %s to be answered in; the rule lets a statement be %s old", b.patience, r.pol.Fleet.Rule.Fresh())
	}
}

// A round asks nobody who would refuse: a server and a custodian answer one
// asker once a second, and count it from when its last question reached them.
// The board has a clock of its own here.
func TestBoard_ARoundAsksNobodyBeforeItAnswersAgain(t *testing.T) {
	d := boardsAtWork(t)
	d.pass(2 * time.Second)
	way := &questions{via: d.custodians[0].transport, sent: map[string]int{}}
	way.holds(d.pol.Fleet.Servers[1].Endpoint)
	clock := shared_time.NewFakeClock(d.clock.Now())
	one := d.board(1, way, func(cfg *BoardConfig) { cfg.Ask.Clock, cfg.Boards, cfg.Every = clock, d.gives, 2*time.Second })
	d.gives.mu.Lock()
	d.gives.lies[2] = func(ctx context.Context, query []byte) ([]byte, error) {
		select {
		case <-way.free:
		case <-ctx.Done():
		}
		return d.boards[2].Give(query)
	}
	d.gives.mu.Unlock()
	// asked is how many questions went to servers 2 and 3 and to custodians
	// 2 and 3: the answers of the first of each two are long on their way.
	asked := func() [4]int {
		d.gives.mu.Lock()
		defer d.gives.mu.Unlock()
		return [4]int{way.to(d.ring, 2), way.to(d.ring, 3), d.gives.asked[2], d.gives.asked[3]}
	}
	before := asked()
	round := func(on time.Duration, want [4]int, what string) {
		t.Helper()
		clock.Step(on)
		d.pass(2 * time.Second) // whoever is asked answers
		one.Tend(t.Context())
		one.Wait()
		now := asked()
		for i := range now {
			if now[i]-before[i] != want[i] {
				t.Errorf("%s: servers 2 and 3 and custodians 2 and 3 were sent %v questions, before it %v", what, now, before)
				break
			}
		}
		before = now
	}

	one.Tend(t.Context())
	d.until("the first round's questions", func() bool { return asked() == [4]int{before[0] + 1, before[1] + 1, before[2] + 1, before[3] + 1} })
	d.until("the answers of server 3 and custodian 3", func() bool {
		one.mu.Lock()
		defer one.mu.Unlock()
		return one.kept[3].last != nil && one.others[3].last != nil
	})
	before = asked()
	clock.Step(1900 * time.Millisecond)
	close(way.free)
	one.Wait()
	round(50*time.Millisecond, [4]int{}, "before the board's period is over")
	round(50*time.Millisecond, [4]int{0, 1, 0, 1}, "once it is, and less than a second after two of the answers")
	round(900*time.Millisecond, [4]int{1, 0, 1, 0}, "a second after those answers")
}

// The board is counted by what its custodian holds itself: the turn and
// its primary are its log's; a server whose sentinel reported a compromise
// the custodian decided on — to move, or to decline — is named so, and one
// lost by its silence is not; the generations are those of its own copy of
// the outbox of the turn's primary; the stop list is the one it reads.
func TestBoard_IsCountedByWhatTheCustodianHolds(t *testing.T) {
	r := newRing(t)
	_, canary, results, gen0 := r.atWork()
	r.machinesSaid()
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	c := r.custodians[0]
	b := r.board(1, nil)
	ctx := t.Context()
	b.Tend(ctx)
	b.Wait()
	lines := func() []BoardLine {
		t.Helper()
		v, err := b.View()
		must(t, err)
		return v.Lines
	}
	if l := lines(); l[1].Failed != "" || l[2].Failed != "" {
		t.Fatalf("the board at work: %+v", l)
	}

	// The stop list, as the custodian reads it now.
	c.stop = revocation.List{Serial: 2, StopAll: true, Reason: "incident review"}
	if l := lines(); l[1].Failed != FilterStop || !strings.Contains(l[1].Why, "the operator's stop list: ") || !strings.Contains(l[1].Why, "incident review") || l[2].Failed != FilterStop {
		t.Errorf("the board under a stop of everything: %+v", l)
	}
	c.stop = revocation.List{Serial: 3}

	// A custodian whose copy of the primary's outbox holds nothing has no
	// record to hold a server's copy to. (A server answers one asker no
	// more often than once a second: the drill lets one pass.)
	empty := t.TempDir()
	bare := r.board(1, nil, func(cfg *BoardConfig) { cfg.Fleet = func(uint32, uint64) string { return empty } })
	r.pass(time.Second)
	bare.Tend(ctx)
	bare.Wait()
	v, err := bare.View()
	must(t, err)
	if l := v.Lines[1]; l.Failed != FilterCopy || !strings.Contains(l.Why, "this custodian holds no record of a generation") {
		t.Errorf("a board over an empty copy of the outbox: %+v", l)
	}

	// A compromise report of the primary's sentinel, declined: the server
	// is named by it, and is still the primary.
	_, sentinelOne := r.pol.Fleet.Servers[0].SentinelKey()
	turn, now := uint64(0), r.clock.Now().UTC()
	r.emit(c, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionDeclined, Reason: "no server of the fleet for the move of turn 0 to go to",
		PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(), Sentinel: sentinelOne, Trigger: TriggerCompromise, TriggerAt: now, DecidedAt: now, Turn: &turn})
	if l := lines(); l[0].Failed != FilterPrimary {
		t.Errorf("the primary whose sentinel reported: %+v", l[0])
	}

	// The move of turn 0 is done, to server 2: the board is of turn 1, its
	// primary is server 2, and server 1 — whose sentinel reported — is
	// named so whatever it says. This custodian's copy of the new primary's
	// outbox holds no generation yet.
	r.decided(c, "d-1", 0, 2)
	r.restoredThere(c, "d-1", gen0)
	first := gen0
	first.Generation++
	r.continued(c, "d-1", 0, 2, gen0, first)
	v, err = b.View()
	must(t, err)
	if v.Turn != 1 || v.Primary != 2 || v.Lines[0].Failed != FilterCompromised || v.Lines[1].Failed != FilterPrimary ||
		v.Lines[2].Failed != FilterCopy || !strings.Contains(v.Lines[2].Why, "this custodian holds no record of a generation") {
		t.Errorf("the board after the move of turn 0: %+v", v)
	}

	// Another custodian decided the same move on a heartbeat that stopped:
	// on its board server 1 is a server like another.
	other := r.custodians[1]
	r.emit(other, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(),
		Sentinel: sentinelOne, Trigger: TriggerHeartbeatTimeout, DecisionID: "d-2", TriggerAt: now, DecidedAt: now, Turn: &turn, Server: 2})
	r.restoredThere(other, "d-2", gen0)
	r.continued(other, "d-2", 0, 2, gen0, first)
	// What a sentinel reported under another policy — the serial before, or
	// another policy of this serial — is no report under this one.
	_, sentinelThree := r.pol.Fleet.Servers[2].SentinelKey()
	r.emit(other, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionDeclined, Reason: "under the policy before",
		PolicySerial: r.pol.Serial - 1, PolicySHA256: r.pol.Digest(), Sentinel: sentinelThree, Trigger: TriggerCompromise, TriggerAt: now, DecidedAt: now})
	r.emit(other, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionDeclined, Reason: "under another policy of the serial",
		PolicySerial: r.pol.Serial, PolicySHA256: []byte("another policy of the serial"), Sentinel: sentinelThree, Trigger: TriggerCompromise, TriggerAt: now, DecidedAt: now, Turn: &turn})
	var logged lockedBuffer
	second := r.board(2, nil, func(cfg *BoardConfig) { cfg.Logger = slog.New(slog.NewTextHandler(&logged, nil)) })
	second.Tend(ctx)
	second.Wait()
	v, err = second.View()
	must(t, err)
	if v.Turn != 1 || v.Primary != 2 || v.Lines[0].Failed != FilterCopy || v.Lines[1].Failed != FilterPrimary || v.Lines[2].Failed != FilterCopy {
		t.Errorf("the board of a custodian that moved on a heartbeat that stopped: %+v", v)
	}
	// Then server 1's sentinel reports a compromise, the genome gone from
	// it: the custodian's copy of turn 0's chain holds the report, and its
	// board names server 1 so, whatever the move was made on.
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of fleet server 1 ended %+v", res)
	}
	v, err = second.View()
	must(t, err)
	if v.Lines[0].Failed != FilterCompromised || v.Lines[1].Failed != FilterPrimary {
		t.Errorf("the board once fleet server 1's sentinel reported after the move: %+v", v.Lines)
	}
	// A report that is there and does not read is not "none": server 1 is
	// named by it still, the board says why, and so does the log, once.
	report := filepath.Join(r.outboxOf(1, 0), sentinel.CompromiseFile)
	must(t, os.Rename(report, report+".aside"))
	must(t, os.Mkdir(report, 0o700))
	for range 2 {
		v, err = second.View()
		must(t, err)
		if l := v.Lines[0]; l.Failed != FilterCompromised || l.Why != "this custodian cannot tell whether its sentinel reported a compromise in turn 0: sentinel: "+sentinel.CompromiseFile+" is not a regular file" {
			t.Errorf("the board over a report that does not read: %+v", l)
		}
	}
	const cannot = "level=ERROR msg=\"a compromise report is there that this custodian cannot tell of: it chooses that server for no move\" server=1 reason=\"this custodian cannot tell"
	if said := logged.String(); strings.Count(said, cannot) != 1 || strings.Contains(said, "can tell of the compromise report again") {
		t.Errorf("the log of a report that does not read: %s", said)
	}
	must(t, os.Remove(report))
	must(t, os.Rename(report+".aside", report))
	// One that reads, and the maker of the sentinel's chip does not answer: a
	// line of the board has room for how that begins and ends, the log for all.
	knows := second.sentinels[1]
	second.sentinels[1] = unreachable{}
	v, err = second.View()
	must(t, err)
	if l := v.Lines[0]; l.Failed != FilterCompromised || len(l.Why) > sentinel.MaxWordFaultReason || !strings.HasPrefix(l.Why, "this custodian cannot tell whether its sentinel reported a compromise in turn 0: ") || !strings.HasSuffix(l.Why, "no route to AMD KDS") {
		t.Errorf("the board while the maker of the sentinel's chip does not answer: %+v", l)
	}
	if said := logged.String(); strings.Count(said, cannot) != 2 || !strings.Contains(said, "a service the verifier needs could not be reached: no route to AMD KDS") {
		t.Errorf("the log while the maker of the sentinel's chip does not answer: %s", said)
	}
	second.sentinels[1] = knows
	for range 2 {
		v, err = second.View()
		must(t, err)
		if l := v.Lines[0]; l.Failed != FilterCompromised || l.Why != "its sentinel reported a compromise" {
			t.Errorf("the board over a report that reads again: %+v", l)
		}
	}
	if said := logged.String(); strings.Count(said, cannot) != 2 || strings.Count(said, "level=INFO msg=\"this custodian can tell of the compromise report again\" server=1") != 1 {
		t.Errorf("the log of a report that reads again: %s", said)
	}

	// A server may be the primary of more than one turn, under one
	// sentinel key. What its sentinel sealed in another turn is no part of
	// this one: a third custodian's log has the ring come back to server 1
	// in turn 2, and what it holds as server 1's outbox is the chain of
	// turn 0.
	third := r.custodians[2]
	again := first
	again.Generation++
	r.decided(third, "d-3", 0, 2)
	r.restoredThere(third, "d-3", gen0)
	r.continued(third, "d-3", 0, 2, gen0, first)
	r.decided(third, "d-4", 1, 1)
	r.restoredThere(third, "d-4", first)
	r.continued(third, "d-4", 1, 1, first, again)
	back := r.board(3, nil, func(cfg *BoardConfig) { cfg.Fleet = func(uint32, uint64) string { return r.outboxOf(1, 0) } })
	back.Tend(ctx)
	back.Wait()
	v, err = back.View()
	must(t, err)
	if v.Turn != 2 || v.Primary != 1 || v.Lines[0].Failed != FilterPrimary || v.Lines[1].Failed != FilterCopy ||
		!strings.Contains(v.Lines[1].Why, "this custodian holds no record of a generation") {
		t.Errorf("a board of turn 2 over the chain its primary sealed in turn 0: %+v", v)
	}

	// The operator signs the next policy of the ring, for a reason of their
	// own: it takes the ring up in turn 1, on server 2, and names server 1 as
	// the policy before did. That signature says nothing of what server 1's
	// sentinel reported, and on the board of a custodian started under it
	// server 1 is named so still: on the first's by its log, on which it
	// decided on the report; on the second's by its own copy of the chain of
	// turn 0, which its log shows it held a share of.
	r.emit(other, audit_event.KindKeyShareHeld, shareHeldPayload{PolicySerial: r.pol.Serial, Sentinel: sentinelOne, Turn: &turn, Index: 2,
		Generation: gen0.Generation, KeyID: ids.KeyID(gen0.KeyID)})
	underTheNext := func(i int) BoardView {
		t.Helper()
		v, err := r.board(i, nil).View()
		must(t, err)
		if v.Turn != 1 || v.Primary != 2 || v.Lines[1].Failed != FilterPrimary {
			t.Errorf("the board of custodian %d under policy serial %d: %+v", i, r.pol.Serial, v)
		}
		return v
	}
	r.signsNext(1, 2, nil)
	for i := 1; i <= 2; i++ {
		if v := underTheNext(i); v.Lines[0].Failed != FilterCompromised {
			t.Errorf("custodian %d under the policy after the one server 1's sentinel reported under: %+v", i, v.Lines[0])
		}
	}
	// Named with a new sentinel key, server 1 is a server like another.
	_, anew := operatorKey(t)
	r.signsNext(1, 2, func(p *Policy) { p.Fleet.Servers[0].Sentinel.PublicKey = anew.Public().Bytes })
	for i := 1; i <= 2; i++ {
		if v := underTheNext(i); v.Lines[0].Failed != FilterStatement {
			t.Errorf("custodian %d under a policy that names server 1 with a new sentinel key: %+v", i, v.Lines[0])
		}
	}
}

// A board is not counted from what its custodian cannot read: a log that
// does not hold together, and a copy of the primary's outbox that holds
// the sentinel's word and cannot be gone through.
func TestBoard_WhatItsCustodianCannotRead(t *testing.T) {
	r := newRing(t)
	_, _, _, gen0 := r.atWork()

	// A copy of the outbox whose files open by their names, and which
	// cannot be listed. (Nothing is closed to the superuser.)
	if os.Geteuid() != 0 {
		closed := t.TempDir()
		copyOutbox(t, r.outboxOf(1, 0), closed)
		must(t, os.Chmod(closed, 0o300))
		t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
		b := r.board(1, nil, func(cfg *BoardConfig) { cfg.Fleet = func(uint32, uint64) string { return closed } })
		if v, err := b.View(); err == nil || !strings.Contains(err.Error(), "this custodian's copy of the outbox of fleet server 1, the primary of turn 0: ") || len(v.Lines) != 0 {
			t.Errorf("a board over a copy of the outbox that cannot be listed: %+v, %v", v, err)
		}
	}

	// A log with the move of a turn it has not reached.
	c := r.custodians[2]
	first := gen0
	first.Generation++
	r.continued(c, "d-9", 5, 2, gen0, first)
	if v, err := r.board(3, nil).View(); err == nil || !strings.Contains(err.Error(), "it is turn 0 that is to be moved") || len(v.Lines) != 0 {
		t.Errorf("a board over a log that does not hold together: %+v, %v", v, err)
	}

	// A log that shows its host under the operator's next policy: the
	// board of the policy before is not counted from it.
	left := r.custodians[1]
	r.emit(left, audit_event.KindPolicyInForce, map[string]any{"policy_serial": r.pol.Serial + 1})
	if v, err := r.board(2, nil).View(); err == nil || !strings.Contains(err.Error(), "rollback refused") || len(v.Lines) != 0 {
		t.Errorf("a board under a policy its custodian has left: %+v, %v", v, err)
	}

	// A log that cannot be read at all: no turn is read from it — an
	// empty log would be turn 0 —, and the board counts nothing by it,
	// ranks nothing and chooses nothing.
	unread := errors.New("the log's store cannot be read")
	b := r.board(1, nil, func(cfg *BoardConfig) {
		cfg.Events = func() ([]audit_event.AuditEvent, error) { return nil, unread }
	})
	if v, err := b.View(); !errors.Is(err, unread) || !strings.Contains(err.Error(), "which its board is counted by") || len(v.Lines) != 0 {
		t.Errorf("a board over a log that cannot be read: %+v, %v", v, err)
	}
	if held, err := b.HeldWhole(); !errors.Is(err, unread) || held.Whole != nil {
		t.Errorf("what a board over a log that cannot be read holds whole: %+v, %v", held, err)
	}
	if order, err := b.Order(); !errors.Is(err, unread) || len(order.Ranked) != 0 {
		t.Errorf("a board over a log that cannot be read ranks %+v, %v", order.Ranked, err)
	}
	if chosen, err := b.Choose(context.Background()); !errors.Is(err, unread) || chosen.Server != 0 {
		t.Errorf("a board over a log that cannot be read chooses %+v, %v", chosen, err)
	}
}

// What keeps no board: a policy with no fleet, one that cannot ask, one
// that brings nothing of its own to count by, a fleet server, and a
// custodian the policy does not name.
func TestNewBoard_Refusals(t *testing.T) {
	r := newRing(t)
	q := newQuorum(t)
	good := func() BoardConfig {
		return BoardConfig{Ask: r.asksAs(1), Fleet: func(uint32, uint64) string { return "" },
			Events: logOf(r.custodians[0]), Stop: func() (revocation.List, error) { return revocation.List{}, nil }, Unserved: func(string, error) {}}
	}
	if _, err := NewBoard(good()); err != nil {
		t.Fatalf("a board as it is kept: %v", err)
	}
	for name, tc := range map[string]struct {
		edit func(*BoardConfig)
		want string
	}{
		"a policy with no fleet":                 {func(c *BoardConfig) { c.Ask.Policy = q.pol }, "names no fleet: there is no board to keep"},
		"no key to sign under":                   {func(c *BoardConfig) { c.Ask.Sign = nil }, "is kept by one that asks the fleet's servers"},
		"no way to the servers":                  {func(c *BoardConfig) { c.Ask.Via = nil }, "is kept by one that asks the fleet's servers"},
		"nothing to verify with":                 {func(c *BoardConfig) { c.Ask.Anchors = nil }, "is kept by one that asks the fleet's servers"},
		"no clock":                               {func(c *BoardConfig) { c.Ask.Clock = nil }, "is kept by one that asks the fleet's servers"},
		"no copies of the outboxes":              {func(c *BoardConfig) { c.Fleet = nil }, "is counted by what its custodian holds itself"},
		"no log":                                 {func(c *BoardConfig) { c.Events = nil }, "is counted by what its custodian holds itself"},
		"no stop list":                           {func(c *BoardConfig) { c.Stop = nil }, "is counted by what its custodian holds itself"},
		"nobody to tell of its faults":           {func(c *BoardConfig) { c.Unserved = nil }, "needs somebody to tell why it was not given"},
		"a pace below nothing":                   {func(c *BoardConfig) { c.Every = -time.Second }, "is not negative"},
		"a fleet server":                         {func(c *BoardConfig) { c.Ask = r.serverAsks(2) }, "is kept by a custodian of policy serial"},
		"a custodian of another place":           {func(c *BoardConfig) { c.Ask.Asker.Index = 2 }, "is kept by a custodian of policy serial"},
		"a custodian of another key":             {func(c *BoardConfig) { c.Ask.Asker.Custodian = "someone-else" }, "is kept by a custodian of policy serial"},
		"one that names nobody":                  {func(c *BoardConfig) { c.Ask.Asker = sentinel.Asker{} }, "is kept by a custodian of policy serial"},
		"nothing to verify a server's kind with": {func(c *BoardConfig) { c.Ask.Anchors = func(tee.Provider) *tee.VerifierSpec { return nil } }, "nothing was given to verify a simulated report with"},
	} {
		cfg := good()
		tc.edit(&cfg)
		if b, err := NewBoard(cfg); err == nil || b != nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
	// The pace a board asks at when it is given none: a third of what the
	// rule lets a statement be old.
	b, err := NewBoard(good())
	must(t, err)
	if b.every != 20*time.Second {
		t.Errorf("the pace of a board under the rule's defaults: %s", b.every)
	}
	paced := good()
	paced.Every = 7 * time.Second
	if b, err = NewBoard(paced); err != nil || b.every != 7*time.Second {
		t.Errorf("the pace a board is given: %v, %v", b, err)
	}
}

// A custodian that released nothing and followed the others knows what the
// genome moved away from by their words (ADR 0044, decision 6): one word
// that names a compromise report is enough for its board to name the
// server whose sentinel reported — in this ring, and in no other; a
// heartbeat that stopped names no server so.
func TestBoard_ACompromiseTheWordsFollowedName(t *testing.T) {
	r := newRing(t)
	p := r.pol
	_, one := p.Fleet.Servers[0].SentinelKey()
	_, three := p.Fleet.Servers[2].SentinelKey()
	turn := uint64(0)
	alarm := func(kind TriggerKind, sid string) *sentinel.MoveCause {
		return &sentinel.MoveCause{Trigger: string(kind), Sentinel: sid, EvidenceSHA256: strings.Repeat("c1", 32)}
	}
	followed := func(serial uint64, digest []byte, by ...*sentinel.MoveCause) []audit_event.AuditEvent {
		c := continuedPayload{PolicySerial: serial, PolicySHA256: digest, Turn: &turn, Server: 2}
		for i, cause := range by {
			c.FollowedBy = append(c.FollowedBy, FollowedWord{Index: uint32(i + 1), Custodian: fmt.Sprintf("custodian-%d", i+1), WordSHA256: []byte{byte(i)}, Cause: cause})
		}
		return []audit_event.AuditEvent{eventOf(t, 1, audit_event.KindChainContinued, c)}
	}
	for name, tc := range map[string]struct {
		log  []audit_event.AuditEvent
		want map[uint32]bool
	}{
		"no word names an alarm":                         {followed(p.Serial, p.Digest(), nil, nil), map[uint32]bool{}},
		"the words name a heartbeat that stopped":        {followed(p.Serial, p.Digest(), alarm(TriggerHeartbeatTimeout, one), alarm(TriggerHeartbeatTimeout, one)), map[uint32]bool{}},
		"one word of two names a compromise":             {followed(p.Serial, p.Digest(), alarm(TriggerHeartbeatTimeout, one), alarm(TriggerCompromise, one)), map[uint32]bool{1: true}},
		"the first word names it, and the second none":   {followed(p.Serial, p.Digest(), alarm(TriggerCompromise, one), nil), map[uint32]bool{1: true}},
		"the words name the compromise of two sentinels": {followed(p.Serial, p.Digest(), alarm(TriggerCompromise, one), alarm(TriggerCompromise, three)), map[uint32]bool{1: true, 3: true}},
		"a compromise of a sentinel the fleet has not":   {followed(p.Serial, p.Digest(), alarm(TriggerCompromise, "sentinel-"+strings.Repeat("0", 16))), map[uint32]bool{}},
		"under the policy before":                        {followed(p.Serial-1, p.Digest(), alarm(TriggerCompromise, one)), map[uint32]bool{}},
		"under another policy of the serial":             {followed(p.Serial, []byte("another policy of the serial"), alarm(TriggerCompromise, one)), map[uint32]bool{}},
	} {
		if got := compromiseReported(p, tc.log); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: the servers whose sentinels reported a compromise are %v, want %v", name, got, tc.want)
		}
	}

	// Under the operator's next policy of the ring, and the one after it, the
	// report counts on, whether the custodian followed or decided itself; not
	// for a server that is named with a new sentinel key.
	next := goingOn(p, 1, 2)
	after, rekeyed := goingOn(next, 3, 2), goingOn(p, 1, 2)
	_, anew := operatorKey(t)
	rekeyed.Fleet.Servers[0].Sentinel.PublicKey = anew.Public().Bytes
	begins := p
	begins.Serial++
	decided := func(under Policy, decision string, in *uint64) []audit_event.AuditEvent {
		return []audit_event.AuditEvent{eventOf(t, 1, audit_event.KindFailoverDecided,
			decidedPayload{Decision: decision, PolicySerial: under.Serial, PolicySHA256: under.Digest(), Sentinel: one, Trigger: TriggerCompromise, Turn: in})}
	}
	words := followed(p.Serial, p.Digest(), alarm(TriggerCompromise, one))
	for name, tc := range map[string]struct {
		under Policy
		log   []audit_event.AuditEvent
		want  map[uint32]bool
	}{
		"followed under the policy before":                     {next, words, map[uint32]bool{1: true}},
		"followed under the one the ring began under":          {after, words, map[uint32]bool{1: true}},
		"followed under one between":                           {after, followed(next.Serial, next.Digest(), alarm(TriggerCompromise, one)), map[uint32]bool{1: true}},
		"decided under the policy before":                      {next, decided(p, DecisionFailover, &turn), map[uint32]bool{1: true}},
		"declined under the policy before":                     {next, decided(p, DecisionDeclined, &turn), map[uint32]bool{1: true}},
		"decided under it, of no turn":                         {next, decided(p, DecisionFailover, nil), map[uint32]bool{}},
		"the server named with a new sentinel key":             {rekeyed, words, map[uint32]bool{}},
		"under another policy of the serial the ring began in": {next, followed(p.Serial, []byte("another policy of the serial"), alarm(TriggerCompromise, one)), map[uint32]bool{}},
		"under the policy before one that begins a ring":       {begins, words, map[uint32]bool{}},
	} {
		if got := compromiseReported(tc.under, tc.log); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: the servers whose sentinels reported a compromise are %v, want %v", name, got, tc.want)
		}
	}

	// The alarm the words followed name, as the move is read with it: a
	// compromise, if any word names one; otherwise the first named.
	timeout, compromise := alarm(TriggerHeartbeatTimeout, one), alarm(TriggerCompromise, one)
	for name, tc := range map[string]struct {
		by   []*sentinel.MoveCause
		want *sentinel.MoveCause
	}{
		"no word":                             {nil, nil},
		"no word names one":                   {[]*sentinel.MoveCause{nil, nil}, nil},
		"the second names one":                {[]*sentinel.MoveCause{nil, timeout}, timeout},
		"a compromise after a heartbeat":      {[]*sentinel.MoveCause{timeout, compromise}, compromise},
		"a heartbeat after a compromise":      {[]*sentinel.MoveCause{compromise, timeout}, compromise},
		"two heartbeats of different records": {[]*sentinel.MoveCause{timeout, alarm(TriggerHeartbeatTimeout, three)}, timeout},
	} {
		var by []FollowedWord
		for i, cause := range tc.by {
			by = append(by, FollowedWord{Index: uint32(i + 1), Cause: cause})
		}
		if got := causeNamed(by); got != tc.want {
			t.Errorf("%s: the alarm named is %+v, want %+v", name, got, tc.want)
		}
	}
}

// A compromise report a custodian's copy of a chain of the ring holds
// counts when it is the sentinel's: under its key, armed as the policy
// counts arming, reported on by the chip and the measurement the policy
// pins for that sentinel, naming that turn of the ring — of each turn the
// ring was in, by its primary, and of the turn it is in.
func TestBoard_ACompromiseItsCopiesHold(t *testing.T) {
	r := newRing(t)
	_, canary, results, _ := r.atWork()
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of fleet server 1 ended %+v", res)
	}
	real, err := os.ReadFile(filepath.Join(r.outboxOf(1, 0), sentinel.CompromiseFile))
	must(t, err)
	report, err := sentinel.ParseCompromise(real, r.servers[0].key.Public())
	must(t, err)
	remade := func(change func(*sentinel.Compromise), key *crypto.SigningKey, chip *tee.Simulated) []byte {
		c := report
		ring := *c.Ring
		c.Ring = &ring
		change(&c)
		c.Signature, c.Attestation, c.Alg, c.Sentinel = nil, nil, "", sentinel.KeyID(key.Public())
		c, err := sentinel.AttestCompromise(c, chip, tee.ProviderSimulated)
		must(t, err)
		c, err = sentinel.SignCompromise(c, key)
		must(t, err)
		out, err := json.Marshal(c)
		must(t, err)
		return out
	}
	board := func(p Policy) *Board {
		b := &Board{p: p, pins: map[uint32]SentinelPin{}, sentinels: map[uint32]tee.Verifier{}}
		for _, s := range p.Fleet.Servers {
			b.pins[s.Index], _ = p.sentinelOf(s.Index)
			_, b.sentinels[s.Index], err = p.FleetVerifiers(s.Index, simulatedAnchor)
			must(t, err)
		}
		return b
	}
	dirs := map[string]string{}
	place := func(server uint32, turn uint64, raw []byte) {
		dir := t.TempDir()
		must(t, os.WriteFile(filepath.Join(dir, sentinel.CompromiseFile), raw, 0o600))
		dirs[fmt.Sprintf("%d/%d", server, turn)] = dir
	}
	var untold map[uint32]string // by the last call of reported
	reported := func(b *Board, ring Ring, before ...turnBefore) map[uint32]bool {
		b.cfg.Fleet = func(server uint32, turn uint64) string { return dirs[fmt.Sprintf("%d/%d", server, turn)] }
		out := map[uint32]bool{}
		untold = b.reportedIn(ring, before, out)
		return out
	}
	moved := Ring{Turn: 1, Primary: 2, Moves: []Move{{Turn: 0, From: 1, To: 2}}}

	// The sentinel's report, in the copy of turn 0's chain: counted, from
	// the turn the ring was in; and in the turn it is in.
	place(1, 0, real)
	if got := reported(board(r.pol), moved); !reflect.DeepEqual(got, map[uint32]bool{1: true}) {
		t.Errorf("the sentinel's report of turn 0, the ring in turn 1: %v", got)
	}
	if got := reported(board(r.pol), Ring{Turn: 0, Primary: 1}); !reflect.DeepEqual(got, map[uint32]bool{1: true}) {
		t.Errorf("the sentinel's report of the turn the ring is in: %v", got)
	}
	// What is not the sentinel's report of that turn under this policy.
	for name, raw := range map[string][]byte{
		"of another turn":                     remade(func(c *sentinel.Compromise) { c.Ring.Turn = 1 }, r.servers[0].key, r.servers[0].watch),
		"under another policy":                remade(func(c *sentinel.Compromise) { c.Ring.PolicySHA256 = strings.Repeat("0", 64) }, r.servers[0].key, r.servers[0].watch),
		"reported on by another chip":         remade(func(*sentinel.Compromise) {}, r.servers[0].key, r.servers[2].watch),
		"reported on by its server's machine": remade(func(*sentinel.Compromise) {}, r.servers[0].key, r.servers[0].chip),
		"under another sentinel's key":        remade(func(*sentinel.Compromise) {}, r.servers[2].key, r.servers[2].watch),
	} {
		place(1, 0, raw)
		if got := reported(board(r.pol), moved); len(got) != 0 || len(untold) != 0 {
			t.Errorf("a report %s: %v; not known: %v", name, got, untold)
		}
	}
	// What is not known is told, and is no "none": the maker of the sentinel's
	// chip does not answer, or a file is there that does not read.
	place(1, 0, real)
	silent := board(r.pol)
	silent.sentinels[1] = unreachable{}
	if got := reported(silent, moved); len(got) != 0 || len(untold) != 1 || !strings.HasPrefix(untold[1], "this custodian cannot tell whether its sentinel reported a compromise in turn 0: ") || !strings.HasSuffix(untold[1], "no route to AMD KDS") {
		t.Errorf("a report whose chip's maker does not answer: %v; not known: %v", got, untold)
	}
	inTheWay := t.TempDir()
	must(t, os.Mkdir(filepath.Join(inTheWay, sentinel.CompromiseFile), 0o700))
	dirs["1/0"] = inTheWay
	if got := reported(board(r.pol), moved); len(got) != 0 || !reflect.DeepEqual(untold, map[uint32]string{1: "this custodian cannot tell whether its sentinel reported a compromise in turn 0: sentinel: " + sentinel.CompromiseFile + " is not a regular file"}) {
		t.Errorf("a report that does not read: %v; not known: %v", got, untold)
	}
	// A report of the same server that reads, of another turn, is one,
	// whichever of the two is come to first: of the server it is known then.
	back := Ring{Turn: 2, Primary: 1, Moves: []Move{{Turn: 0, From: 1, To: 2}, {Turn: 1, From: 2, To: 1}}}
	place(1, 2, remade(func(c *sentinel.Compromise) { c.Ring.Turn = 2 }, r.servers[0].key, r.servers[0].watch))
	if got := reported(board(r.pol), back); !reflect.DeepEqual(got, map[uint32]bool{1: true}) || len(untold) != 0 {
		t.Errorf("a report that reads before one that does not: %v; not known: %v", got, untold)
	}
	place(1, 0, real)
	dirs["1/2"] = inTheWay
	if got := reported(board(r.pol), back); !reflect.DeepEqual(got, map[uint32]bool{1: true}) || len(untold) != 0 {
		t.Errorf("a report that reads after one that does not: %v; not known: %v", got, untold)
	}
	delete(dirs, "1/2")
	// A report whose chip's report verifies and attests a measurement the
	// policy does not pin for the sentinel — the server's machine —: not
	// counted. (A chip that pins the measurement itself never says one.)
	place(1, 0, real)
	for m, want := range map[string]bool{hex.EncodeToString(r.servers[0].chip.Measurement()): false, hex.EncodeToString(r.servers[0].watch.Measurement()): true} {
		b := board(r.pol)
		measurement, err := hex.DecodeString(m)
		must(t, err)
		b.sentinels[1] = saysMeasurement(measurement)
		if got := reported(b, moved)[1]; got != want {
			t.Errorf("a report whose chip says %s…: counted %v, want %v", m[:8], got, want)
		}
	}
	// None, or nothing that reads as a report.
	delete(dirs, "1/0")
	if got := reported(board(r.pol), moved); len(got) != 0 || len(untold) != 0 {
		t.Errorf("no report in the copy: %v; not known: %v", got, untold)
	}
	place(1, 0, []byte("a compromise, it says"))
	if got := reported(board(r.pol), moved); len(got) != 0 || len(untold) != 0 {
		t.Errorf("what is no report: %v; not known: %v", got, untold)
	}
	// Under a policy that names the arming the sentinel goes by, a report
	// that names none counts for nothing — as the watch of the turn reads
	// it.
	armed := r.pol
	armed.Fleet = &Fleet{Servers: append([]FleetServer(nil), r.pol.Fleet.Servers...), Primary: r.pol.Fleet.Primary, Rule: r.pol.Fleet.Rule}
	armed.Fleet.Servers[0].Sentinel.Arming = strings.Repeat("a7", 32)
	underArmed := remade(func(c *sentinel.Compromise) { c.Ring.PolicySHA256 = hex.EncodeToString(armed.Digest()) }, r.servers[0].key, r.servers[0].watch)
	place(1, 0, underArmed)
	if got := reported(board(armed), moved); len(got) != 0 {
		t.Errorf("a report that names no arming, under a policy that names one: %v", got)
	}
	unarmed := armed
	unarmed.Fleet = &Fleet{Servers: append([]FleetServer(nil), armed.Fleet.Servers...), Primary: armed.Fleet.Primary, Rule: armed.Fleet.Rule}
	unarmed.Fleet.Servers[0].Sentinel.Arming = ""
	place(1, 0, remade(func(c *sentinel.Compromise) { c.Ring.PolicySHA256 = hex.EncodeToString(unarmed.Digest()) }, r.servers[0].key, r.servers[0].watch))
	if got := reported(board(unarmed), moved); !reflect.DeepEqual(got, map[uint32]bool{1: true}) {
		t.Errorf("the same report under the policy that names no arming: %v", got)
	}

	// Under the operator's next policy of the ring: a report of a turn before
	// it, as the custodian's log has that turn's chain, and one of the turn it
	// takes the ring up in. One made under the policy before counts whatever
	// arming, image or chip the policy names for the server since; one made
	// under it, on those it names.
	next := goingOn(r.pol, 1, 2)
	inTurnZero := goingOn(r.pol, 0, 1)
	rearmed := goingOn(r.pol, 0, 1)
	rearmed.Fleet.Servers[0].Sentinel.Arming = strings.Repeat("a7", 32)
	image := goingOn(r.pol, 1, 2)
	image.Fleet.Servers[0].Sentinel.Measurements = []string{strings.Repeat("3c", len(r.servers[0].watch.Measurement()))}
	chip := goingOn(r.pol, 1, 2)
	chip.Fleet.Servers[0].Sentinel.AttestorPublicKey = r.pol.Fleet.Servers[2].Sentinel.AttestorPublicKey
	inTurnZeroChip := goingOn(r.pol, 0, 1)
	inTurnZeroChip.Fleet.Servers[0].Sentinel.AttestorPublicKey = r.pol.Fleet.Servers[2].Sentinel.AttestorPublicKey
	saidUnder := func(p Policy) []byte {
		return remade(func(c *sentinel.Compromise) {
			c.Ring.PolicySerial, c.Ring.PolicySHA256 = p.Serial, hex.EncodeToString(p.Digest())
		}, r.servers[0].key, r.servers[0].watch)
	}
	for name, tc := range map[string]struct {
		under  Policy
		ring   Ring
		before []turnBefore
		report []byte
		want   map[uint32]bool
	}{
		"of a turn before the policy":                   {next, Ring{Turn: 1, Since: 1, Primary: 2}, []turnBefore{{0, 1}}, real, map[uint32]bool{1: true}},
		"of that turn, the server under a new image":    {image, Ring{Turn: 1, Since: 1, Primary: 2}, []turnBefore{{0, 1}}, real, map[uint32]bool{1: true}},
		"of that turn, the server on another chip":      {chip, Ring{Turn: 1, Since: 1, Primary: 2}, []turnBefore{{0, 1}}, real, map[uint32]bool{1: true}},
		"under the policy, not by the chip it pins":     {inTurnZeroChip, Ring{Primary: 1}, nil, saidUnder(inTurnZeroChip), map[uint32]bool{}},
		"of a turn the custodian's log has no chain of": {next, Ring{Turn: 1, Since: 1, Primary: 2}, nil, real, map[uint32]bool{}},
		"of the turn the policy takes the ring up in":   {inTurnZero, Ring{Primary: 1}, nil, real, map[uint32]bool{1: true}},
		"of that turn, on an arming before":             {rearmed, Ring{Primary: 1}, nil, real, map[uint32]bool{1: true}},
		"of that turn, under the policy, on another":    {rearmed, Ring{Primary: 1}, nil, saidUnder(rearmed), map[uint32]bool{}},
		"of that turn, under the policy itself":         {inTurnZero, Ring{Primary: 1}, nil, saidUnder(inTurnZero), map[uint32]bool{1: true}},
	} {
		place(1, 0, tc.report)
		if got := reported(board(tc.under), tc.ring, tc.before...); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("a report %s: %v, want %v", name, got, tc.want)
		}
	}
}

// The chains of the turns before its policy a board reads the reports of are
// those its custodian's log shows: of a turn it held a share of, of one the
// genome came to by a move, and of one a move it followed left, each whose
// sentinel is a server's of the fleet still, once. They are read from the log
// once.
func TestBoard_TheTurnsBeforeItsPolicy(t *testing.T) {
	first, servers := ringPolicy(t)
	leaves := func(l *ringLog, server uint32) *ringLog {
		var c continuedPayload
		last := &l.events[len(l.events)-1]
		must(l.t, json.Unmarshal(last.Payload, &c))
		for i := range c.FollowedBy {
			c.FollowedBy[i].Cause = &sentinel.MoveCause{Trigger: string(TriggerHeartbeatTimeout), Sentinel: servers[server-1].id(), EvidenceSHA256: strings.Repeat("c1", 32)}
		}
		raw, err := json.Marshal(c)
		must(l.t, err)
		last.Payload = raw
		return l
	}
	away := (&ringLog{t: t, servers: servers}).continued(first, "", 0, 2, 0)
	leaves(away, 1)
	there := (&ringLog{t: t, servers: servers}).inForce(first).held(first, turnOf(0), 1, 0).held(first, turnOf(0), 1, 1).moved(first, "d-0", 0, 2, 1).
		held(first, turnOf(1), 2, 2).moved(first, "d-1", 1, 3, 2).held(first, turnOf(2), 3, 3)
	second := goingOn(first, 2, 3)
	gone := goingOn(first, 2, 3)
	_, anew := operatorKey(t)
	gone.Fleet.Servers[0].Sentinel.PublicKey = anew.Public().Bytes
	moved := goingOn(first, 2, 1) // the servers in another order
	moved.Fleet.Servers[0].Sentinel, moved.Fleet.Servers[2].Sentinel = moved.Fleet.Servers[2].Sentinel, moved.Fleet.Servers[0].Sentinel
	for name, tc := range map[string]struct {
		under Policy
		log   *ringLog
		want  []turnBefore
	}{
		"of a custodian that was there":         {second, there, []turnBefore{{0, 1}, {1, 2}}},
		"of one that was away in the first":     {goingOn(first, 1, 2), away, []turnBefore{{0, 1}}},
		"of one the policy takes in":            {second, &ringLog{t: t, servers: servers}, []turnBefore{}},
		"with a server that is in it no more":   {gone, there, []turnBefore{{1, 2}}},
		"with the servers in another order":     {moved, there, []turnBefore{{0, 3}, {1, 2}}},
		"under the policy the ring began under": {first, there, []turnBefore{}},
	} {
		b := &Board{p: tc.under}
		got, err := b.turnsBefore(tc.log.events)
		must(t, err)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("the turns before its policy, on the log %s: %v, want %v", name, got, tc.want)
		}
		if again, err := b.turnsBefore(nil); err != nil || !reflect.DeepEqual(again, tc.want) {
			t.Errorf("the log %s, read once: %v, %v", name, again, err)
		}
	}
	b := &Board{p: second}
	if _, err := b.turnsBefore([]audit_event.AuditEvent{{EventID: "evt-1", Kind: audit_event.KindKeyShareHeld, Payload: []byte("{")}}); err == nil || !strings.Contains(err.Error(), "evt-1 does not decode") {
		t.Errorf("a log that does not decode: %v", err)
	}
	if b.before != nil {
		t.Errorf("the turns of a log that did not decode were kept: %v", b.before)
	}
}

// saysMeasurement is a verifier that takes any report for one of a chip
// that attests that measurement.
type saysMeasurement tee.Measurement

func (s saysMeasurement) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return tee.Measurement(s), nil
}
