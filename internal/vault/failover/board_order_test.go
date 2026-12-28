// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	hostmachine "github.com/vault-genome/vaultgenome-core/internal/shared/machine"
)

// gives carries a custodian's question for a board to the board of the
// custodian asked, within the drill; where the drill has a custodian lie,
// what it says in that custodian's place is given.
type gives struct {
	mu     sync.Mutex
	boards map[uint32]*Board
	lies   map[uint32]func(ctx context.Context, query []byte) ([]byte, error)
	asked  map[uint32]int
}

func (g *gives) Board(ctx context.Context, to Custodian, query []byte) ([]byte, error) {
	g.mu.Lock()
	g.asked[to.Index]++
	lie, b := g.lies[to.Index], g.boards[to.Index]
	g.mu.Unlock()
	switch {
	case lie != nil:
		return lie(ctx, query)
	case b == nil:
		return nil, errors.New("nobody answers there")
	}
	return b.Give(query)
}

// threeBoards is the ring at work, every server answering, and the board
// of each of the three custodians, which reach each other within the
// drill. Each has asked every server once.
func threeBoards(t *testing.T) (*ring, *gives, map[int]*Board) {
	t.Helper()
	d := boardsAtWork(t)
	return d.ring, d.gives, d.boards
}

// boardsDrill is the drill of threeBoards with what the ring's first turn
// stands on: the canary of the primary's sentinel, what that sentinel ends
// with, and the generation it sealed first.
type boardsDrill struct {
	*ring
	gives   *gives
	boards  map[int]*Board
	canary  string
	results <-chan sentinel.Result
	gen0    sentinel.SealRecord
}

func boardsAtWork(t *testing.T) *boardsDrill {
	t.Helper()
	return boardsOf(t, newRing(t))
}

// boardsOf is boardsAtWork on a ring the test made.
func boardsOf(t *testing.T, r *ring) *boardsDrill {
	t.Helper()
	d := &boardsDrill{ring: r, boards: map[int]*Board{}}
	_, d.canary, d.results, d.gen0 = d.atWork()
	d.machinesSaid()
	for s := uint32(1); s <= 3; s++ {
		d.receives(s, 0, 1)
	}
	d.gives = &gives{boards: map[uint32]*Board{}, lies: map[uint32]func(context.Context, []byte) ([]byte, error){}, asked: map[uint32]int{}}
	for i := 1; i <= 3; i++ {
		d.boards[i] = d.board(i, nil, func(cfg *BoardConfig) { cfg.Boards = d.gives })
		d.gives.boards[uint32(i)] = d.boards[i]
		asksServers(t, d.boards[i])
	}
	return d
}

// intruded has an intruder read the canary of the primary's sentinel: the
// sentinel reports the compromise and ends.
func (d *boardsDrill) intruded() {
	d.t.Helper()
	must(d.t, os.WriteFile(d.canary, []byte("read by an intruder"), 0o600))
	if res := <-d.results; res.Outcome != sentinel.OutcomeCompromised {
		d.t.Fatalf("the sentinel of fleet server 1 ended %+v", res)
	}
}

// asksServers has a board ask every server of the fleet, one after
// another.
func asksServers(t *testing.T, b *Board) {
	t.Helper()
	for s := uint32(1); s <= 3; s++ {
		must(t, b.Ask(t.Context(), s))
	}
}

// boardsCounted is the custodians whose boards count in an order.
func boardsCounted(o BoardOrder) []uint32 {
	var out []uint32
	for _, held := range o.Others {
		if held.Counted {
			out = append(out, held.Custodian)
		}
	}
	return out
}

// ranks is an order as the tests say it: each server with its rank and
// its scores, the custodian's own first.
func ranks(o BoardOrder) [][]int {
	var out [][]int
	for _, r := range o.Ranked {
		row := []int{int(r.Server), r.Rank}
		for _, s := range r.Scores {
			row = append(row, s.Score)
		}
		out = append(out, row)
	}
	return out
}

// A custodian ranks the fleet by the median of the scores on the boards
// it holds, its own among them: the boards of the other custodians of its
// policy, each given to its own question. One custodian that lies moves
// no median past what the others saw; of two boards the lower score
// counts; and a board that is old, of another turn, or given to another
// question counts for nothing.
func TestBoard_TheOrderIsTheMedianOfTheBoards(t *testing.T) {
	r, g, bs := threeBoards(t)
	ctx := t.Context()
	one := bs[1]
	says := func(custodian uint32, lie func(context.Context, []byte) ([]byte, error)) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if lie == nil {
			delete(g.lies, custodian)
			return
		}
		g.lies[custodian] = lie
	}
	down := func(context.Context, []byte) ([]byte, error) { return nil, errors.New("the line is down") }

	// Its own board alone: the server with the primary's processor, then
	// the other. Of the other custodians it holds nothing.
	o, err := one.Order()
	must(t, err)
	if len(boardsCounted(o)) != 0 || !reflect.DeepEqual(ranks(o), [][]int{{2, 100, 100}, {3, 80, 80}}) || o.View.Turn != 0 || o.View.Primary != 1 ||
		o.Ranked[0].Line.Server != 2 || o.Ranked[0].Line.Score != 100 || o.Ranked[0].Scores[0].Custodian != 1 {
		t.Fatalf("the order by a custodian's own board: counted %v, %v", boardsCounted(o), ranks(o))
	}
	if want := []HeldBoard{{Custodian: 2, Why: "no board of it was taken"}, {Custodian: 3, Why: "no board of it was taken"}}; !reflect.DeepEqual(o.Others, want) {
		t.Fatalf("the other custodians' boards before any is asked for: %+v", o.Others)
	}

	// With the boards of the two others, who saw the same.
	must(t, one.AskBoard(ctx, 2))
	must(t, one.AskBoard(ctx, 3))
	o, err = one.Order()
	must(t, err)
	if !reflect.DeepEqual(boardsCounted(o), []uint32{2, 3}) || !reflect.DeepEqual(ranks(o), [][]int{{2, 100, 100, 100, 100}, {3, 80, 80, 80, 80}}) ||
		o.Ranked[0].Scores[1].Custodian != 2 || o.Ranked[0].Scores[2].Custodian != 3 || o.Others[0].Why != "" || o.Others[0].AskedAt.IsZero() {
		t.Fatalf("the order by three boards that agree: %+v, %v", o.Others, ranks(o))
	}

	// A question that brings no board leaves the one taken before where it
	// was, and it counts while it is fresh.
	says(2, down)
	if err := one.AskBoard(ctx, 2); err == nil || !strings.Contains(err.Error(), "custodian 2 gave no board: the line is down") {
		t.Errorf("a question for a board that brought none: %v", err)
	}
	if o, err = one.Order(); err != nil || !reflect.DeepEqual(boardsCounted(o), []uint32{2, 3}) || o.Others[0].Why != "" {
		t.Errorf("the order after a question that brought no board: %+v, %v", o.Others, err)
	}
	says(2, nil)

	// The custodian's clock goes back: a board asked for after now counts
	// for nothing — and neither does a statement.
	r.pass(-3 * time.Second)
	if o, err = one.Order(); err != nil || len(boardsCounted(o)) != 0 || len(o.Ranked) != 0 || !strings.Contains(o.Others[1].Why, "after this custodian's clock") {
		t.Errorf("the order with the clock gone back: %+v, %v, %v", o.Others, ranks(o), err)
	}
	r.pass(3 * time.Second)

	// Custodian 3 lies: the best server passed no filter, it says, and the
	// other has every point. The medians are where the other two boards
	// have them, and the order is as it was.
	lie := func(edit func(*SignedBoard)) func(context.Context, []byte) ([]byte, error) {
		return func(_ context.Context, query []byte) ([]byte, error) {
			q, err := ParseBoardQuery(query, r.pol, r.pol.Custody.Custodians, 3)
			if err != nil {
				return nil, err
			}
			return r.boardOf(3, q, edit), nil
		}
	}
	says(3, lie(func(b *SignedBoard) {
		b.Turn, b.Lines = 0, []SignedLine{{Server: 1, Failed: FilterPrimary}, {Server: 2, Failed: FilterCopy}, {Server: 3, Score: 100}}
	}))
	must(t, one.AskBoard(ctx, 3))
	o, err = one.Order()
	must(t, err)
	if !reflect.DeepEqual(boardsCounted(o), []uint32{2, 3}) || !reflect.DeepEqual(ranks(o), [][]int{{2, 100, 100, 100, 0}, {3, 80, 80, 80, 100}}) ||
		o.Ranked[0].Scores[2].Failed != FilterCopy {
		t.Fatalf("the order with one board that lies: counted %v, %v", boardsCounted(o), ranks(o))
	}

	// A custodian that holds its own board and the liar's alone: of two
	// boards the lower score counts, so the liar can put a server down,
	// and none up.
	two := bs[2]
	must(t, two.AskBoard(ctx, 3))
	o, err = two.Order()
	must(t, err)
	if !reflect.DeepEqual(boardsCounted(o), []uint32{3}) || !reflect.DeepEqual(ranks(o), [][]int{{3, 80, 80, 100}, {2, 0, 100, 0}}) {
		t.Fatalf("the order by a custodian's own board and a liar's: counted %v, %v", boardsCounted(o), ranks(o))
	}

	// A board of another turn — of a custodian that is behind, or one that
	// lies of the ring — counts for nothing, and neither does one of
	// another primary.
	for name, tc := range map[string]struct {
		edit func(*SignedBoard)
		why  string
	}{
		"another turn": {func(b *SignedBoard) { b.Turn = 1 }, "its board is of turn 1 on fleet server 1; this custodian's log has the ring in turn 0 on fleet server 1"},
		"another primary": {func(b *SignedBoard) {
			b.Turn, b.Primary, b.Lines = 0, 2, []SignedLine{{Server: 1, Score: 100}, {Server: 2, Failed: FilterPrimary}, {Server: 3, Score: 100}}
		}, "its board is of turn 0 on fleet server 2; this custodian's log has the ring in turn 0 on fleet server 1"},
	} {
		says(3, lie(tc.edit))
		must(t, one.AskBoard(ctx, 3))
		o, err = one.Order()
		must(t, err)
		if !reflect.DeepEqual(boardsCounted(o), []uint32{2}) || !reflect.DeepEqual(ranks(o), [][]int{{2, 100, 100, 100}, {3, 80, 80, 80}}) || o.Others[1].Why != tc.why {
			t.Errorf("the order with a board of %s: %+v, %v", name, o.Others, ranks(o))
		}
	}

	// A board given to one question is no answer to the next: what carries
	// custodian 2's board gives the same one again, and it is not taken.
	var kept []byte
	says(2, func(_ context.Context, query []byte) ([]byte, error) {
		if kept != nil {
			return kept, nil
		}
		given, err := bs[2].Give(query)
		kept = given
		return given, err
	})
	r.pass(BoardGiveEvery)
	must(t, one.AskBoard(ctx, 2))
	if err := one.AskBoard(ctx, 2); err == nil || !strings.Contains(err.Error(), "answers another question") {
		t.Errorf("a board given again to the next question: %v", err)
	}
	says(2, nil)

	// A board grows old with its question: when the custodian's statements
	// are fresh again and the boards it holds are not, it ranks by its own
	// — and says of each board why it does not count: the one whose last
	// question brought none, with that.
	r.pass(r.pol.Fleet.Rule.Fresh() + time.Second)
	asksServers(t, one)
	o, err = one.Order()
	must(t, err)
	if len(boardsCounted(o)) != 0 || !reflect.DeepEqual(ranks(o), [][]int{{2, 100, 100}, {3, 80, 80}}) {
		t.Fatalf("the order by boards that are old: counted %v, %v", boardsCounted(o), ranks(o))
	}
	if two, three := o.Others[0].Why, o.Others[1].Why; !strings.HasPrefix(two, "its board was asked for 1m1") ||
		!strings.HasSuffix(two, "ago; at most 1m0s; its last question brought none: failover: the board answers another question than the one asked: it is not taken") ||
		!strings.HasPrefix(three, "its board is of turn ") {
		t.Errorf("why the boards held do not count: %q and %q", two, three)
	}
	// A question answered again clears what the one before came to.
	must(t, one.AskBoard(ctx, 2))
	r.pass(r.pol.Fleet.Rule.Fresh() + time.Second)
	asksServers(t, one)
	if o, err = one.Order(); err != nil || !strings.HasSuffix(o.Others[0].Why, "ago; at most 1m0s") {
		t.Errorf("a board grown old after a question that brought none before it: %+v, %v", o.Others, err)
	}
}

// The filters a custodian applies are its own: a server that does not
// pass them is in its order on no board's word. Of two servers of one
// rank the lower index goes first.
func TestBoard_TheOrderHoldsOnlyWhatPassesTheCustodiansOwnFilters(t *testing.T) {
	r, _, bs := threeBoards(t)
	ctx := t.Context()

	// A custodian that has no statement of server 3, beside two boards that
	// give it 80.
	c := r.custodians[0]
	alone := r.board(1, nil, func(cfg *BoardConfig) { cfg.Boards = bs[1].cfg.Boards })
	r.pass(time.Second)
	must(t, alone.Ask(ctx, 1))
	must(t, alone.Ask(ctx, 2))
	must(t, alone.AskBoard(ctx, 2))
	must(t, alone.AskBoard(ctx, 3))
	o, err := alone.Order()
	must(t, err)
	if !reflect.DeepEqual(boardsCounted(o), []uint32{2, 3}) || !reflect.DeepEqual(ranks(o), [][]int{{2, 100, 100, 100, 100}}) || o.View.Lines[2].Failed != FilterStatement {
		t.Fatalf("the order of a custodian with no statement of a server the others score: counted %v, %v", boardsCounted(o), ranks(o))
	}

	// Under a stop of everything nothing is in the order, whatever the
	// boards say.
	c.stop.StopAll, c.stop.Reason = true, "incident review"
	if o, err = alone.Order(); err != nil || len(o.Ranked) != 0 || !reflect.DeepEqual(boardsCounted(o), []uint32{2, 3}) {
		t.Errorf("the order under a stop of everything: %v, %v", ranks(o), err)
	}
	c.stop.StopAll = false

	// Server 3 comes to be of the primary's processor: two servers of one
	// rank, and the lower index first.
	said, _ := r.machines.Load(uint32(1))
	r.machines.Store(uint32(3), said.(hostmachine.Resources))
	r.pass(time.Second)
	asksServers(t, bs[2])
	o, err = bs[2].Order()
	must(t, err)
	if !reflect.DeepEqual(ranks(o), [][]int{{2, 100, 100}, {3, 100, 100}}) {
		t.Fatalf("the order of two servers of one rank: %v", ranks(o))
	}

	// What cannot be counted has no order.
	r.emit(r.custodians[2], audit_event.KindPolicyInForce, map[string]any{"policy_serial": r.pol.Serial + 1})
	if o, err := bs[3].Order(); err == nil || !strings.Contains(err.Error(), "rollback refused") || len(o.Ranked) != 0 {
		t.Errorf("the order of a custodian whose log shows a later policy: %+v, %v", o, err)
	}
}

// A custodian gives its board to the custodians of its policy, each to
// its own question and no more often than once a second, as it stands
// when it is asked; Tend asks the other custodians at the pace it asks
// the servers at.
func TestBoard_IsGivenToTheCustodiansOfItsPolicy(t *testing.T) {
	r, g, bs := threeBoards(t)
	ctx := t.Context()

	// Over the wire: custodian 2 answers at its address, custodian 1 asks.
	mux := http.NewServeMux()
	mux.HandleFunc(BoardPath, bs[2].ServeBoard)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	two := r.pol.Custody.Custodians[1]
	two.Endpoint = srv.URL
	q := r.asksFor(1, 2)
	raw, err := EncodeBoardQuery(q)
	must(t, err)
	given, err := HTTPCarrier{}.Board(ctx, two, raw)
	must(t, err)
	board, err := ParseBoard(given, r.pol, r.pol.Custody.Custodians, 2, q)
	must(t, err)
	v, err := bs[2].View()
	must(t, err)
	if board.Turn != 0 || board.Primary != 1 || len(board.Lines) != 3 || board.Lines[0].Failed != FilterPrimary ||
		board.Lines[1].Score != v.Lines[1].Score || board.Lines[1].Score != 100 || board.Lines[2].Score != 80 {
		t.Fatalf("the board custodian 2 gave: %+v; its own view: %+v", board, v.Lines)
	}

	// The same custodian again within the second is told to wait; another
	// custodian is answered at once; and after a second the first is too.
	if _, err := (HTTPCarrier{}).Board(ctx, two, raw); err == nil || !strings.Contains(err.Error(), "HTTP 429") || !strings.Contains(err.Error(), "no more often than once a second") {
		t.Errorf("a second question within the second: %v", err)
	}
	third, err := EncodeBoardQuery(r.asksFor(3, 2))
	must(t, err)
	if _, err := (HTTPCarrier{}).Board(ctx, two, third); err != nil {
		t.Errorf("another custodian's question within the second: %v", err)
	}
	r.pass(BoardGiveEvery)
	if _, err := (HTTPCarrier{}).Board(ctx, two, raw); err != nil {
		t.Errorf("the first custodian's question a second later: %v", err)
	}

	// What is not answered with a board.
	for name, tc := range map[string]struct {
		query []byte
		want  string
	}{
		"a question to another custodian":  {mustEncode(t, r.asksFor(1, 3)), "HTTP 403"},
		"a question of a fleet server":     {r.questionOf(1, 2, func(q *BoardQuery) { q.Asker.Server = 2 }), "HTTP 403"},
		"what is no question":              {[]byte("your board, please"), "HTTP 403"},
		"a question longer than its bound": {bytes.Repeat([]byte(" "), MaxBoardBytes+1), "HTTP 413"},
	} {
		if _, err := (HTTPCarrier{}).Board(ctx, two, tc.query); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %s", name, err, tc.want)
		}
	}
	resp, err := http.Get(srv.URL + BoardPath)
	must(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
		t.Errorf("a board that is got, not asked for: HTTP %d, Allow %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	// A custodian that cannot count its board says so, and gives none; whoever
	// keeps its log is told why. Of what is wrong with a question nobody is.
	var told []string
	bs[2].cfg.Unserved = func(what string, err error) { told = append(told, what+": "+err.Error()) }
	r.emit(r.custodians[1], audit_event.KindPolicyInForce, map[string]any{"policy_serial": r.pol.Serial + 1})
	r.pass(BoardGiveEvery)
	if _, err := (HTTPCarrier{}).Board(ctx, two, raw); err == nil || !strings.Contains(err.Error(), "HTTP 503") || !strings.Contains(err.Error(), "has no board to give now") || !strings.Contains(err.Error(), "rollback refused") {
		t.Errorf("a question to a custodian that cannot count its board: %v", err)
	}
	if len(told) != 1 || !strings.HasPrefix(told[0], "its board: failover: this custodian has no board to give now: ") || !strings.Contains(told[0], "rollback refused") {
		t.Errorf("whoever keeps the log of a custodian that cannot count its board is told %q", told)
	}
	for _, way := range [][]byte{raw, []byte("your board, please")} { // too soon, and no question
		if _, err := (HTTPCarrier{}).Board(ctx, two, way); err == nil || len(told) != 1 {
			t.Errorf("of what is wrong with a question (%v) it is told %q", err, told)
		}
	}

	// Tend asks the other custodians as it asks the servers: each at the
	// board's pace, none waiting on another.
	one := bs[1]
	r.pass(one.every)
	one.Tend(ctx)
	one.Wait()
	one.Tend(ctx)
	one.Wait()
	g.mu.Lock()
	asked := map[uint32]int{2: g.asked[2], 3: g.asked[3]}
	g.mu.Unlock()
	if asked[2] != 1 || asked[3] != 1 {
		t.Errorf("the other custodians were asked %v times in one round", asked)
	}
	if o, err := one.Order(); err != nil || !reflect.DeepEqual(boardsCounted(o), []uint32{3}) {
		t.Errorf("the order after a round, with one custodian that cannot count its board: %v, %v", boardsCounted(o), err)
	}
	r.pass(one.every)
	one.Tend(ctx)
	one.Wait()
	g.mu.Lock()
	asked = map[uint32]int{2: g.asked[2], 3: g.asked[3]}
	g.mu.Unlock()
	if asked[2] != 2 || asked[3] != 2 {
		t.Errorf("the other custodians were asked %v times in two rounds", asked)
	}

	// What a board asks no custodian for.
	for name, tc := range map[string]struct {
		b    *Board
		to   uint32
		want string
	}{
		"itself":                         {one, 1, "has no other custodian at place 1"},
		"a custodian the policy has not": {one, 9, "has no other custodian at place 9"},
		"anyone, with no way to them":    {r.board(1, nil), 2, "was given no way to the other custodians"},
	} {
		if err := tc.b.AskBoard(ctx, tc.to); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("a board asks %s: %v; want %q", name, err, tc.want)
		}
	}
}

// A custodian that is silent holds no other custodian's question back,
// and is not asked again while its question is out. What a question for a
// board could not be made with is said; and so is a board its custodian
// could not sign.
func TestBoard_ACustodianThatDoesNotAnswer(t *testing.T) {
	r, g, bs := threeBoards(t)
	ctx := t.Context()
	one := bs[1]
	release := make(chan struct{})
	g.mu.Lock()
	g.lies[2] = func(ctx context.Context, _ []byte) ([]byte, error) {
		select {
		case <-release:
			return nil, errors.New("too late")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	g.mu.Unlock()
	asked := func(custodian uint32) int {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.asked[custodian]
	}

	// A round: custodian 2 holds its answer, and custodian 3's board is
	// taken.
	r.pass(one.every)
	one.Tend(ctx)
	r.until("custodian 3's board to be taken", func() bool {
		o, err := one.Order()
		return err == nil && reflect.DeepEqual(boardsCounted(o), []uint32{3})
	})
	soon, cancel := context.WithTimeout(ctx, 2*time.Second)
	if err := one.AskBoard(soon, 2); err == nil || !strings.Contains(err.Error(), "last question to custodian 2 is still on its way") {
		t.Errorf("a second question to a custodian whose first is out: %v", err)
	}
	cancel()
	// A round later custodian 3 is asked again, and the silent one is not.
	r.pass(one.every)
	one.Tend(ctx)
	r.until("the second round's question to custodian 3", func() bool { return asked(3) == 2 })
	// Wait waits for a question to a custodian as it waits for one to a
	// server.
	waited := make(chan struct{})
	go func() { one.Wait(); close(waited) }()
	select {
	case <-waited:
		t.Fatal("Wait returned while a question to a custodian was out")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	<-waited
	// Whatever was sent in the two rounds has come back by now.
	if n := asked(2); n != 1 {
		t.Errorf("the silent custodian was asked %d times while its question was out", n)
	}

	// A question Tend sends to a custodian is given up when the time it
	// has is over, and the order says so of that custodian's board.
	unanswered := make(chan struct{})
	t.Cleanup(func() { close(unanswered) })
	g.mu.Lock()
	g.lies[2] = func(ctx context.Context, _ []byte) ([]byte, error) {
		select {
		case <-unanswered:
			return nil, errors.New("too late")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	g.mu.Unlock()
	patient := r.board(3, nil, func(cfg *BoardConfig) { cfg.Boards = g })
	patient.patience = 50 * time.Millisecond
	r.pass(time.Second)
	patient.Tend(ctx)
	patient.Wait()
	if o, err := patient.Order(); err != nil || o.Others[1].Custodian != 2 ||
		o.Others[1].Why != "no board of it was taken; its last question brought none: failover: custodian 2 gave no board: context deadline exceeded" {
		t.Errorf("a custodian whose board did not come in the time a question has: %+v, %v", o.Others, err)
	}

	// A question that could not be numbered, and one that could not be
	// signed, are not sent.
	failing := func([]byte) ([]byte, error) { return nil, errors.New("the key is gone") }
	noNumber := r.board(1, nil, func(cfg *BoardConfig) {
		cfg.Boards, cfg.Ask.Nonce = g, func(int) ([]byte, error) { return nil, errors.New("no randomness") }
	})
	if err := noNumber.AskBoard(ctx, 3); err == nil || !strings.Contains(err.Error(), "the number of a question to custodian 3: no randomness") {
		t.Errorf("a question with no number: %v", err)
	}
	noKey := r.board(1, nil, func(cfg *BoardConfig) { cfg.Boards, cfg.Ask.Sign = g, failing })
	if err := noKey.AskBoard(ctx, 3); err == nil || !strings.Contains(err.Error(), "sign the question for a board: the key is gone") {
		t.Errorf("a question that could not be signed: %v", err)
	}
	if n := asked(3); n != 2 {
		t.Errorf("custodian 3 was sent %d questions; two were made", n)
	}

	// A custodian that cannot sign its board has none to give, and says
	// so: the question was taken.
	g.mu.Lock()
	g.boards[3] = r.board(3, nil, func(cfg *BoardConfig) { cfg.Ask.Sign = failing })
	g.mu.Unlock()
	err := one.AskBoard(ctx, 3)
	if err == nil || !errors.Is(err, ErrNoBoardNow) || !strings.Contains(err.Error(), "custodian 3 gave no board") || !strings.Contains(err.Error(), "sign the board: the key is gone") {
		t.Errorf("a question to a custodian that cannot sign its board: %v", err)
	}
}

func mustEncode(t *testing.T, q BoardQuery) []byte {
	t.Helper()
	raw, err := EncodeBoardQuery(q)
	must(t, err)
	return raw
}
