// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// placed is a choice's record as the tests say it: each server of the
// fleet with its place in the order, whether it answered now, and the
// custodians whose shares of the turn it holds.
func placed(rec *ChosenRecord) [][]int {
	var out [][]int
	for _, s := range rec.Servers {
		now := 0
		if s.Now {
			now = 1
		}
		row := []int{int(s.Server), s.Place, now}
		for _, c := range s.Holds {
			row = append(row, int(c))
		}
		out = append(out, row)
	}
	return out
}

// At a trigger a custodian takes its order, asks each server of it for a
// statement now, and chooses the first that passes its filters now; the
// choice comes with what it stood on.
func TestChoose_TheFirstOfTheOrderThatAnswersNow(t *testing.T) {
	d := boardsAtWork(t)
	ctx := t.Context()
	sent := &questions{via: d.custodians[0].transport, sent: map[string]int{}}
	one := d.board(1, sent, func(cfg *BoardConfig) { cfg.Boards = d.gives })
	if one.answer != d.pol.Fleet.Rule.Answer() || one.answer != 5*time.Second {
		t.Fatalf("a custodian waits %s for an answer at a trigger; the rule says %s", one.answer, d.pol.Fleet.Rule.Answer())
	}
	d.pass(2 * time.Second)
	asksServers(t, one)

	// Asked a moment ago: a server answers one asker once a second, and
	// what the board holds is its statement as of now. No question is sent.
	c, err := one.Choose(ctx)
	must(t, err)
	for s := uint32(1); s <= 3; s++ {
		if n := sent.to(d.ring, s); n != 1 {
			t.Errorf("fleet server %d was sent %d questions; it was asked within the second before the trigger", s, n)
		}
	}
	rec := c.Record
	if c.Server != 2 || rec.Server != 2 || rec.By != ChosenFirst || rec.Turn != 0 || rec.Primary != 1 || rec.At.IsZero() ||
		rec.Newest == nil || rec.Newest.Generation != d.gen0.Generation || rec.Newest.KeyID != d.gen0.KeyID || rec.Newest.BundleSHA256 != d.gen0.BundleSHA256 || !rec.Newest.SealedAt.Equal(d.gen0.SealedAt) ||
		!reflect.DeepEqual(placed(rec), [][]int{{1, 0, 0}, {2, 1, 1}, {3, 2, 1}}) {
		t.Fatalf("the choice of a custodian whose board is fresh: server %d, %+v, %v", c.Server, rec, placed(rec))
	}
	if want := []ChosenBoard{{Custodian: 2, Why: "no board of it was taken"}, {Custodian: 3, Why: "no board of it was taken"}}; !reflect.DeepEqual(rec.Boards, want) {
		t.Errorf("the other custodians' boards in the record: %+v", rec.Boards)
	}
	primary, first, second := rec.Servers[0], rec.Servers[1], rec.Servers[2]
	if primary.Failed != FilterPrimary || primary.Why == "" || primary.Score != 0 || primary.Parts != nil || primary.Rank != 0 || len(primary.Scores) != 0 || primary.Whole != nil {
		t.Errorf("the primary of the turn in the record: %+v", primary)
	}
	if first.Score != 100 || first.Failed != "" || first.Why != "" || first.Rank != 100 || !reflect.DeepEqual(first.Scores, []BoardScore{{Custodian: 1, Score: 100}}) ||
		first.Parts == nil || first.Parts.Copy != 40000 || first.Parts.Processor != 20000 || first.AskedAt == nil || len(first.EvidenceSHA256) != 64 ||
		first.Whole == nil || *first.Whole != d.gen0.Generation || first.LagMillis != 0 || first.TookMillis < 0 || len(first.Holds) != 0 {
		t.Errorf("the server chosen in the record: %+v", first)
	}
	if second.Score != 80 || second.Rank != 80 || second.Parts == nil || second.Parts.Processor != 0 || !reflect.DeepEqual(second.Scores, []BoardScore{{Custodian: 1, Score: 80}}) {
		t.Errorf("the server not chosen in the record: %+v", second)
	}
	// The record is what goes on the log: written and read, it is the same.
	raw, err := json.Marshal(rec)
	must(t, err)
	var back ChosenRecord
	must(t, json.Unmarshal(raw, &back))
	again, err := json.Marshal(back)
	must(t, err)
	if string(again) != string(raw) || !strings.Contains(string(raw), `"by":"first-in-order"`) || !strings.Contains(string(raw), `"server":2,"by"`) {
		t.Errorf("a choice's record written and read:\n%s\n%s", raw, again)
	}

	// Two seconds on every server of the order is asked again, and the
	// choice stands on those statements.
	before := *first.AskedAt
	d.pass(2 * time.Second)
	c, err = one.Choose(ctx)
	must(t, err)
	if c.Server != 2 || !c.Record.Servers[1].AskedAt.After(before) || !c.Record.Servers[1].Now || !c.Record.Servers[2].Now || c.Record.Servers[0].Now {
		t.Fatalf("the choice two seconds on: %v, %+v", placed(c.Record), c.Record.Servers[1])
	}
	// Only the servers of the order are asked: the primary is not in it.
	if one, two, three := sent.to(d.ring, 1), sent.to(d.ring, 2), sent.to(d.ring, 3); one != 1 || two != 2 || three != 2 {
		t.Errorf("at the second trigger the servers were sent %d, %d and %d questions in all", one, two, three)
	}

	// With the boards of the others in hand the record says every board's
	// score, and of each board whether it counted.
	must(t, one.AskBoard(ctx, 2))
	must(t, one.AskBoard(ctx, 3))
	d.pass(2 * time.Second)
	c, err = one.Choose(ctx)
	must(t, err)
	if got := c.Record.Servers[1].Scores; len(got) != 3 || got[1] != (BoardScore{Custodian: 2, Score: 100}) || got[2] != (BoardScore{Custodian: 3, Score: 100}) ||
		!c.Record.Boards[0].Counted || c.Record.Boards[0].AskedAt == nil || c.Record.Boards[0].Why != "" || c.Record.Servers[1].Rank != 100 {
		t.Errorf("the record with the others' boards: %+v, %+v", got, c.Record.Boards)
	}
}

// A server that already holds another custodian's share of this turn is
// chosen before the first of the order: the custodians come to one server.
// A custodian's own share on a server is no such share.
func TestChoose_TheServerThatHoldsAnothersShare(t *testing.T) {
	d := boardsAtWork(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	d.intruded()

	// Custodian 2 decides the move to server 3 — the drill names it — and
	// releases its share there.
	d.goes.Store(3)
	ex, err := New(d.executorConfig(2))
	must(t, err)
	done := make(chan Report, 1)
	go func() {
		rep, _ := ex.Run(ctx)
		done <- rep
	}()
	taking := d.sites[2].taking.Load()
	d.until("fleet server 3 to hold custodian 2's share", func() bool {
		view, _ := taking.CustodyView()
		for _, k := range view.Keys {
			if len(k.Held) == 1 {
				return true
			}
		}
		return false
	})

	// Custodian 1's order has server 2 first; it chooses server 3.
	d.pass(2 * time.Second)
	c, err := d.boards[1].Choose(ctx)
	must(t, err)
	if c.Server != 3 || c.Record.Server != 3 || c.Record.By != ChosenHolds || !reflect.DeepEqual(placed(c.Record), [][]int{{1, 0, 0}, {2, 1, 1}, {3, 2, 1, 2}}) {
		t.Fatalf("the choice of custodian 1 with custodian 2's share on server 3: server %d by %q, %v", c.Server, c.Record.By, placed(c.Record))
	}
	// Custodian 2 sees its own share there, and that is no other
	// custodian's: by its order it would go to server 2.
	d.pass(2 * time.Second)
	c, err = d.boards[2].Choose(ctx)
	must(t, err)
	if c.Server != 2 || c.Record.By != ChosenFirst || len(c.Record.Servers[2].Holds) != 0 || !c.Record.Servers[2].Now {
		t.Fatalf("the choice of the custodian whose own share is on server 3: server %d by %q, %v", c.Server, c.Record.By, placed(c.Record))
	}
	// Server 3 answers no more: what it said it held a moment ago is no
	// word of now, and the first of the order that answers is chosen.
	d.sites[2].routes.Store(http.NewServeMux())
	d.pass(2 * time.Second)
	c, err = d.boards[1].Choose(ctx)
	must(t, err)
	if c.Server != 2 || c.Record.By != ChosenFirst || !reflect.DeepEqual(placed(c.Record), [][]int{{1, 0, 0}, {2, 1, 1}, {3, 2, 0}}) {
		t.Fatalf("the choice of custodian 1 when the server that held a share is silent: server %d by %q, %v", c.Server, c.Record.By, placed(c.Record))
	}
	d.pass(d.life())
	<-done
}

// during is a way to the servers on which the drill does something when a
// question goes out: between the order a choice takes and the statements
// it stands on.
type during struct {
	via StatementAsker
	do  func()
}

func (w during) FetchStatement(ctx context.Context, endpoint string, query []byte, limit int64) ([]byte, error) {
	w.do()
	return w.via.FetchStatement(ctx, endpoint, query, limit)
}

// A server of the order that answers now and no longer passes the
// custodian's filters is not chosen: the filters are held to as they
// stand after the asking.
func TestChoose_TheFiltersAreThoseOfNow(t *testing.T) {
	d := boardsAtWork(t)
	ctx := t.Context()
	c := d.custodians[0]
	// While the custodian asks at the trigger, the operator's stop list
	// comes to stop everything: once, at the first question that goes out.
	var atTheTrigger atomic.Bool
	stopped := d.board(1, during{via: c.transport, do: func() {
		if atTheTrigger.CompareAndSwap(true, false) {
			c.stop = revocation.List{Serial: 9, StopAll: true, Reason: "incident review"}
		}
	}})
	d.pass(2 * time.Second)
	asksServers(t, stopped)
	if o, err := stopped.Order(); err != nil || len(o.Ranked) != 2 {
		t.Fatalf("the order before the trigger: %+v, %v", o.Ranked, err)
	}
	d.pass(2 * time.Second)
	atTheTrigger.Store(true)
	got, err := stopped.Choose(ctx)
	if !errors.Is(err, ErrNoServerToChoose) || !strings.Contains(err.Error(), "2 in its order") || got.Record == nil ||
		!reflect.DeepEqual(placed(got.Record), [][]int{{1, 0, 0}, {2, 1, 1}, {3, 2, 1}}) || got.Record.Servers[1].Failed != FilterStop || got.Record.Servers[2].Failed != FilterStop {
		t.Fatalf("the choice when the stop list came while the custodian asked: %+v, %v", got.Record, err)
	}
}

// Whose shares of a turn a server's statement says it holds, beside the
// custodian's own; and which server is chosen among those that answered
// now and pass.
func TestChoose_TheRules(t *testing.T) {
	said := sentinel.Statement{Assembling: []sentinel.Assembling{
		{Turn: 3, KeyID: "a", Custodians: []uint32{3, 5}},
		{Turn: 2, KeyID: "a", Custodians: []uint32{1, 4}},
		{Turn: 3, KeyID: "b", Custodians: []uint32{2, 3}, Assembled: true},
	}}
	for name, tc := range map[string]struct {
		turn uint64
		but  uint32
		want []uint32
	}{
		"the shares of the turn, of every key, each custodian once": {3, 9, []uint32{2, 3, 5}},
		"without the custodian's own":                               {3, 3, []uint32{2, 5}},
		"of another turn":                                           {2, 4, []uint32{1}},
		"of a turn it holds nothing of":                             {4, 1, nil},
	} {
		if got := sharesOfOthers(said, tc.turn, tc.but); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v; want %v", name, got, tc.want)
		}
	}
	if got := sharesOfOthers(sentinel.Statement{}, 0, 1); got != nil {
		t.Errorf("a statement that says nothing of shares: %v", got)
	}
	for name, tc := range map[string]struct {
		candidates, holding []uint32
		server              uint32
		by                  string
	}{
		"the first of the order":                        {[]uint32{7, 2, 5}, nil, 7, ChosenFirst},
		"the one that holds a share, not the first":     {[]uint32{7, 2, 5}, []uint32{5}, 5, ChosenHolds},
		"of two that hold a share, the lower index":     {[]uint32{7, 5, 2}, []uint32{5, 2}, 2, ChosenHolds},
		"of two that hold a share, the lower index too": {[]uint32{2, 7, 5}, []uint32{7, 5}, 5, ChosenHolds},
		"nobody": {nil, nil, 0, ""},
	} {
		if server, by := chosenAmong(tc.candidates, tc.holding); server != tc.server || by != tc.by {
			t.Errorf("%s: server %d by %q; want %d by %q", name, server, by, tc.server, tc.by)
		}
	}
}

// A server that does not answer now is not chosen on this trigger, however
// it stands on the board; the custodian waits for an answer no longer than
// it is told; and with no server that answers now and passes, there is no
// choice — with what was found.
func TestChoose_OnlyAServerThatAnswersNow(t *testing.T) {
	d := boardsAtWork(t)
	ctx := t.Context()

	// Server 2, the first of the order, answers no more: the choice is
	// made when the wait is over, and goes to server 3.
	slow := &questions{via: d.custodians[0].transport, sent: map[string]int{}}
	one := d.board(1, slow)
	d.pass(2 * time.Second)
	asksServers(t, one)
	slow.holds(d.pol.Fleet.Servers[1].Endpoint)
	t.Cleanup(func() { close(slow.free) })
	one.answer = 150 * time.Millisecond
	d.pass(2 * time.Second)
	began := time.Now()
	c, err := one.Choose(ctx)
	must(t, err)
	if waited := time.Since(began); waited < 100*time.Millisecond || waited > 3*time.Second {
		t.Errorf("the choice took %s; the board was told to wait 150ms for an answer", waited)
	}
	if c.Server != 3 || c.Record.By != ChosenFirst || !reflect.DeepEqual(placed(c.Record), [][]int{{1, 0, 0}, {2, 1, 0}, {3, 2, 1}}) ||
		c.Record.Servers[1].Failed != "" || c.Record.Servers[1].Score != 100 {
		t.Fatalf("the choice when the first of the order does not answer now: server %d by %q, %v, %+v", c.Server, c.Record.By, placed(c.Record), c.Record.Servers[1])
	}
	// The question that was given up is not on its way any more.
	if err := one.Ask(ctx, 9); err == nil {
		t.Fatal("a question to a server the fleet has not")
	}
	one.Wait()

	// Nobody answers: the servers that stand on the board are in the
	// order, none answers now, and there is no choice.
	two := d.boards[2]
	for _, site := range d.sites {
		site.routes.Store(http.NewServeMux())
	}
	d.pass(2 * time.Second)
	two.answer = 150 * time.Millisecond
	c, err = two.Choose(ctx)
	if !errors.Is(err, ErrNoServerToChoose) || !strings.Contains(err.Error(), "2 in its order, asked within 150ms") || c.Server != 0 || c.Record == nil ||
		c.Record.Server != 0 || c.Record.By != "" || !reflect.DeepEqual(placed(c.Record), [][]int{{1, 0, 0}, {2, 1, 0}, {3, 2, 0}}) {
		t.Fatalf("the choice when nobody answers: %+v, %v", c.Record, err)
	}
	if s := c.Record.Servers[1]; s.Failed != "" || s.Score != 100 || s.Rank != 100 {
		t.Errorf("a server that stands on the board and did not answer now: %+v", s)
	}

	// A board that never had a statement has nobody in its order.
	c, err = d.board(3, nil).Choose(ctx)
	if !errors.Is(err, ErrNoServerToChoose) || !strings.Contains(err.Error(), "0 in its order") || c.Record == nil || len(c.Record.Servers) != 3 ||
		c.Record.Servers[1].Failed != FilterStatement || c.Record.Servers[1].AskedAt != nil || c.Record.Servers[1].Parts != nil {
		t.Fatalf("the choice of a board that asked nobody: %+v, %v", c.Record, err)
	}
	// What cannot be counted is no choice at all.
	d.emit(d.custodians[2], audit_event.KindPolicyInForce, map[string]any{"policy_serial": d.pol.Serial + 1})
	if c, err = d.boards[3].Choose(ctx); err == nil || !strings.Contains(err.Error(), "rollback refused") || c.Record != nil || c.Server != 0 {
		t.Errorf("the choice of a custodian whose log shows a later policy: %+v, %v", c, err)
	}
}

// A custodian's executor decides by its board: the move goes to the server
// the board chooses, the decision's record keeps what the choice stood on,
// and a trigger on which no server could be chosen is declined on the
// record, with what was found.
func TestRing_TheMoveGoesWhereTheBoardChooses(t *testing.T) {
	d := boardsAtWork(t)
	ctx := context.Background()
	byBoard := func(i int, b *Board) Config {
		cfg := d.executorConfig(i)
		cfg.Chooser = b
		return cfg
	}
	decided := func(i int) decidedPayload {
		t.Helper()
		var last decidedPayload
		for _, e := range d.custodians[i-1].audit.Events() {
			if e.Kind == audit_event.KindFailoverDecided {
				last = decidedPayload{}
				must(t, json.Unmarshal(e.Payload, &last))
			}
		}
		return last
	}
	d.intruded()

	// A custodian whose board has nobody in its order declines the
	// trigger, on the record.
	ex, err := New(byBoard(3, d.board(3, nil)))
	must(t, err)
	rep, err := ex.Run(ctx)
	must(t, err)
	rec := decided(3)
	if rep.Status != StatusDeclined || rec.Decision != DecisionDeclined || rec.Server != 0 ||
		!strings.Contains(rec.Reason, "no server of the fleet for the move of turn 0 to go to") || !strings.Contains(rec.Reason, "0 in its order") ||
		rec.Chosen == nil || rec.Chosen.Server != 0 || rec.Chosen.By != "" || len(rec.Chosen.Servers) != 3 || rec.Chosen.Servers[1].Failed != FilterStatement {
		t.Fatalf("a trigger with no server to choose: %+v; the record %+v, chosen %+v", rep, rec, rec.Chosen)
	}

	// The two others decide by their boards, each for itself: both go to
	// server 2, and the move is carried out there.
	d.pass(2 * time.Second)
	type ran struct {
		i   int
		rep Report
		err error
	}
	done := make(chan ran, 2)
	for _, i := range []int{1, 2} {
		ex, err := New(byBoard(i, d.boards[i]))
		must(t, err)
		go func() {
			rep, err := ex.Run(ctx)
			done <- ran{i, rep, err}
		}()
	}
	for range 2 {
		got := <-done
		must(t, got.err)
		rec := decided(got.i)
		if got.rep.Status != StatusRestored || rec.Decision != DecisionFailover || rec.Server != 2 || rec.Chosen == nil || rec.Chosen.Server != 2 ||
			(rec.Chosen.By != ChosenFirst && rec.Chosen.By != ChosenHolds) || rec.Chosen.Turn != 0 || rec.Chosen.Primary != 1 ||
			len(rec.Chosen.Servers) != 3 || rec.Chosen.Servers[1].Place != 1 || !rec.Chosen.Servers[1].Now || rec.Chosen.Servers[1].Score == 0 {
			t.Fatalf("custodian %d's move by its board: %+v; the record %+v, chosen %+v", got.i, got.rep, rec, rec.Chosen)
		}
		// One that was chosen for another custodian's share names it.
		if rec.Chosen.By == ChosenHolds && len(rec.Chosen.Servers[1].Holds) == 0 {
			t.Errorf("custodian %d chose server 2 for a share it holds, and the record names none: %+v", got.i, rec.Chosen.Servers[1])
		}
	}
}

// A question that is on its way when the trigger comes is waited for, as
// long as the board waits for an answer: what it brings in that time is
// the server's statement as of now, and when it brings nothing in that
// time the server is not chosen on this trigger.
func TestChoose_AQuestionOnItsWayIsWaitedFor(t *testing.T) {
	ctx := t.Context()
	// onItsWay is a board whose round's question to server 2, the first of
	// its order, is out and held back.
	onItsWay := func() (*boardsDrill, *Board, *questions) {
		d := boardsAtWork(t)
		slow := &questions{via: d.custodians[0].transport, sent: map[string]int{}}
		b := d.board(1, slow)
		d.pass(2 * time.Second)
		asksServers(t, b)
		slow.holds(d.pol.Fleet.Servers[1].Endpoint)
		d.pass(b.every)
		b.Tend(ctx)
		d.until("the round's questions to be out", func() bool { return slow.to(d.ring, 2) == 2 && slow.to(d.ring, 3) == 2 })
		return d, b, slow
	}

	// The answer does not come while the board waits: the next of the order
	// is chosen.
	d, b, slow := onItsWay()
	b.answer = 150 * time.Millisecond
	c, err := b.Choose(ctx)
	must(t, err)
	if c.Server != 3 || !reflect.DeepEqual(placed(c.Record), [][]int{{1, 0, 0}, {2, 1, 0}, {3, 2, 1}}) {
		t.Fatalf("the choice while the first server's answer is on its way and late: server %d, %v", c.Server, placed(c.Record))
	}
	if n := slow.to(d.ring, 2); n != 2 {
		t.Errorf("fleet server 2 was sent %d questions; the one on its way was to be waited for, and no other sent", n)
	}
	close(slow.free)
	b.Wait()

	// The answer comes while the board waits: it is the server's statement
	// as of now, and the first of the order is chosen.
	d, b, slow = onItsWay()
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(slow.free)
	}()
	began := time.Now()
	c, err = b.Choose(ctx)
	must(t, err)
	if c.Server != 2 || !reflect.DeepEqual(placed(c.Record), [][]int{{1, 0, 0}, {2, 1, 1}, {3, 2, 1}}) {
		t.Fatalf("the choice when the answer on its way comes in time: server %d, %v", c.Server, placed(c.Record))
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("the choice took %s after the answer came; the board waits %s at the most, and not when it has the answer", took, b.answer)
	}
	if n := slow.to(d.ring, 2); n != 2 {
		t.Errorf("fleet server 2 was sent %d questions; the one on its way was its answer of now", n)
	}
	b.Wait()
}

// A server that gives no statement at a trigger is asked again while the
// custodian waits for an answer, each time a second after its last question
// came back: the server answers one asker once in that time, and counts it
// from when the last question it answered reached it.
func TestChoose_AServerThatGivesNoneIsAskedAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		// before has what stands before the trigger: way is the custodian's
		// way to the servers, by which it asked every one of them.
		before func(t *testing.T, d *boardsDrill, one *Board, way *questions)
		// asked is how many questions went to server 2, the first of the
		// order, in all; chosen the server the move goes to.
		asked  int
		chosen uint32
	}{
		// Asked more than a second ago and answered less than one ago: it is
		// asked when it answers again, and refuses nothing.
		"it was long on its way": {func(t *testing.T, d *boardsDrill, one *Board, way *questions) {
			way.holds(d.pol.Fleet.Servers[1].Endpoint)
			answered := make(chan error, 1)
			go func() { answered <- one.Ask(t.Context(), 2) }()
			d.until("the question to be out", func() bool { return way.to(d.ring, 2) == 2 })
			d.pass(900 * time.Millisecond)
			close(way.free)
			must(t, <-answered)
			d.pass(300 * time.Millisecond)
		}, 3, 2},
		// It answered a question the custodian had given up: this one is
		// refused, and the one a second later is not.
		"it answered nobody": {func(t *testing.T, d *boardsDrill, _ *Board, _ *questions) {
			_, err := d.asksAs(1).Of(t.Context(), 2)
			must(t, err)
		}, 3, 2},
		// It gives nothing for as long as the custodian waits.
		"it gives nothing": {func(t *testing.T, d *boardsDrill, one *Board, _ *questions) {
			d.sites[1].routes.Store(http.NewServeMux())
			one.answer = 1500 * time.Millisecond
		}, 3, 3},
	} {
		t.Run(name, func(t *testing.T) {
			d := boardsAtWork(t)
			way := &questions{via: d.custodians[0].transport, sent: map[string]int{}}
			one := d.board(1, way)
			d.pass(2 * time.Second)
			asksServers(t, one)
			d.pass(2 * time.Second)
			tc.before(t, d, one, way)
			began := time.Now()
			c, err := one.Choose(t.Context())
			must(t, err)
			if waited := time.Since(began); waited > 4*time.Second {
				t.Errorf("the choice took %s", waited)
			}
			now := map[bool]int{true: 1}[tc.chosen == 2]
			if c.Server != tc.chosen || !reflect.DeepEqual(placed(c.Record), [][]int{{1, 0, 0}, {2, 1, now}, {3, 2, 1}}) {
				t.Errorf("the choice: server %d, %v", c.Server, placed(c.Record))
			}
			if n := way.to(d.ring, 2); n != tc.asked {
				t.Errorf("fleet server 2 was sent %d questions in all; %d were to go to it", n, tc.asked)
			}
		})
	}
}

// Whether the turn comes together elsewhere than on the server a
// custodian's share went to: on a server of its order lower in index,
// which answers now, passes its filters, and holds another custodian's
// share of the turn. Only the servers lower in index are asked, and a
// share higher up, or the custodian's own, is no reason to move.
func TestChoose_WhetherTheTurnComesTogetherElsewhere(t *testing.T) {
	d := boardsAtWork(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	d.intruded()
	sent := &questions{via: d.custodians[0].transport, sent: map[string]int{}}
	one := d.board(1, sent)
	d.pass(2 * time.Second)
	asksServers(t, one)
	held := func(server int) bool {
		view, _ := d.sites[server-1].taking.Load().CustodyView()
		for _, k := range view.Keys {
			if len(k.Held) > 0 {
				return true
			}
		}
		return false
	}
	run := func(custodian int, to uint32) chan Report {
		d.goes.Store(to)
		ex, err := New(d.executorConfig(custodian))
		must(t, err)
		done := make(chan Report, 1)
		go func() {
			rep, _ := ex.Run(ctx)
			done <- rep
		}()
		d.until("the custodian's share to be where it went", func() bool { return held(int(to)) })
		return done
	}

	// Nobody holds a share: nowhere. Of the servers, only the one below is
	// asked.
	d.pass(2 * time.Second)
	if c, there, err := one.Elsewhere(ctx, 3); err != nil || there || c.Server != 0 || c.Record != nil {
		t.Fatalf("with no share anywhere: %+v, %v, %v", c, there, err)
	}
	if first, second, third := sent.to(d.ring, 1), sent.to(d.ring, 2), sent.to(d.ring, 3); first != 1 || second != 2 || third != 1 {
		t.Errorf("the servers were sent %d, %d and %d questions; only the one below the third was to be asked", first, second, third)
	}

	// Custodian 2's share is on server 3: from there the turn comes
	// together nowhere lower, and from server 2 neither.
	second := run(2, 3)
	for _, from := range []uint32{3, 2} {
		d.pass(2 * time.Second)
		if c, there, err := one.Elsewhere(ctx, from); err != nil || there {
			t.Fatalf("from fleet server %d, with a share on server 3 alone: %+v, %v, %v", from, c, there, err)
		}
	}

	// Custodian 3's share goes to server 2: from server 3 the turn comes
	// together there.
	third := run(3, 2)
	d.pass(2 * time.Second)
	c, there, err := one.Elsewhere(ctx, 3)
	must(t, err)
	if !there || c.Server != 2 || c.Record == nil || c.Record.Server != 2 || c.Record.By != ChosenHolds || !reflect.DeepEqual(placed(c.Record)[1], []int{2, 1, 1, 3}) {
		t.Fatalf("from fleet server 3, with custodian 3's share on server 2: %+v, %v, %+v", c, there, c.Record)
	}
	// Custodian 3's own board sees its own share there: no other's.
	d.pass(2 * time.Second)
	if c, there, err := d.boards[3].Elsewhere(ctx, 3); err != nil || there {
		t.Fatalf("the board of the custodian whose own share is on server 2: %+v, %v, %v", c, there, err)
	}
	// From server 2 itself there is nothing lower — also with server 3's
	// statement of now in hand, which says it holds custodian 2's share.
	d.pass(2 * time.Second)
	must(t, one.Ask(ctx, 3))
	if c, there, err := one.Elsewhere(ctx, 2); err != nil || there {
		t.Fatalf("from fleet server 2: %+v, %v, %v", c, there, err)
	}
	// What cannot be counted is said, and is no answer.
	d.emit(d.custodians[0], audit_event.KindPolicyInForce, map[string]any{"policy_serial": d.pol.Serial + 1})
	if _, there, err := one.Elsewhere(ctx, 3); err == nil || there || !strings.Contains(err.Error(), "rollback refused") {
		t.Errorf("a board whose log shows a later policy: %v, %v", there, err)
	}
	d.pass(d.life())
	<-second
	<-third
}
