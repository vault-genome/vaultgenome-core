// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
)

// The custodians of a policy give each other their boards, and each ranks
// the fleet by the boards it holds (ADR 0044, decision 4): by the median
// of a server's scores on the boards that are fresh, its own among them.
// One custodian that lies moves no median past what the others saw. The
// filters a custodian applies are its own: a server that does not pass
// them is in its order on no board's word.

// BoardPath is where a custodian gives its board to the custodians of its
// policy.
const BoardPath = "/v1/custody/board"

// BoardGiveEvery is the least time between two boards a custodian gives to
// one custodian.
const BoardGiveEvery = time.Second

var (
	// ErrBoardTooOften: a custodian asked for a board again before
	// BoardGiveEvery had passed since it was given one.
	ErrBoardTooOften = errors.New("failover: a custodian is given a board no more often than once a second")
	// ErrNoBoardNow: the custodian asked has no board to give now — it
	// could not count it, from its own log or its own copy of the
	// primary's outbox, or could not sign it.
	ErrNoBoardNow = errors.New("failover: this custodian has no board to give now")
)

// BoardCarrier carries a custodian's question for another custodian's
// board, and brings the board back (HTTPCarrier).
type BoardCarrier interface {
	Board(ctx context.Context, to Custodian, query []byte) ([]byte, error)
}

// Board asks a custodian for its board, as it stands now, with the
// question query.
func (c HTTPCarrier) Board(ctx context.Context, to Custodian, query []byte) ([]byte, error) {
	return c.do(ctx, http.MethodPost, to.Endpoint, BoardPath, nil, query, MaxBoardBytes)
}

// boardOther is what a board keeps of the custodian in another place of
// the set in force.
type boardOther struct {
	// last is the last board of the custodian that was taken, and at when
	// the question it answers was asked, by this custodian's clock: a board
	// is as old as its question. from is the signing key of the machine it
	// was taken from: a machine that holds the place no more, replaced by
	// a re-dealing, has its board counted no more.
	last *SignedBoard
	at   time.Time
	from string
	// askedAt is when the custodian was last asked, onItsWay whether that
	// question is still out, and back when the last one came back. fault is
	// why it brought no board — empty when it brought one —, and said what
	// the log was told of it.
	askedAt  time.Time
	onItsWay bool
	back     time.Time
	fault    string
	said     trouble.Said
}

// AskBoard asks one custodian of the policy for its board, now, and keeps
// the board when it is that custodian's answer to this question
// (ParseBoard). A question that brings none leaves the last board taken
// where it was, to grow old.
func (b *Board) AskBoard(ctx context.Context, custodian uint32) error {
	to, known := memberAt(b.setNow(), custodian)
	b.mu.Lock()
	k, ok := b.others[custodian]
	switch {
	case b.cfg.Boards == nil:
		b.mu.Unlock()
		return errors.New("failover: this board was given no way to the other custodians")
	case !ok || !known:
		b.mu.Unlock()
		return fmt.Errorf("failover: the set in force under policy serial %d has no other custodian at place %d", b.p.Serial, custodian)
	case k.onItsWay:
		b.mu.Unlock()
		return fmt.Errorf("failover: this custodian's last question to custodian %d is still on its way", custodian)
	}
	k.onItsWay, k.askedAt = true, b.cfg.Ask.Clock.Now().UTC()
	b.out++
	b.mu.Unlock()
	return b.askBoard(ctx, to, k)
}

// askBoard carries a question for a board that is marked as on its way,
// and keeps what it came to.
func (b *Board) askBoard(ctx context.Context, to Custodian, k *boardOther) error {
	taken, askedAt, err := b.boardOf(ctx, to)
	b.mu.Lock()
	defer b.mu.Unlock()
	k.onItsWay, k.back = false, b.cfg.Ask.Clock.Now()
	b.out--
	b.idle.Broadcast()
	if err != nil {
		k.fault = err.Error()
		if k.said.New(k.fault, b.cfg.Ask.Clock.Now()) {
			b.log.Warn("a custodian gave this custodian no board it takes", slog.Uint64("custodian", uint64(to.Index)), slog.String("reason", k.fault))
		}
		return err
	}
	k.last, k.at, k.fault, k.from = &taken, askedAt, "", to.SigningKeyID
	if k.said.Over() {
		b.log.Info("a custodian gives this custodian its board again", slog.Uint64("custodian", uint64(to.Index)))
	}
	return nil
}

// boardOf asks custodian to for its board with a number drawn now, and
// returns the board when it answers that question, with when the question
// was asked.
func (b *Board) boardOf(ctx context.Context, to Custodian) (SignedBoard, time.Time, error) {
	draw := b.cfg.Ask.Nonce
	if draw == nil {
		draw = func(n int) ([]byte, error) {
			number := make([]byte, n)
			_, err := rand.Read(number)
			return number, err
		}
	}
	nonce, err := draw(tee.NonceMinBytes)
	if err != nil {
		return SignedBoard{}, time.Time{}, fmt.Errorf("failover: the number of a question to custodian %d: %w", to.Index, err)
	}
	askedAt := b.cfg.Ask.Clock.Now().UTC()
	q, err := SignBoardQuery(BoardQuery{PolicySerial: b.p.Serial, PolicySHA256: hex.EncodeToString(b.p.Digest()), To: to.Index,
		Asker: b.cfg.Ask.Asker, Nonce: nonce, At: askedAt}, b.cfg.Ask.Key, b.cfg.Ask.Sign)
	if err != nil {
		return SignedBoard{}, time.Time{}, err
	}
	raw, err := EncodeBoardQuery(q)
	if err != nil {
		return SignedBoard{}, time.Time{}, err
	}
	given, err := b.cfg.Boards.Board(ctx, to, raw)
	if err != nil {
		return SignedBoard{}, time.Time{}, fmt.Errorf("failover: custodian %d gave no board: %w", to.Index, err)
	}
	board, err := ParseBoard(given, b.p, []Custodian{to}, to.Index, q)
	return board, askedAt, err
}

// Give answers another custodian's question for this board: the board as
// it stands now (View), signed in answer to that question. The question
// is taken only from a custodian of the policy (ParseBoardQuery), and
// each is answered no more often than BoardGiveEvery (ErrBoardTooOften).
// A board that cannot be counted or signed now is ErrNoBoardNow: the
// fault is this custodian's, and the question was taken.
func (b *Board) Give(query []byte) ([]byte, error) {
	set := b.setNow()
	if !b.seated(set) {
		return nil, fmt.Errorf("failover: %s holds no place in the set in force: it gives no board", b.me.SigningKeyID)
	}
	q, err := ParseBoardQuery(query, b.p, set, b.me.Index)
	if err != nil {
		return nil, err
	}
	now := b.cfg.Ask.Clock.Now().UTC()
	b.mu.Lock()
	if last, given := b.gave[q.Asker.Index]; given && now.Sub(last) < BoardGiveEvery {
		b.mu.Unlock()
		return nil, ErrBoardTooOften
	}
	b.gave[q.Asker.Index] = now
	b.mu.Unlock()
	v, err := b.View()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoBoardNow, err)
	}
	var raw []byte
	board, err := SignBoard(b.p, v, q, b.me, b.cfg.Ask.Sign)
	if err == nil {
		raw, err = EncodeBoard(board)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoBoardNow, err)
	}
	return raw, nil
}

// ServeBoard gives this custodian's board to a question posted to it
// (Give). A question longer than a board's bound is not read.
//
//	403  the question is not taken
//	429  the custodian that asks was given a board less than a second ago
//	503  this custodian has no board to give now: its log has the reason
//	     (BoardConfig.Unserved)
func (b *Board) ServeBoard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "a question is posted", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBoardBytes))
	if err != nil {
		http.Error(w, fmt.Sprintf("a question is at most %d bytes", MaxBoardBytes), http.StatusRequestEntityTooLarge)
		return
	}
	board, err := b.Give(raw)
	switch {
	case errors.Is(err, ErrBoardTooOften):
		refuse(w, http.StatusTooManyRequests, err)
	case errors.Is(err, ErrNoBoardNow):
		b.cfg.Unserved("its board", err)
		refuse(w, http.StatusServiceUnavailable, err)
	case err != nil:
		refuse(w, http.StatusForbidden, err)
	default:
		answer(w, board)
	}
}

// BoardScore is a fleet server's score on one custodian's board: the
// filter it did not pass there when the score is 0.
type BoardScore struct {
	// Custodian is whose board, by its place among the policy's.
	Custodian uint32
	Score     int
	Failed    string
}

// Ranked is a fleet server a custodian may move the genome to, as its
// order has it.
type Ranked struct {
	Server uint32
	// Rank is the median of Scores: with an even number of boards, the
	// lower of the two in the middle.
	Rank int
	// Scores are the server's scores on the boards counted: this
	// custodian's own first, then the others' by their custodians' places.
	Scores []BoardScore
	// Line is the server on this custodian's own board.
	Line BoardLine
}

// HeldBoard is another custodian's board as a custodian holds it when it
// ranks the fleet: whether it counts, and why not when it does not.
type HeldBoard struct {
	// Custodian is whose board, by its place among the policy's.
	Custodian uint32
	// AskedAt is when the question the board answers was asked, by the
	// clock of the custodian that holds it; zero when no board of the
	// custodian was taken.
	AskedAt time.Time
	// Counted says whether the board counts in the order, and Why why it
	// does not: none was taken, it is of another turn or another primary
	// than the holder's log has, or its question is older than the rule's
	// fresh_seconds — with what the last question came to, when it
	// brought none.
	Counted bool
	Why     string
}

// BoardOrder is the order a custodian has the fleet in at a moment: the
// servers that pass its own filters, best first.
type BoardOrder struct {
	// View is the custodian's own board, which the order is made from.
	View BoardView
	// Others are the boards of the other custodians of the policy as the
	// custodian holds them, by their custodians' places.
	Others []HeldBoard
	Ranked []Ranked
}

// Order ranks the fleet as this custodian has it now (ADR 0044, decision
// 4). The servers in the order are those that pass the custodian's own
// filters, and no others, whatever another board says. A server's rank is
// the median of its scores on the boards that count — the custodian's
// own, and each board another custodian gave it that is of the same turn
// and the same primary and whose question was asked no longer ago than
// the rule's fresh_seconds; with an even number of boards it is the lower
// of the two scores in the middle, so that of two boards the lower score
// counts. A server that passed no filter on a board has the score 0
// there. The higher rank goes first, and of two equal the lower index.
func (b *Board) Order() (BoardOrder, error) {
	v, err := b.View()
	if err != nil {
		return BoardOrder{}, err
	}
	order, fresh := BoardOrder{View: v}, b.p.Fleet.Rule.Fresh()
	var (
		boards []*SignedBoard
		whose  []uint32
	)
	set := b.setNow()
	b.mu.Lock()
	for _, c := range set {
		k, other := b.others[c.Index]
		if !other {
			continue
		}
		held := HeldBoard{Custodian: c.Index, AskedAt: k.at}
		switch age := v.At.Sub(k.at); {
		case k.last == nil:
			held.Why = "no board of it was taken"
		case k.from != c.SigningKeyID:
			held.Why = fmt.Sprintf("its board was taken from %s, which holds place %d no more", k.from, c.Index)
		case k.last.Turn != v.Turn || k.last.Primary != v.Primary:
			held.Why = fmt.Sprintf("its board is of turn %d on fleet server %d; this custodian's log has the ring in turn %d on fleet server %d", k.last.Turn, k.last.Primary, v.Turn, v.Primary)
		case age < 0:
			held.Why = fmt.Sprintf("its board was asked for %s after this custodian's clock", -age)
		case age > fresh:
			held.Why = fmt.Sprintf("its board was asked for %s ago; at most %s", age.Round(time.Millisecond), fresh)
		default:
			held.Counted = true
			boards, whose = append(boards, k.last), append(whose, c.Index)
		}
		if !held.Counted && k.fault != "" {
			held.Why = brief(held.Why + "; its last question brought none: " + k.fault)
		}
		order.Others = append(order.Others, held)
	}
	b.mu.Unlock()
	for i, line := range v.Lines {
		if line.Failed != "" {
			continue
		}
		scores := []BoardScore{{Custodian: b.me.Index, Score: line.Score}}
		for n, board := range boards {
			// A board that was taken is of the policy's fleet, server by
			// server (ParseBoard): its line i is of this server.
			scores = append(scores, BoardScore{Custodian: whose[n], Score: board.Lines[i].Score, Failed: board.Lines[i].Failed})
		}
		sorted := make([]int, len(scores))
		for n, s := range scores {
			sorted[n] = s.Score
		}
		slices.Sort(sorted)
		order.Ranked = append(order.Ranked, Ranked{Server: line.Server, Rank: sorted[(len(sorted)-1)/2], Scores: scores, Line: line})
	}
	slices.SortStableFunc(order.Ranked, func(x, y Ranked) int { return y.Rank - x.Rank })
	return order, nil
}
