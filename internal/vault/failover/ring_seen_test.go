// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// watches is a watch of a turn over what custodian i holds of the outbox of
// its primary, after one look.
func (r *ring) watches(i int, turn uint64, primary uint32) *Watcher {
	r.t.Helper()
	w, err := NewRingWatcher(r.pol, Ring{Turn: turn, Primary: primary}, r.holderOutbox(fmt.Sprintf("custodian-%d", i), primary, turn), r.clock.Now, simulatedAnchor)
	must(r.t, err)
	if tr := w.Observe(); tr != nil {
		r.t.Fatalf("the watch of turn %d fired at its first look: %+v", turn, tr)
	}
	return w
}

// A custodian tells of its ring what it knows itself: the turn and its
// primary by its own log, the servers as its own board has them — a score
// with the four parts it is made of, a filter with nothing —, and the
// primary's last heartbeat as its own watch counted it, for the reader to
// hold to the policy.
func TestSeen_ACustodianTellsOfItsRing(t *testing.T) {
	r := newRing(t)
	r.atWork()
	r.machinesSaid()
	r.receives(2, 0, 1)
	b := r.board(1, nil)
	log := logOf(r.custodians[0])
	events, err := log()
	must(t, err)

	// Before anybody was asked, and before the watch looked.
	seen, err := b.Seen(events, nil)
	must(t, err)
	must(t, seen.form(r.pol))
	if seen.Turn != 0 || seen.Primary != 1 || seen.Heartbeat != nil || !seen.HeardAt.IsZero() || len(seen.Moves) != 0 || seen.Moving != nil || len(seen.Servers) != 3 ||
		seen.Servers[1].Failed != FilterStatement || seen.Servers[1].Parts != nil {
		t.Fatalf("a ring nobody was asked about: %+v", seen)
	}
	if _, ok, err := seen.Heard(r.pol); ok || err != nil {
		t.Fatalf("no heartbeat was heard: %v, %v", ok, err)
	}

	b.Tend(t.Context())
	b.Wait()
	w := r.watches(1, 0, 1)
	before := r.clock.Now().UTC()
	view, err := b.View()
	must(t, err)
	seen, err = b.Seen(events, w.Heard())
	must(t, err)
	must(t, seen.form(r.pol))
	if now := r.clock.Now(); seen.CountedAt.Before(view.At) || seen.CountedAt.After(now) {
		t.Errorf("the ring is told as counted at %s; it was between %s and %s", seen.CountedAt, view.At, now)
	}
	for i, l := range view.Lines {
		s := seen.Servers[i]
		if s.Server != l.Server || s.Score != l.Score || s.Failed != l.Failed || !s.AskedAt.Equal(l.AskedAt) || s.TookMillis != l.Took.Milliseconds() || s.LagMillis != l.Lag.Milliseconds() || (s.Parts != nil) != (l.Failed == "") {
			t.Errorf("fleet server %d is told as %+v; the board has %+v", l.Server, s, l)
		}
		if s.Parts != nil && ScoreParts(*s.Parts) != l.Parts {
			t.Errorf("fleet server %d's score is told as made of %+v; the board has %+v", l.Server, *s.Parts, l.Parts)
		}
	}
	if s := seen.Servers[1]; s.Failed != "" || s.Score == 0 || s.AskedAt.IsZero() {
		t.Fatalf("a server that holds the newest generation whole: %+v", s)
	}
	h, ok, err := seen.Heard(r.pol)
	if err != nil || !ok || h.Sentinel != r.servers[0].id() || h.Status != sentinel.StatusWatching || h.Custody == nil || h.Custody.Turn == nil || *h.Custody.Turn != 0 {
		t.Fatalf("the heartbeat told of: %+v, %v, %v", h, ok, err)
	}
	if seen.HeardAt.IsZero() || seen.HeardAt.After(before) {
		t.Fatalf("the silence is counted from %s; the watch looked before %s", seen.HeardAt, before)
	}

	// What a watch of another turn, or of another server's sentinel, held is
	// not told: the custodian is about to leave it.
	for name, other := range map[string]Heard{
		"another turn":     {Turn: 1, Sentinel: w.Heard().Sentinel, Heartbeat: w.Heard().Heartbeat, Since: before},
		"another sentinel": {Turn: 0, Sentinel: r.servers[1].id(), Heartbeat: w.Heard().Heartbeat, Since: before},
	} {
		seen, err := b.Seen(events, &other)
		must(t, err)
		if seen.Heartbeat != nil || !seen.HeardAt.IsZero() {
			t.Errorf("what a watch of %s held is told: %+v", name, seen)
		}
	}
}

// The watch looks beside the custodian's acts on its log: what it heard
// since the ring was counted is told with the ring as it was counted, and
// what a watch that has gone on to another turn heard is not.
func TestHears_TheHeartbeatIsToldAsItStands(t *testing.T) {
	r := newRing(t)
	r.atWork()
	b := r.board(1, nil)
	events, err := logOf(r.custodians[0])()
	must(t, err)
	w := r.watches(1, 0, 1)
	counted, err := b.Seen(events, w.Heard())
	must(t, err)

	r.pass(3 * time.Second)
	now := r.clock.Now().UTC()
	later := Heard{Turn: 0, Sentinel: r.servers[0].id(), Heartbeat: []byte(`{"seq":2}`), Since: now}
	told := b.Hears(counted, &later)
	if string(told.Heartbeat) != `{"seq":2}` || !told.HeardAt.Equal(now) || !told.CountedAt.Equal(counted.CountedAt) || told.Turn != 0 || len(told.Servers) != len(counted.Servers) {
		t.Fatalf("the ring told with what the watch heard since: %+v", told)
	}
	left := later
	left.Turn, left.Sentinel = 1, r.servers[1].id()
	for name, heard := range map[string]*Heard{"no watch": nil, "a watch of the next turn": &left} {
		if told := b.Hears(counted, heard); string(told.Heartbeat) != string(counted.Heartbeat) || !told.HeardAt.Equal(counted.HeardAt) || told.HeardAt.IsZero() {
			t.Errorf("with %s the heartbeat counted before is no longer told: %+v", name, told)
		}
	}
}

// The moves are told with the times the custodian's log gives each step: of
// the move under way, as far as it has come; of a move that is done, all of
// them; of one the custodian followed the others in, the sign their words
// named and when the server went on, and no more.
func TestSeen_TheMovesOfTheRing(t *testing.T) {
	r := newRing(t)
	_, _, _, gen0 := r.atWork()
	c := r.custodians[0]
	b, log := r.board(1, nil), logOf(c)
	seen := func() RingSeen {
		t.Helper()
		events, err := log()
		must(t, err)
		s, err := b.Seen(events, nil)
		must(t, err)
		must(t, s.form(r.pol))
		return s
	}
	released := func(id string, at time.Time) {
		t.Helper()
		r.emit(c, audit_event.KindKeyReleaseAuthorized, map[string]any{"decision_id": id, "authorized_at": at})
	}
	link := func(g uint64, digit string) sentinel.SealRecord {
		return sentinel.SealRecord{Generation: g, BundleSHA256: strings.Repeat(digit, 64), KeyID: "gk-" + digit, SealedAt: r.clock.Now().UTC().Add(time.Duration(g) * time.Second)}
	}

	// Decided, and nothing more: the move is under way.
	said, decided := r.clock.Now().UTC().Add(-time.Minute), r.clock.Now().UTC()
	r.emit(c, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(),
		DecisionID: "d-1", Trigger: TriggerHeartbeatTimeout, TriggerAt: said, DecidedAt: decided, Turn: turnOf(0), Server: 2})
	s := seen()
	if m := s.Moving; s.Turn != 0 || s.Primary != 1 || len(s.Moves) != 0 || m == nil ||
		*m != (MoveSeen{Turn: 0, From: 1, To: 2, Trigger: TriggerHeartbeatTimeout, SaidAt: said, DecidedAt: decided}) {
		t.Fatalf("a move just decided: %+v, %+v", s, s.Moving)
	}

	// Its share released, and released again to the same server: the first
	// time is told. Then the restore confirmed.
	first := decided.Add(2 * time.Second)
	released("d-1", first)
	released("d-1", first.Add(time.Second))
	released("d-other", first.Add(-time.Second))
	if m := seen().Moving; m == nil || !m.ReleasedAt.Equal(first) || !m.RestoredAt.IsZero() {
		t.Fatalf("a move whose share was released: %+v", m)
	}
	r.restoredThere(c, "d-1", gen0)
	if m := seen().Moving; m == nil || m.RestoredAt.IsZero() || !m.ContinuedAt.IsZero() {
		t.Fatalf("a move whose restore is confirmed: %+v", m)
	}

	// The server went on: the move is done, and the ring is in the next turn.
	one := link(1, "1")
	r.continued(c, "d-1", 0, 2, gen0, one)
	s = seen()
	if s.Turn != 1 || s.Primary != 2 || s.Moving != nil || len(s.Moves) != 1 {
		t.Fatalf("a move that is done: %+v", s)
	}
	if m := s.Moves[0]; m.Turn != 0 || m.From != 1 || m.To != 2 || m.Trigger != TriggerHeartbeatTimeout || !m.SaidAt.Equal(said) || !m.DecidedAt.Equal(decided) ||
		!m.ReleasedAt.Equal(first) || m.RestoredAt.IsZero() || !m.ContinuedAt.Equal(one.SealedAt) {
		t.Fatalf("a move that is done, step by step: %+v", m)
	}

	// The next move this custodian followed: it decided nothing of it.
	by := func(cause *sentinel.MoveCause) []FollowedWord {
		return []FollowedWord{{Index: 2, Custodian: "custodian-2", WordSHA256: make([]byte, 32), Cause: cause}, {Index: 3, Custodian: "custodian-3", WordSHA256: make([]byte, 32), Cause: cause}}
	}
	two := link(2, "2")
	r.continued(c, "", 1, 3, one, two, by(&sentinel.MoveCause{Trigger: string(TriggerCompromise), Sentinel: r.servers[1].id(), EvidenceSHA256: strings.Repeat("e", 64)})...)
	s = seen()
	if s.Turn != 2 || s.Primary != 3 || len(s.Moves) != 2 || s.Moves[1] != (MoveSeen{Turn: 1, From: 2, To: 3, Trigger: TriggerCompromise, ContinuedAt: two.SealedAt}) {
		t.Fatalf("a move this custodian followed the others in: %+v", s.Moves)
	}

	// Of many moves the latest are told, in their order.
	last := two
	for turn := uint64(2); turn < MaxMovesSeen+3; turn++ {
		next := link(turn+1, fmt.Sprintf("%x", 3+turn))
		r.continued(c, "", turn, []uint32{1, 2, 3}[(turn+1)%3], last, next, by(nil)...)
		last = next
	}
	s = seen()
	if len(s.Moves) != MaxMovesSeen || s.Moves[0].Turn != 3 || s.Moves[MaxMovesSeen-1].Turn != MaxMovesSeen+2 || s.Turn != MaxMovesSeen+3 {
		t.Fatalf("the latest moves of %d: %+v", MaxMovesSeen+3, s.Moves)
	}
}

// Under the operator's next policy a custodian tells of the moves done under
// it, from the turn and the server the policy takes the ring up in and on. A
// reader holds what it is told to that: no turn before it, no other primary in
// it, and no first move from anywhere else.
func TestSeen_TheMovesBeginWhereThePolicyTakesTheRingUp(t *testing.T) {
	first, _ := ringPolicy(t)
	p := nextPolicy(t, first, 3, 2, nil)
	// round are n moves from turn 3 on: from server 2 to 3, to 1, to 2…
	round := func(n int) (moves []MoveSeen, primary uint32) {
		primary = 2
		for i := range n {
			to := primary%3 + 1
			moves, primary = append(moves, MoveSeen{Turn: 3 + uint64(i), From: primary, To: to}), to
		}
		return moves, primary
	}
	told := func(n int, edit func(*RingSeen)) RingSeen {
		moves, primary := round(n)
		s := RingSeen{Turn: 3 + uint64(n), Primary: primary, Moves: moves[max(0, n-MaxMovesSeen):]}
		if edit != nil {
			edit(&s)
		}
		return s
	}
	for name, tc := range map[string]struct {
		seen RingSeen
		want string // empty: it holds together
	}{
		"as the policy takes it up":              {told(0, nil), ""},
		"with its first move under way":          {told(0, func(s *RingSeen) { s.Moving = &MoveSeen{Turn: 3, From: 2, To: 1} }), ""},
		"after a move":                           {told(1, nil), ""},
		"after as many as are told":              {told(MaxMovesSeen, nil), ""},
		"after more than are told":               {told(MaxMovesSeen+2, nil), ""},
		"in the turn before":                     {RingSeen{Turn: 2, Primary: 2}, "a ring told in turn 2; policy serial 8 takes it up in turn 3"},
		"on another server":                      {told(0, func(s *RingSeen) { s.Primary = 1 }), "policy serial 8 takes the ring up in turn 3 on fleet server 2, and fleet server 1 is told as its primary"},
		"with moves of the policy before":        {told(0, func(s *RingSeen) { s.Moves = []MoveSeen{{Turn: 2, From: 1, To: 2}} }), "1 moves told in turn 3; a custodian tells of the latest 0"},
		"with a first move from another server":  {told(1, func(s *RingSeen) { s.Moves[0].From = 1 }), "a move of turn 3 from fleet server 1 to 3, told in turn 4 where one of turn 3 from fleet server 2 is"},
		"with a first move under way from there": {told(0, func(s *RingSeen) { s.Moving = &MoveSeen{Turn: 3, From: 3, To: 1} }), "a move of turn 3 from fleet server 3 to 1, told in turn 3 where one of turn 3 from fleet server 2 is"},
	} {
		if err := tc.seen.movesForm(p); (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("a ring told %s: %v; want %q", name, err, tc.want)
		}
	}
}

// After the operator's stop in the middle of a move a custodian tells until
// when it decides no other: as long as the server it released its share to
// may hold it. One that released nothing decides again at once.
func TestSeen_UntilWhenAClosedDecisionBinds(t *testing.T) {
	r := newRing(t)
	r.atWork()
	c := r.custodians[0]
	b, log := r.board(1, nil), logOf(c)
	seen := func() RingSeen {
		t.Helper()
		events, err := log()
		must(t, err)
		s, err := b.Seen(events, nil)
		must(t, err)
		must(t, s.form(r.pol))
		return s
	}
	// move decides one, and the stop comes in the middle of it.
	move := func(id string, released bool) (decided time.Time) {
		t.Helper()
		r.decided(c, id, 0, 2)
		s := seen()
		if s.Moving == nil || !s.BoundUntil.IsZero() {
			t.Fatalf("a move under way: %+v, bound until %s", s.Moving, s.BoundUntil)
		}
		if released {
			r.emit(c, audit_event.KindKeyReleaseAuthorized, map[string]any{"decision_id": id, "authorized_at": r.clock.Now().UTC()})
		}
		r.emit(c, audit_event.KindFailoverNotCompleted, notCompletedPayload{DecisionID: ids.DecisionID(id), PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(), Index: 1,
			DecidedAt: s.Moving.DecidedAt, ClosedAt: r.clock.Now().UTC(), Turn: turnOf(0), Under: revocation.List{Serial: 2, StopAll: true}.Under()})
		return s.Moving.DecidedAt
	}

	move("d-1", false)
	if s := seen(); s.Moving != nil || !s.BoundUntil.IsZero() {
		t.Fatalf("no share was released: %+v, bound until %s", s.Moving, s.BoundUntil)
	}
	until := move("d-2", true).Add(r.pol.Custody.DecisionLife())
	if s := seen(); s.Moving != nil || !s.BoundUntil.Equal(until) {
		t.Fatalf("a share was released: %+v, bound until %s, want %s", s.Moving, s.BoundUntil, until)
	}
	r.pass(until.Sub(r.clock.Now()))
	if s := seen(); s.Moving != nil || !s.BoundUntil.IsZero() {
		t.Fatalf("the decision has run out its life: %+v, bound until %s", s.Moving, s.BoundUntil)
	}
}

// A heartbeat a custodian tells of is held to the policy the reader has: it
// is of the sentinel the policy pins for the primary the custodian names, and
// of its turn, under this policy or under one before it that the ring has gone
// round under.
func TestSeen_TheHeartbeatIsHeldToThePolicy(t *testing.T) {
	p, servers := ringPolicy(t)
	signed := func(s ringServer, under said) []byte {
		t.Helper()
		outbox := t.TempDir()
		s.heartbeat(t, outbox, 5, t0, sentinel.StatusWatching, under)
		_, raw, err := sentinel.ReadHeartbeat(outbox, s.key.Public())
		must(t, err)
		return raw
	}
	under := func(serial uint64, digest string, turn *uint64) said {
		return said{named: true, serial: serial, digest: digest, turn: turn}
	}
	this, other := fmt.Sprintf("%x", p.Digest()), strings.Repeat("ab", 32)
	next := nextPolicy(t, p, 3, 2, nil)
	for name, tc := range map[string]struct {
		seen RingSeen
		want string // empty: it is taken
	}{
		"of the turn, under this policy":       {RingSeen{Turn: 3, Primary: 2, Heartbeat: signed(servers[1], under(p.Serial, this, turnOf(3)))}, ""},
		"of turn 0, under this policy":         {RingSeen{Turn: 0, Primary: 1, Heartbeat: signed(servers[0], under(p.Serial, this, turnOf(0)))}, ""},
		"of turn 0, from before the ring":      {RingSeen{Turn: 0, Primary: 1, Heartbeat: signed(servers[0], under(p.Serial-1, other, turnOf(0)))}, "tells of turn 0"},
		"of no turn, under one with no fleet":  {RingSeen{Turn: 0, Primary: 1, Heartbeat: signed(servers[0], under(p.Serial-1, other, nil))}, "tells of turn 0"},
		"of no turn, under no policy it names": {RingSeen{Turn: 0, Primary: 1, Heartbeat: signed(servers[0], said{})}, "tells of turn 0"},
		"of another turn":                      {RingSeen{Turn: 3, Primary: 2, Heartbeat: signed(servers[1], under(p.Serial, this, turnOf(2)))}, "tells of turn 3 under policy serial 7"},
		"of turn 0, of a turn after":           {RingSeen{Turn: 0, Primary: 1, Heartbeat: signed(servers[0], under(p.Serial, this, turnOf(3)))}, "tells of turn 0"},
		"of a turn, under the policy before":   {RingSeen{Turn: 3, Primary: 2, Heartbeat: signed(servers[1], under(p.Serial-1, other, turnOf(3)))}, "tells of turn 3"},
		"under another policy of the serial":   {RingSeen{Turn: 0, Primary: 1, Heartbeat: signed(servers[0], under(p.Serial, other, turnOf(0)))}, "tells of turn 0"},
		"under a policy of a later serial":     {RingSeen{Turn: 0, Primary: 1, Heartbeat: signed(servers[0], under(p.Serial+1, other, turnOf(0)))}, "tells of turn 0"},
		"of another server's sentinel":         {RingSeen{Turn: 3, Primary: 2, Heartbeat: signed(servers[2], under(p.Serial, this, turnOf(3)))}, "sentinel"},
		"of a server the fleet has not":        {RingSeen{Turn: 3, Primary: 9, Heartbeat: signed(servers[1], under(p.Serial, this, turnOf(3)))}, "names no fleet server of index 9"},
		"that is no heartbeat of the sentinel": {RingSeen{Turn: 3, Primary: 2, Heartbeat: []byte("{}")}, "sentinel"},
	} {
		h, ok, err := tc.seen.Heard(p)
		switch {
		case tc.want == "" && (err != nil || !ok || h.Seq != 5):
			t.Errorf("a heartbeat %s: %+v, %v, %v", name, h, ok, err)
		case tc.want != "" && (err == nil || ok || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("a heartbeat %s: taken %v, %v; want %q", name, ok, err, tc.want)
		}
	}
	// To a reader under the operator's next policy of the ring: of the turn,
	// under this policy as under the one before it, until the sentinel is
	// started under it.
	for name, tc := range map[string]struct {
		under said
		taken bool
	}{
		"of the turn, under the policy before":        {under(p.Serial, this, turnOf(3)), true},
		"of the turn, under this policy":              {under(next.Serial, fmt.Sprintf("%x", next.Digest()), turnOf(3)), true},
		"of the turn before, under the policy before": {under(p.Serial, this, turnOf(2)), false},
	} {
		h, ok, err := RingSeen{Turn: 3, Primary: 2, Heartbeat: signed(servers[1], tc.under)}.Heard(next)
		if ok != tc.taken || (err == nil) != tc.taken || (ok && h.Seq != 5) {
			t.Errorf("a heartbeat %s, to a reader under the next policy: %+v, %v, %v", name, h, ok, err)
		}
	}
}
