// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A person's screen of a fleet is what the machines that keep the fleet's
// keys tell, put together on the person's computer (ADR 0046). None of them
// is believed alone. What takes as many custodians as give a key back is
// shown once as many say it: the turn, its primary, a move, a silence. What
// is said under a key that is not a custodian's is held to that key: whether
// the model stopped is the word of the primary's own sentinel.

// AnswerKept is how long a machine's last answer counts on the screen: a
// console asks each machine once a second.
const AnswerKept = 10 * time.Second

// Told is what one machine of a fleet's custody told this computer: its view
// of the fleet, held to its key, and what the view carries of others, held to
// theirs.
type Told struct {
	// At is when it came, by this computer's clock.
	At   time.Time
	View failover.FleetView
	// Heartbeat is the last one of the turn's primary the machine's watch
	// counted: nil where it has counted none in the turn, and where the
	// machine keeps no ring.
	Heartbeat *sentinel.Heartbeat
	// Stop is the operator's stop list in force on the machine: nil where
	// the machine says it can read none.
	Stop *revocation.List
}

// Take holds the answer of the machine with that signing key ID to a
// person's question: the view to the machine's key, the heartbeat in it to
// the primary's sentinel, and the stop list to the operator. An answer with
// a part that does not hold is not taken.
func (p FleetPass) Take(raw []byte, signingKeyID string, ask failover.ConsoleAsk, at time.Time) (*Told, error) {
	view, err := failover.ParseFleetView(raw, p.policy, signingKeyID, ask)
	if err != nil {
		return nil, err
	}
	told := &Told{At: at, View: view}
	if view.Ring != nil {
		h, ok, err := view.Ring.Heard(p.policy)
		if err != nil {
			return nil, fmt.Errorf("the heartbeat %s tells of: %w", signingKeyID, err)
		}
		if ok {
			told.Heartbeat = &h
		}
	}
	list, ok, err := view.Stop.InForce(p.operator, p.OperatorKeyID)
	if err != nil {
		return nil, fmt.Errorf("the stop list %s holds: %w", signingKeyID, err)
	}
	if ok {
		told.Stop = &list
	}
	return told, nil
}

// MachineState is one machine of the custody in one word.
type MachineState string

const (
	// MachineAsking: the first question to it is under way.
	MachineAsking MachineState = "asking"
	// MachineAnswers: it told of the fleet within AnswerKept.
	MachineAnswers MachineState = "answers"
	// MachineSilent: it does not answer.
	MachineSilent MachineState = "silent"
	// MachineBusy: it answers, and cannot tell of the fleet now.
	MachineBusy MachineState = "busy"
	// MachineOtherPolicy: it stands under another policy than the pass.
	MachineOtherPolicy MachineState = "other_policy"
	// MachineClosed: it does not know this person.
	MachineClosed MachineState = "closed"
	// MachinePassUntaken: it cannot take the pass this person was given, for
	// a reason of its own: what it keeps of the pass does not read there, or
	// cannot be used up.
	MachinePassUntaken MachineState = "pass_untaken"
	// MachineUnproven: what answers at its address does not prove to be it,
	// or an answer of it did not hold.
	MachineUnproven MachineState = "unproven"
	// MachineLocked: it answers, and can read no stop list. While it can read
	// none it releases nothing (ADR 0010).
	MachineLocked MachineState = "locked"
	// MachineReplaced: another machine holds its place.
	MachineReplaced MachineState = "replaced"
)

// Asked is one machine of the custody as this computer has it: what it told
// last, nil when nothing, and what the last question to it came to.
type Asked struct {
	Told  *Told
	State MachineState
	// Policy is the serial of the policy it stands under, where that is
	// another than the pass's.
	Policy uint64
	// Holds is the number of the newest of the operator's stop lists that it
	// is known to hold, whether or not it tells of the fleet; 0 for none.
	// NotRecorded says that its record does not have that list yet.
	Holds       uint64
	NotRecorded bool
}

// FleetState is the fleet in one word.
type FleetState string

const (
	// FleetRunning: the custodians hear the primary, and it is at work.
	FleetRunning FleetState = "running"
	// FleetSilent: they do not. Once as many as give a key back have counted
	// the policy's timeout, they move the model.
	FleetSilent FleetState = "silent"
	// FleetMoving: as many have decided a move, and the next turn has not
	// begun for as many.
	FleetMoving FleetState = "moving"
	// FleetStopping: the operator's stop is signed, and the primary has not
	// said that it holds it.
	FleetStopping FleetState = "stopping"
	// FleetStopped: it has said so; or it is silent and can hold the lease
	// of its custodians no more, and they hold the stop.
	FleetStopped FleetState = "stopped"
	// FleetResuming: the stop is lifted, and the primary has not said that
	// it is at work again.
	FleetResuming FleetState = "resuming"
	// FleetRevoked: the operator's list stops the server the model is on,
	// and not the fleet.
	FleetRevoked FleetState = "revoked"
	// FleetAlarm: the primary's sentinel reported a compromise, and no move
	// is decided.
	FleetAlarm FleetState = "alarm"
	// FleetOff: the primary's sentinel was shut down on its server.
	FleetOff FleetState = "off"
	// FleetWaiting: no custodian has heard yet the server the ring is on, in
	// the turn the policy takes the ring up in: where the ring begins, its
	// servers have not started.
	FleetWaiting FleetState = "waiting"
	// FleetSplit: as many custodians answer as give a key back, and there
	// are not as many that have the ring in one turn on one server.
	FleetSplit FleetState = "split"
	// FleetOtherPolicy: so many stand under another policy than the pass.
	FleetOtherPolicy FleetState = "other_policy"
	// FleetClosed: so many do not know this person.
	FleetClosed FleetState = "closed"
	// FleetPassUntaken: so many cannot take the pass this person was given.
	FleetPassUntaken FleetState = "pass_untaken"
	// FleetAsking: the first questions are under way.
	FleetAsking FleetState = "asking"
	// FleetUnreached: fewer answer.
	FleetUnreached FleetState = "unreached"
)

// FleetShown is the fleet as a person's screen draws it. Every length of
// time is in seconds, as of the moment it was put together, and every moment
// in seconds of Unix time.
type FleetShown struct {
	State FleetState `json:"state"`
	// Turn is the turn the ring is in, and Primary the server it is on: the
	// operator's next policy is signed with both (acpctl failover issue
	// --after-turn, --fleet-primary). Target is the server the model moves
	// to, and Next the one it would move to now. A server is 0 where there is
	// none, or the custodians do not agree on one: then there is no turn
	// either.
	Turn    uint64 `json:"turn"`
	Primary uint32 `json:"primary"`
	Target  uint32 `json:"target"`
	Next    uint32 `json:"next"`
	// Since is when the model went on on the primary: 0 where it has been
	// there from the start. Elapsed is how long the state has lasted, where
	// a state is counted.
	Since   float64 `json:"since"`
	Elapsed float64 `json:"elapsed"`
	// Wait is how long until the custodians act on the primary's silence,
	// and Limit the whole of that time; both 0 where nothing is counted
	// down. Bound says that they wait for the end of a decision which the
	// operator's stop closed: the server it went to may hold the key so long.
	Wait  float64 `json:"wait"`
	Limit float64 `json:"limit"`
	Bound bool    `json:"bound"`
	// StopAll says that the operator's last list stops everything, and Under
	// is the number of the list the primary says it stands under.
	StopAll bool          `json:"stop_all"`
	Under   uint64        `json:"under"`
	Servers []ServerShown `json:"servers"`
	// Move is the move under way, and Last the last that is done.
	Move       *MoveShown       `json:"move,omitempty"`
	Last       *MoveShown       `json:"last,omitempty"`
	Custodians []CustodianShown `json:"custodians"`
	// Needed is how many custodians it takes.
	Needed int `json:"needed"`
	// FreshLimit and LagLimit are the rule's bounds that a server which is
	// not ready is shown against, and PolicyEnds when the policy ends.
	FreshLimit float64 `json:"fresh_limit"`
	LagLimit   float64 `json:"lag_limit"`
	PolicyEnds float64 `json:"policy_ends"`
	// Policy is the serial of the pass's policy.
	Policy uint64 `json:"policy"`
}

// ServerShown is one server of the fleet.
type ServerShown struct {
	Server uint32 `json:"n"`
	Name   string `json:"name"`
	Stands
	// Score is the median of what the custodians count for the server, and
	// Failed, where it is 0, the filter most of them name.
	Score  int         `json:"score"`
	Failed string      `json:"failed,omitempty"`
	Parts  *PartsShown `json:"parts,omitempty"`
	// TookMillis is how long its last answer took, Lag how far its copy is
	// behind, and Quiet how long it has said nothing; 0 where not known.
	TookMillis int64   `json:"took_ms"`
	Lag        float64 `json:"lag"`
	Quiet      float64 `json:"quiet"`
}

// PartsShown is what a score is made of, in points.
type PartsShown struct {
	Copy      float64 `json:"copy"`
	Answer    float64 `json:"answer"`
	Headroom  float64 `json:"headroom"`
	Processor float64 `json:"processor"`
}

// MoveShown is a move with the time of each step; 0 for a step that has not
// come.
type MoveShown struct {
	From    uint32               `json:"from"`
	To      uint32               `json:"to"`
	Trigger failover.TriggerKind `json:"trigger,omitempty"`
	// Said is when the primary said the word the move was decided on, by
	// its own clock. Chosen and Released are when as many custodians as give
	// a key back had decided, and had released a share. Restored is when the
	// server had restored the model and passed its gate, and Running when its
	// sentinel sealed the first generation after that, by the server's clock.
	Said     float64 `json:"said"`
	Chosen   float64 `json:"chosen"`
	Released float64 `json:"released"`
	Restored float64 `json:"restored"`
	Running  float64 `json:"running"`
}

// CustodianShown is one machine of the custody.
type CustodianShown struct {
	// Custodian is its place among the custodians: 0 for a machine of the
	// reserve, and for one that was replaced.
	Custodian uint32 `json:"n"`
	Stands
	State MachineState `json:"state"`
	// Policy is the serial of the policy it stands under, where that is
	// another than the pass's.
	Policy uint64 `json:"policy,omitempty"`
	// Released is when it released its share in the move under way, and
	// Stop says whether it is known to hold the operator's last list, and
	// NotRecorded that it goes by that list and has it on no record yet.
	Released    float64 `json:"released"`
	Stop        bool    `json:"stop"`
	NotRecorded bool    `json:"not_recorded,omitempty"`
}

// See puts the fleet together from what each machine of the pass told, in
// the pass's order. last is the operator's newest stop list this computer
// knows of: it signed the list, or a machine told of it; nil while it knows
// of none.
func (p FleetPass) See(machines []Asked, last *revocation.List, now time.Time) FleetShown {
	s := &sight{p: p.policy, needed: p.policy.Custody.Threshold, last: last, now: now}
	s.seat(machines)
	s.agree()
	shown := FleetShown{Needed: s.needed, StopAll: last != nil && last.StopAll,
		FreshLimit: seconds(s.p.Fleet.Rule.Fresh()), LagLimit: seconds(s.p.Fleet.Rule.Lag()), PolicyEnds: moment(s.p.NotAfter), Policy: s.p.Serial}
	if s.agreed {
		shown.Turn, shown.Primary = s.turn, s.primary
		// A custodian tells of the moves under its policy: in the turn the
		// policy takes the ring up in there is none yet.
		if s.turn > s.p.RingFrom() {
			shown.Last = s.moveOf(s.turn - 1)
			shown.Since = shown.Last.Running
		}
		s.judge(&shown)
	} else {
		shown.State = s.disagree(machines)
	}
	s.servers(&shown)
	s.custodians(&shown, machines)
	return shown
}

// sight is a fleet as it is put together.
type sight struct {
	p      failover.Policy
	needed int
	last   *revocation.List
	now    time.Time

	// holders are the machines that hold the custodians' places, by their
	// signing key IDs, and seats what each of them told: nil for one that
	// does not answer.
	holders []string
	seats   []*Told

	// agreed says that as many custodians as are needed have the ring in
	// turn, on primary: voices are those that are in that turn now, and
	// ahead those whose logs are past it.
	agreed  bool
	turn    uint64
	primary uint32
	voices  []*Told
	ahead   []*Told
}

// seat finds who speaks for each place of the custody. The primary's
// sentinel deals each genome key to the set in force and names that set in
// every heartbeat: the newest heartbeat, by turn and number, says which
// machine holds which place. Before the first, a place is held by the
// custodian the policy names for it. A place has one voice, whoever else
// claims it.
func (s *sight) seat(machines []Asked) {
	named := s.p.Custody.Custodians
	s.seats, s.holders = make([]*Told, len(named)), make([]string, len(named))
	for i, c := range named {
		s.holders[i] = c.SigningKeyID
	}
	var newest *sentinel.Heartbeat
	for _, m := range machines {
		if t := s.fresh(m); t != nil && t.Heartbeat != nil && s.ours(t.Heartbeat) && len(t.Heartbeat.Custody.Holders) == len(named) &&
			(newest == nil || later(t.Heartbeat, newest)) {
			newest = t.Heartbeat
		}
	}
	if newest != nil {
		for i, h := range newest.Custody.Holders {
			s.holders[i] = h.Custodian
		}
	}
	for _, m := range machines {
		if t := s.fresh(m); t != nil && t.View.Ring != nil && s.holders[t.View.Index-1] == t.View.Custodian {
			s.seats[t.View.Index-1] = t
		}
	}
}

// fresh is what a machine told, while it counts: not from before this
// computer slept, and not from after now, where its clock was set back.
func (s *sight) fresh(m Asked) *Told {
	if m.Told == nil {
		return nil
	}
	if ago := s.now.Sub(m.Told.At); ago < 0 || ago > AnswerKept {
		return nil
	}
	return m.Told
}

// ours says whether the sentinel said a heartbeat under this policy: in the
// turn the policy takes the ring up in, a custodian also counts what it says
// under the policy before, until its daemon is started under this one.
func (s *sight) ours(h *sentinel.Heartbeat) bool {
	t := h.Turn()
	return t != nil && t.PolicySerial == s.p.Serial
}

// later says whether x comes after y in the ring: both name a turn.
func later(x, y *sentinel.Heartbeat) bool {
	if t, u := x.Turn().Turn, y.Turn().Turn; t != u {
		return t > u
	}
	return x.Seq > y.Seq
}

// agree finds the ring as the custodians have it: the latest turn that as
// many as are needed have on one server. A custodian that went on to a later
// turn has the turns before it on its log, and speaks for them. Where as many
// went on, and not to one server, there is no agreement: the turn they left
// is over.
func (s *sight) agree() {
	type place struct {
		turn    uint64
		primary uint32
	}
	votes := map[place]int{}
	for _, t := range s.seats {
		if t == nil {
			continue
		}
		votes[place{t.View.Ring.Turn, t.View.Ring.Primary}]++
		for _, m := range t.View.Ring.Moves {
			votes[place{m.Turn, m.From}]++
		}
	}
	for at, n := range votes {
		if n >= s.needed && (!s.agreed || at.turn > s.turn) {
			s.agreed, s.turn, s.primary = true, at.turn, at.primary
		}
	}
	for _, t := range s.seats {
		switch {
		case t == nil || !s.agreed:
		case t.View.Ring.Turn == s.turn && t.View.Ring.Primary == s.primary:
			s.voices = append(s.voices, t)
		case t.View.Ring.Turn > s.turn && moved(t, s.turn) != nil:
			s.ahead = append(s.ahead, t)
		}
	}
	if len(s.ahead) >= s.needed {
		s.agreed, s.voices, s.ahead = false, nil, nil
	}
}

// disagree says why the custodians do not agree on a ring, in one word: what
// as many of the machines as are needed come to, or that too few answer.
func (s *sight) disagree(machines []Asked) FleetState {
	telling, came := 0, map[MachineState]int{}
	for _, t := range s.seats {
		if t != nil {
			telling++
		}
	}
	for _, m := range machines {
		if s.fresh(m) == nil {
			came[m.State]++
		}
	}
	switch {
	case telling >= s.needed:
		return FleetSplit
	case came[MachineOtherPolicy] >= s.needed:
		return FleetOtherPolicy
	case came[MachineClosed] >= s.needed:
		return FleetClosed
	case came[MachinePassUntaken] >= s.needed:
		return FleetPassUntaken
	case came[MachineAsking] > 0:
		return FleetAsking
	}
	return FleetUnreached
}

// moved is the move of that turn as a custodian has it: done, or under way.
func moved(t *Told, turn uint64) *failover.MoveSeen {
	ring := t.View.Ring
	if ring.Moving != nil && ring.Moving.Turn == turn {
		return ring.Moving
	}
	for i := range ring.Moves {
		if ring.Moves[i].Turn == turn {
			return &ring.Moves[i]
		}
	}
	return nil
}

// judge says in one word how the fleet is, and counts what that state is
// counted by.
func (s *sight) judge(shown *FleetShown) {
	heard := s.heard()
	quiet, counted := s.silence()
	deciding := len(s.ahead)
	for _, t := range s.voices {
		if t.View.Ring.Moving != nil {
			deciding++
		}
	}
	halted := heard != nil && heard.Halt != nil && heard.Halt.Reason == sentinel.HaltOperator
	if heard != nil {
		shown.Under = heard.StopSerial
	}
	switch {
	case s.last != nil && s.last.StopAll:
		shown.State = FleetStopping
		if halted && heard.StopSerial >= s.last.Serial || s.stoppedInSilence(deciding) {
			shown.State = FleetStopped
			return
		}
		shown.Elapsed = seconds(max(s.now.Sub(s.last.IssuedAt), 0))
	case halted && (s.last == nil || heard.StopSerial > s.last.Serial):
		// Under a list that no machine this computer reaches holds.
		shown.State = FleetStopped
	case deciding >= s.needed:
		shown.State, shown.Move = FleetMoving, s.moveOf(s.turn)
		shown.Target, shown.Elapsed = shown.Move.To, seconds(s.movingFor(quiet))
	case heard == nil && s.turn == s.p.RingFrom():
		shown.State = FleetWaiting
	case heard != nil && heard.Status == sentinel.StatusCompromised:
		shown.State = FleetAlarm
		s.countDown(shown, 0)
	case heard != nil && heard.ProcessStopped():
		shown.State, shown.Elapsed = FleetOff, seconds(quiet)
		if grace := s.p.Triggers.StoppedGraceSeconds; grace > 0 {
			s.countDown(shown, grace)
		}
	case counted && quiet > silentAfter(s.p.Fleet.Rule.Lease()):
		shown.State, shown.Elapsed = FleetSilent, seconds(quiet)
		s.countDown(shown, s.p.Triggers.HeartbeatTimeoutSeconds)
	case halted && heard.StopSerial == s.last.Serial:
		shown.State = FleetRevoked
	case halted:
		shown.State, shown.Elapsed = FleetResuming, seconds(max(s.now.Sub(s.last.IssuedAt), 0))
	default:
		shown.State = FleetRunning
	}
}

// silentAfter is how long a primary is not heard before the screen says so.
// A sentinel at work writes at least four heartbeats a lease (ADR 0045,
// decision 5), and a custodian copies them and counts them at its own pace:
// by three quarters of a lease two in a row are missing at the least.
func silentAfter(lease time.Duration) time.Duration { return lease * 3 / 4 }

// heard is the last heartbeat of the ring: the primary's; or, once a
// custodian has gone on, the next primary's.
func (s *sight) heard() *sentinel.Heartbeat {
	var last *sentinel.Heartbeat
	for _, t := range slices.Concat(s.voices, s.ahead) {
		if h := t.Heartbeat; h != nil && (last == nil || later(h, last)) {
			last = h
		}
	}
	return last
}

// quietOf is how long a custodian has heard nothing of the turn's primary,
// by its own clock when it answered: since the heartbeat its watch counts
// from, or, before the first of this turn, since the model went on there.
func (s *sight) quietOf(t *Told) (time.Duration, bool) {
	since := t.View.Ring.HeardAt
	if since.IsZero() && s.turn > s.p.RingFrom() {
		if m := moved(t, s.turn-1); m != nil {
			since = m.ContinuedAt
		}
	}
	if since.IsZero() {
		return 0, false
	}
	return max(t.View.At.Sub(since), 0), true
}

// silence is how long the primary has been silent as the custodians count
// it to a move: as many as are needed have counted at least as much. While
// fewer count it, it is the least any of them has.
func (s *sight) silence() (time.Duration, bool) {
	var quiet []time.Duration
	for _, t := range s.voices {
		if q, ok := s.quietOf(t); ok {
			quiet = append(quiet, q)
		}
	}
	if len(quiet) == 0 {
		return 0, false
	}
	slices.SortFunc(quiet, func(x, y time.Duration) int { return cmp.Compare(y, x) })
	return quiet[min(s.needed, len(quiet))-1], true
}

// countDown is how long until as many custodians as are needed act on what
// they see of the primary, where the policy has them act on it after that
// many seconds. None acts while a decision before binds it.
func (s *sight) countDown(shown *FleetShown, after int64) {
	type act struct {
		in    time.Duration
		bound bool
	}
	limit := time.Duration(after) * time.Second
	var acts []act
	for _, t := range s.voices {
		quiet, ok := s.quietOf(t)
		if !ok {
			continue
		}
		a := act{in: max(limit-quiet, 0)}
		if bound := t.View.Ring.BoundUntil.Sub(t.View.At); bound > a.in {
			a = act{in: bound, bound: true}
		}
		acts = append(acts, a)
	}
	if len(acts) == 0 {
		return
	}
	slices.SortFunc(acts, func(x, y act) int { return cmp.Compare(x.in, y.in) })
	next := acts[min(s.needed, len(acts))-1]
	if next.bound {
		limit = s.p.Custody.DecisionLife()
	}
	shown.Wait, shown.Limit, shown.Bound = seconds(next.in), seconds(limit), next.bound
}

// stoppedInSilence says whether the model is certainly not at work under the
// operator's stop, though no sentinel says so: the primary was lost before
// it heard of the stop. As many custodians as give a key back hold the stop,
// so that no move is decided, none is under way, and so many have heard
// nothing for a lease that those left are too few to keep a primary at work.
func (s *sight) stoppedInSilence(deciding int) bool {
	holding, lapsed := 0, 0
	for _, t := range s.voices {
		if t.Stop != nil && t.Stop.StopAll {
			holding++
		}
		if q, ok := s.quietOf(t); ok && q > s.p.Fleet.Rule.Lease() {
			lapsed++
		}
	}
	return deciding == 0 && holding >= s.needed && lapsed > len(s.seats)-s.needed
}

// moveOf is the move of that turn, put together from every custodian that
// has it. A step of a move under way has come when as many custodians as are
// needed have done it; in one that is done every step has come, and where
// fewer that did it answer now, the last of them gives its time.
func (s *sight) moveOf(turn uint64) *MoveShown {
	var (
		by                                       []*failover.MoveSeen
		to                                       = map[uint32]int{}
		said, decided, released, restored, going []time.Time
	)
	for _, t := range slices.Concat(s.voices, s.ahead) {
		if m := moved(t, turn); m != nil {
			by = append(by, m)
			to[m.To]++
		}
	}
	shown := &MoveShown{}
	for _, m := range by {
		shown.From = m.From
		if shown.Trigger == "" || m.Trigger == failover.TriggerCompromise {
			shown.Trigger = m.Trigger
		}
		if to[m.To] >= s.needed || len(by) < s.needed {
			shown.To = m.To
		}
		said, decided, released = append(said, m.SaidAt), append(decided, m.DecidedAt), append(released, m.ReleasedAt)
		restored, going = append(restored, m.RestoredAt), append(going, m.ContinuedAt)
	}
	reached := func(at []time.Time) time.Time {
		at = slices.DeleteFunc(at, time.Time.IsZero)
		if len(at) < s.needed && turn == s.turn {
			return time.Time{}
		}
		slices.SortFunc(at, time.Time.Compare)
		return latest(at[:min(len(at), s.needed)])
	}
	shown.Said, shown.Chosen, shown.Released = moment(latest(said)), moment(reached(decided)), moment(reached(released))
	shown.Restored, shown.Running = moment(reached(restored)), moment(latest(going))
	return shown
}

func latest(at []time.Time) time.Time {
	var last time.Time
	for _, t := range at {
		if t.After(last) {
			last = t
		}
	}
	return last
}

// movingFor is how long the move of the turn has lasted: since the last word
// of the primary it was decided on, as the custodians that are in it count
// it, or else since the silence began.
func (s *sight) movingFor(quiet time.Duration) time.Duration {
	var lasted []time.Duration
	for _, t := range slices.Concat(s.voices, s.ahead) {
		if m := moved(t, s.turn); m != nil && !m.SaidAt.IsZero() {
			lasted = append(lasted, t.View.At.Sub(m.SaidAt))
		}
	}
	if len(lasted) == 0 {
		return quiet
	}
	slices.Sort(lasted)
	return max(lasted[len(lasted)/2], 0)
}

// servers are the servers of the fleet, as the custodians that are in the
// turn have them on their boards. A server's score is the median of theirs,
// as they rank the fleet (failover.Board.Order).
func (s *sight) servers(shown *FleetShown) {
	best := 0
	for i, named := range s.p.Fleet.Servers {
		server := ServerShown{Server: named.Index, Name: named.Label, Stands: standsAt(named.Place)}
		type line struct {
			failover.ServerSeen
			from *Told
		}
		lines := make([]line, 0, len(s.voices))
		failed := map[string]int{}
		for _, t := range s.voices {
			l := t.View.Ring.Servers[i]
			lines = append(lines, line{l, t})
			failed[l.Failed]++
		}
		if len(lines) > 0 {
			slices.SortStableFunc(lines, func(x, y line) int { return x.Score - y.Score })
			l := lines[(len(lines)-1)/2]
			if l.Score == 0 {
				for _, other := range lines {
					if other.Score == 0 && failed[other.Failed] > failed[l.Failed] {
						l = other
					}
				}
			}
			server.Score, server.Failed, server.TookMillis, server.Lag = l.Score, l.Failed, l.TookMillis, seconds(time.Duration(l.LagMillis)*time.Millisecond)
			if l.Parts != nil {
				server.Parts = &PartsShown{Copy: points(l.Parts.Copy), Answer: points(l.Parts.Answer), Headroom: points(l.Parts.Headroom), Processor: points(l.Parts.Processor)}
			}
			if !l.AskedAt.IsZero() {
				server.Quiet = seconds(max(l.from.View.At.Sub(l.AskedAt), 0))
			}
		}
		if server.Score > best {
			best, shown.Next = server.Score, server.Server
		}
		shown.Servers = append(shown.Servers, server)
	}
}

// custodians are the machines of the custody: those that hold the places, in
// the order of the places, and after them those that hold none.
func (s *sight) custodians(shown *FleetShown, machines []Asked) {
	for i, m := range slices.Concat(s.p.Custody.Custodians, s.p.Custody.Reserve) {
		c := CustodianShown{Custodian: uint32(slices.Index(s.holders, m.SigningKeyID) + 1), Stands: standsAt(m.Place), State: machines[i].State, Policy: machines[i].Policy,
			Stop: s.last != nil && machines[i].Holds >= s.last.Serial}
		c.NotRecorded = c.Stop && machines[i].NotRecorded
		if t := s.fresh(machines[i]); t != nil {
			if c.State = MachineAnswers; t.Stop == nil {
				c.State = MachineLocked
			}
			if move := s.movedNow(t); move != nil {
				c.Released = moment(move.ReleasedAt)
			}
		} else if c.State == MachineAnswers {
			c.State = MachineSilent
		}
		if c.Custodian == 0 && m.Index != 0 {
			c.State = MachineReplaced
		}
		shown.Custodians = append(shown.Custodians, c)
	}
	slices.SortStableFunc(shown.Custodians, func(x, y CustodianShown) int {
		if (x.Custodian == 0) != (y.Custodian == 0) {
			return cmp.Compare(y.Custodian, x.Custodian)
		}
		return cmp.Compare(x.Custodian, y.Custodian)
	})
}

// movedNow is the move of the turn as a custodian that holds a place has it.
func (s *sight) movedNow(t *Told) *failover.MoveSeen {
	if !s.agreed || t.View.Ring == nil {
		return nil
	}
	return moved(t, s.turn)
}

// seconds is a length of time as the screen has it, to the millisecond.
func seconds(d time.Duration) float64 { return float64(d.Milliseconds()) / 1000 }

// moment is a time as the screen has it; 0 for none.
func moment(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixMilli()) / 1000
}

// points are thousandths of a point as points, to the hundredth.
func points(thousandths int) float64 { return math.Round(float64(thousandths)/10) / 100 }
