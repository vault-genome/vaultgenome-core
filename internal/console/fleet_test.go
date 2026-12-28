// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// cast is the custody of a fleet, and what each machine of it has to say: a
// test changes that, and looks at the fleet as a person's screen shows it.
// Whatever a machine says is signed by it, and by those it tells of, and
// taken as the console takes it.
type cast struct {
	t    *testing.T
	ring *fleettest.Ring
	pass FleetPass
	now  time.Time
	// says are the machines' answers, in the order of the pass, each a
	// second old: the reserve's tells of no ring. nil is no answer, and
	// state what the last question then came to, and policy the policy the
	// machine stands under, where that is another.
	says   [4]*says
	state  [4]MachineState
	policy [4]uint64
	// holds are the lists the silent ones are known to hold, and lacks says of
	// any that its record has no such list yet.
	holds [4]uint64
	lacks [4]bool
	// last is the operator's newest list the computer knows of.
	last *revocation.List
}

type says struct {
	as   uint32 // the place the machine says it holds
	ago  time.Duration
	ring *failover.RingSeen
	stop failover.StopSeen
}

// newCast is a fleet of three servers at work on the primary of that turn,
// the servers the ring went through named in order: every machine answers
// and holds the operator's first list, which stops nothing, and every
// custodian heard the primary two seconds before it did.
func newCast(t *testing.T, through ...uint32) *cast {
	t.Helper()
	return newCastOf(t, fleettest.NewRing(t, 3), through...)
}

// newCastOf is newCast for the fleet given: the ring went through those
// servers from the one its policy takes it up on.
func newCastOf(t *testing.T, ring *fleettest.Ring, through ...uint32) *cast {
	t.Helper()
	c := &cast{t: t, ring: ring, now: time.Now().UTC().Truncate(time.Second)}
	c.pass = passOf(t, c.ring)
	for i := range c.says {
		c.says[i] = &says{ago: time.Second}
		if i < 3 {
			c.says[i].as = uint32(i + 1)
			c.tells(i, through...)
			c.hears(i, 2*time.Second)
		}
	}
	c.lists(1, false, time.Hour, 0, 1, 2, 3)
	return c
}

// at is when machine i answered.
func (c *cast) at(i int) time.Time { return c.now.Add(-c.says[i].ago) }

// tells has custodian i tell of a ring that went through those servers: it
// is on the last, and each move ended an hour after the one before, the
// last an hour ago.
func (c *cast) tells(i int, through ...uint32) {
	c.says[i].ring = c.ring.Seen(c.at(i), c.now.Add(-time.Hour), through...)
}

// hears has custodian i tell of the primary's heartbeat of that long before
// it answered.
func (c *cast) hears(i int, ago time.Duration, edit ...func(h *sentinel.Heartbeat)) {
	r, at := c.says[i].ring, c.at(i).Add(-ago)
	r.Heartbeat, r.HeardAt = c.ring.Heartbeat(r.Primary, r.Turn, uint64(at.Unix()), at, edit...), at
}

// decides has custodian i decide the move of its turn to that server, that
// long before it answered, on a word of the primary 31 seconds older.
func (c *cast) decides(i int, to uint32, ago time.Duration) *failover.MoveSeen {
	r, at := c.says[i].ring, c.at(i).Add(-ago)
	r.Moving = &failover.MoveSeen{Turn: r.Turn, From: r.Primary, To: to, Trigger: failover.TriggerHeartbeatTimeout, SaidAt: at.Add(-31 * time.Second), DecidedAt: at}
	return r.Moving
}

// lists has the operator sign a list, and those machines hold it.
func (c *cast) lists(serial uint64, stop bool, ago time.Duration, holders ...int) {
	raw := c.ring.StopList(serial, stop, c.now.Add(-ago))
	for _, i := range holders {
		c.says[i].stop = failover.StopSeen{List: raw}
	}
	l, err := revocation.Parse(raw, c.ring.Operator.Public(), fleettest.OperatorKeyID)
	require.NoError(c.t, err)
	c.last = &l
}

// asked are the machines as the console has them.
func (c *cast) asked() []Asked {
	c.t.Helper()
	asked := make([]Asked, len(c.says))
	for i, m := range c.ring.Custody {
		asked[i].State, asked[i].Holds, asked[i].NotRecorded = c.state[i], c.holds[i], c.lacks[i]
		s := c.says[i]
		if s == nil {
			if asked[i].Policy = c.policy[i]; asked[i].State == "" {
				asked[i].State = MachineSilent
			}
			continue
		}
		told, err := c.pass.Take(c.view(i), m.SigningKeyID, c.question(i), c.at(i))
		require.NoError(c.t, err)
		if asked[i] = (Asked{Told: told, State: MachineAnswers, NotRecorded: c.lacks[i]}); told.Stop != nil {
			asked[i].Holds = told.Stop.Serial
		}
	}
	return asked
}

func (c *cast) question(i int) failover.ConsoleAsk {
	return failover.ConsoleAsk{Asker: strings.Repeat("ab", 32), Nonce: bytes.Repeat([]byte{byte(i + 1)}, NonceBytes)}
}

// view is what machine i answers, as it goes over the wire.
func (c *cast) view(i int) []byte {
	c.t.Helper()
	m, s := c.ring.Custody[i], c.says[i]
	me := m.Custodian
	me.Index = s.as
	v, err := failover.SignFleetView(c.ring.Policy, s.ring, s.stop, c.question(i), c.at(i), me, m.Sign)
	require.NoError(c.t, err)
	raw, err := failover.EncodeFleetView(v)
	require.NoError(c.t, err)
	return raw
}

func (c *cast) see() FleetShown {
	c.t.Helper()
	return c.pass.See(c.asked(), c.last, c.now)
}

// shows holds the state the screen is in, on that primary, and gives the
// rest to be looked at.
func (c *cast) shows(state FleetState, primary uint32) FleetShown {
	c.t.Helper()
	shown := c.see()
	require.Equal(c.t, state, shown.State, "%+v", shown)
	require.Equal(c.t, primary, shown.Primary)
	return shown
}

func (c *cast) unix(ago time.Duration) float64 { return moment(c.now.Add(-ago)) }

// A fleet at work, as every custodian tells of it: the primary, the servers
// with what the custodians count for them, which would be next, and who
// keeps the keys.
func TestSee_AFleetAtWork(t *testing.T) {
	c := newCast(t, 1)
	got := c.shows(FleetRunning, 1)
	parts := func(processor float64) *PartsShown {
		return &PartsShown{Copy: 40, Answer: 20, Headroom: 20, Processor: processor}
	}
	require.Equal(t, FleetShown{State: FleetRunning, Primary: 1, Next: 3, Needed: 2, FreshLimit: 60, LagLimit: 120, PolicyEnds: moment(c.ring.Policy.NotAfter), Policy: 7,
		Servers: []ServerShown{
			{Server: 1, Name: "server 1", Stands: Stands{Place: "cloud-1"}, Failed: failover.FilterPrimary},
			{Server: 2, Name: "server 2", Stands: Stands{Place: "cloud-2"}, Score: 92, Parts: parts(13), TookMillis: 7, Lag: 1.5, Quiet: 3},
			{Server: 3, Name: "server 3", Stands: Stands{Place: "cloud-3"}, Score: 93, Parts: parts(14), TookMillis: 7, Lag: 1.5, Quiet: 3}},
		Custodians: []CustodianShown{
			{Custodian: 1, Stands: Stands{Place: "site-1"}, State: MachineAnswers, Stop: true}, {Custodian: 2, Stands: Stands{Place: "site-2"}, State: MachineAnswers, Stop: true},
			{Custodian: 3, Stands: Stands{Place: "site-3"}, State: MachineAnswers, Stop: true}, {Stands: Stands{Place: "site-4"}, State: MachineAnswers, Stop: true}},
	}, got)

	// With one of the three custodians gone, and with the reserve, the fleet
	// is shown as well: two say all of it.
	c.says[0], c.says[3], c.state[3] = nil, nil, MachineClosed
	got = c.shows(FleetRunning, 1)
	require.Equal(t, MachineSilent, got.Custodians[0].State)
	require.Equal(t, MachineClosed, got.Custodians[3].State)
	require.Equal(t, uint32(3), got.Next)
}

// No machine is believed alone: one custodian that says another turn,
// another primary or other scores than the rest changes nothing on the
// screen.
func TestSee_OneCustodianIsNotBelievedAlone(t *testing.T) {
	c := newCast(t, 1, 3)
	want := c.see()
	liar := c.says[2]
	for name, lie := range map[string]func(){
		"another primary":            func() { c.tells(2, 1, 2); c.hears(2, time.Second) },
		"a turn to come":             func() { c.tells(2, 1, 3, 2); c.hears(2, time.Second) },
		"many turns to come":         func() { c.tells(2, 1, 3, 1, 2, 1, 2, 1, 2, 1, 2, 1); c.hears(2, time.Second) },
		"a turn that is over":        func() { c.tells(2, 1); c.hears(2, time.Second) },
		"a silence":                  func() { c.tells(2, 1, 3); c.hears(2, time.Hour) },
		"a primary never heard":      func() { c.tells(2, 1, 3) },
		"a move":                     func() { c.tells(2, 1, 3); c.hears(2, 2*time.Second); c.decides(2, 2, time.Second) },
		"a score for a server alone": func() { c.tells(2, 1, 3); c.hears(2, 2*time.Second); c.says[2].ring.Servers[1].Score = 100 },
		"a server that is not ready": func() {
			c.tells(2, 1, 3)
			c.hears(2, 2*time.Second)
			c.says[2].ring.Servers[0] = failover.ServerSeen{Server: 1, Failed: failover.FilterStatement}
		},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() { c.says[2] = liar }()
			c.says[2] = &says{as: 3, ago: time.Second, stop: liar.stop}
			lie()
			require.Equal(t, want, c.see())
		})
	}
	// Nor is one believed that says it holds another's place: a place has one
	// voice, that of the machine the primary's heartbeat names there.
	c.says[0], c.says[2] = nil, nil
	c.says[3].as = 1
	c.tells(3, 1, 3)
	c.hears(3, time.Second)
	c.shows(FleetUnreached, 0)
}

// A server's score is the median of the custodians' that are in the turn;
// one that is not ready to take the model has 0, and the reason most of them
// name. The next is the highest, and of two equal the first.
func TestSee_ScoresAreTheCustodiansTogether(t *testing.T) {
	c := newCast(t, 1)
	set := func(server int, by ...any) {
		for i, v := range by {
			s := failover.ServerSeen{Server: uint32(server), AskedAt: c.at(i).Add(-time.Duration(i+1) * time.Minute)}
			if reason, failed := v.(string); failed {
				s.Failed = reason
			} else {
				s.Score, s.Parts, s.TookMillis = v.(int), &failover.PartsSeen{Copy: 1000 * v.(int)}, int64(v.(int))
			}
			c.says[i].ring.Servers[server-1] = s
		}
	}
	set(2, 40, 80, 60)
	set(3, 60, 10, 90)
	got := c.see()
	require.Equal(t, []int{0, 60, 60}, []int{got.Servers[0].Score, got.Servers[1].Score, got.Servers[2].Score})
	require.Equal(t, int64(60), got.Servers[1].TookMillis, "with what the custodian whose score it is counted")
	require.Equal(t, uint32(2), got.Next)

	set(2, failover.FilterStatement, failover.FilterCopy, failover.FilterStatement)
	set(3, failover.FilterPlace, 50, failover.FilterPlace)
	got = c.see()
	require.Equal(t, failover.FilterStatement, got.Servers[1].Failed)
	require.Equal(t, 60.0, got.Servers[1].Quiet, "silent since the custodian that says so last had an answer of it")
	require.Equal(t, failover.FilterPlace, got.Servers[2].Failed)
	require.Zero(t, got.Next, "no server is ready")

	// Of two custodians the lower counts, as they rank the fleet.
	c.says[1] = nil
	c.says[2].ring.Servers[2] = c.says[0].ring.Servers[2]
	set(3, 40)
	c.says[2].ring.Servers[2].Score, c.says[2].ring.Servers[2].Failed, c.says[2].ring.Servers[2].Parts = 30, "", &failover.PartsSeen{Copy: 30000}
	require.Equal(t, 30, c.see().Servers[2].Score)
}

// The primary's silence is counted as the custodians count it to a move: as
// many as are needed have heard nothing for so long.
func TestSee_ThePrimaryIsSilent(t *testing.T) {
	c := newCast(t, 1)
	c.hears(0, 40*time.Second)
	require.Zero(t, c.shows(FleetRunning, 1).Limit, "one custodian does not hear it, and two do")
	c.hears(1, 21*time.Second)
	got := c.shows(FleetSilent, 1)
	require.Equal(t, []float64{21, 9, 30}, []float64{got.Elapsed, got.Wait, got.Limit})
	c.hears(2, 33*time.Second)
	require.Zero(t, c.shows(FleetSilent, 1).Wait, "two of the three have counted to the end")
	c.hears(0, 15*time.Second)
	c.hears(1, 15*time.Second)
	c.shows(FleetRunning, 1)
}

// After the operator's stop in the middle of a move nobody gives the key to
// another server while the one that had it may hold it: the screen counts
// down to the moment as many custodians as are needed decide again.
func TestSee_TheDecisionTheStopClosedBinds(t *testing.T) {
	c := newCast(t, 1)
	c.lists(3, false, time.Minute, 0, 1, 2, 3)
	for i, left := range []time.Duration{10 * time.Minute, 11 * time.Minute, 12 * time.Minute} {
		c.hears(i, 5*time.Minute)
		c.says[i].ring.BoundUntil = c.at(i).Add(left)
	}
	counts := func(state FleetState, wait, limit float64, bound bool) {
		t.Helper()
		got := c.shows(state, 1)
		require.Equal(t, []float64{wait, limit}, []float64{got.Wait, got.Limit})
		require.Equal(t, bound, got.Bound)
	}
	counts(FleetSilent, 660, 900, true)
	c.says[2].ring.BoundUntil = time.Time{} // it had released nothing
	counts(FleetSilent, 600, 900, true)
	c.says[1].ring.BoundUntil = c.at(1).Add(-time.Second)
	counts(FleetSilent, 0, 30, false)

	// A primary that said it was broken into is not waited for, and the key is.
	for i := range 2 {
		c.hears(i, 0, func(h *sentinel.Heartbeat) { h.Status = sentinel.StatusCompromised })
		c.says[i].ring.BoundUntil = c.at(i).Add(4 * time.Minute)
	}
	c.hears(2, 0, func(h *sentinel.Heartbeat) { h.Status = sentinel.StatusCompromised })
	counts(FleetAlarm, 240, 900, true)
	c.says[0].ring.BoundUntil = time.Time{}
	counts(FleetAlarm, 0, 0, false)

	// One that was shut down is left so, whatever binds.
	for i := range 3 {
		c.hears(i, time.Minute, func(h *sentinel.Heartbeat) { h.Status = sentinel.StatusStopped })
		c.says[i].ring.BoundUntil = c.at(i).Add(4 * time.Minute)
	}
	counts(FleetOff, 0, 0, false)
}

// A move is under way when as many custodians as are needed have decided it,
// and it is done when as many are in the next turn. Each of its steps is
// told by when the last of them came to it.
func TestSee_AMoveStepByStep(t *testing.T) {
	c := newCast(t, 1)
	for i := range 3 {
		c.hears(i, 32*time.Second)
	}
	c.decides(0, 3, time.Second)
	got := c.shows(FleetSilent, 1)
	require.Nil(t, got.Move, "one custodian decides nothing")

	c.decides(1, 3, 500*time.Millisecond)
	got = c.shows(FleetMoving, 1)
	require.Equal(t, uint32(3), got.Target)
	require.Equal(t, &MoveShown{From: 1, To: 3, Trigger: failover.TriggerHeartbeatTimeout, Said: c.unix(32500 * time.Millisecond), Chosen: c.unix(1500 * time.Millisecond)}, got.Move)
	require.Equal(t, 32.0, got.Elapsed, "since the primary's last word")
	require.Zero(t, got.Wait)
	require.Nil(t, got.Last)

	one, two := c.says[0].ring.Moving, c.says[1].ring.Moving
	one.ReleasedAt, two.ReleasedAt = c.at(0).Add(-400*time.Millisecond), time.Time{}
	got = c.see()
	require.Zero(t, got.Move.Released, "one share gives no key back")
	require.Equal(t, []float64{c.unix(1400 * time.Millisecond), 0}, []float64{got.Custodians[0].Released, got.Custodians[1].Released})
	two.ReleasedAt = c.at(1).Add(-300 * time.Millisecond)
	restored := c.now.Add(-1200 * time.Millisecond)
	one.RestoredAt, two.RestoredAt = restored, restored
	got = c.see()
	require.Equal(t, []float64{c.unix(1300 * time.Millisecond), moment(restored), 0}, []float64{got.Move.Released, got.Move.Restored, got.Move.Running})

	// One custodian has the new turn on its log, and the move is not done
	// before another has.
	c.tells(0, 1, 3)
	c.hears(0, time.Second)
	one.ContinuedAt = c.now.Add(-1100 * time.Millisecond)
	c.says[0].ring.Moves[0] = *one
	third := c.says[2]
	c.says[2] = nil
	c.shows(FleetMoving, 1) // two say it: one is in turn 0, and one has it behind it
	c.says[2] = third
	got = c.shows(FleetMoving, 1)
	require.Equal(t, moment(one.ContinuedAt), got.Move.Running)

	c.tells(1, 1, 3)
	c.hears(1, time.Second)
	two.ContinuedAt = one.ContinuedAt
	c.says[1].ring.Moves[0] = *two
	got = c.shows(FleetRunning, 3)
	require.Nil(t, got.Move)
	require.Equal(t, &MoveShown{From: 1, To: 3, Trigger: failover.TriggerHeartbeatTimeout, Said: c.unix(32500 * time.Millisecond), Chosen: c.unix(1500 * time.Millisecond),
		Released: c.unix(1300 * time.Millisecond), Restored: moment(restored), Running: moment(one.ContinuedAt)}, got.Last)
	require.Equal(t, moment(one.ContinuedAt), got.Since)
	require.Equal(t, uint32(2), got.Next)

	// The third followed them. It knows when the server went on, and no step
	// before; with the first two gone the steps they told of are not known.
	c.tells(2, 1, 3)
	c.hears(2, time.Second)
	c.says[2].ring.Moves[0] = failover.MoveSeen{Turn: 0, From: 1, To: 3, Trigger: failover.TriggerHeartbeatTimeout, ContinuedAt: one.ContinuedAt}
	c.says[0] = nil
	require.Equal(t, c.unix(1500*time.Millisecond), c.see().Last.Chosen, "the second decided last")
	c.says[1].ring.Moves[0] = c.says[2].ring.Moves[0]
	require.Equal(t, &MoveShown{From: 1, To: 3, Trigger: failover.TriggerHeartbeatTimeout, Running: moment(one.ContinuedAt)}, c.see().Last)
}

// Custodians that decided a move to different servers have not moved the
// model yet, and the screen names no server it goes to; it names the one two
// of them are for.
func TestSee_AMoveNamesTheServerTheCustodiansAgreeOn(t *testing.T) {
	c := newCast(t, 1)
	c.decides(0, 2, time.Second)
	c.decides(1, 3, time.Second)
	require.Zero(t, c.shows(FleetMoving, 1).Target)
	c.decides(2, 3, 0)
	require.Equal(t, uint32(3), c.shows(FleetMoving, 1).Target)
	require.Equal(t, c.unix(2*time.Second), c.see().Move.Chosen, "when the second of them had decided")
	c.says[2].ring.Moving.Trigger = failover.TriggerCompromise
	require.Equal(t, failover.TriggerCompromise, c.see().Move.Trigger, "the report is what the silence came of")
}

func halted(under uint64) func(h *sentinel.Heartbeat) {
	return func(h *sentinel.Heartbeat) {
		h.Status, h.StopSerial, h.Halt = sentinel.StatusStopped, under, &sentinel.Halt{Reason: sentinel.HaltOperator}
	}
}

// The operator's stop is shown as what it is: signed, and on its way to the
// primary; in force, when the primary's own sentinel says it stopped under
// that list; lifted, and the primary not back; and over.
func TestSee_TheOperatorsStop(t *testing.T) {
	c := newCast(t, 1)
	c.lists(4, false, time.Hour, 0, 1, 2, 3)
	require.False(t, c.shows(FleetRunning, 1).StopAll)

	c.lists(5, true, 2*time.Second, 1)
	got := c.shows(FleetStopping, 1)
	require.True(t, got.StopAll)
	require.Equal(t, 2.0, got.Elapsed)
	require.Equal(t, []bool{false, true, false, false}, []bool{got.Custodians[0].Stop, got.Custodians[1].Stop, got.Custodians[2].Stop, got.Custodians[3].Stop})
	c.hears(0, time.Second, halted(4))
	require.Equal(t, uint64(4), c.shows(FleetStopping, 1).Under)
	c.hears(0, time.Second, halted(5))
	c.shows(FleetStopped, 1)

	// It is the newest heartbeat that counts, whoever tells of it.
	c.hears(1, 3*time.Second)
	c.hears(2, 3*time.Second)
	c.shows(FleetStopped, 1)

	c.lists(6, false, 3*time.Second, 0, 1, 2)
	got = c.shows(FleetResuming, 1)
	require.False(t, got.StopAll)
	require.Equal(t, 3.0, got.Elapsed)
	c.hears(0, 0, func(h *sentinel.Heartbeat) { h.StopSerial = 6 })
	c.shows(FleetRunning, 1)

	// A list that revokes the server's software stops that server, and there
	// is no stop of the fleet to lift.
	c.hears(0, 0, halted(6))
	c.shows(FleetRevoked, 1)
	// The primary stands under a list that no machine here has told of.
	c.hears(0, 0, halted(7))
	require.Equal(t, uint64(7), c.shows(FleetStopped, 1).Under)
	c.last = nil
	c.shows(FleetStopped, 1)
}

// A primary lost before it heard of the stop says nothing of it. The model
// stopped all the same: it goes on only on the custodians' words, and not
// for longer than the lease after the last. The screen says so when the
// custodians hold the stop, move nothing, and too few of them have heard the
// primary within the lease to have kept it at work.
func TestSee_AStopOfAPrimaryThatIsLost(t *testing.T) {
	stopped := func(edit func(c *cast)) FleetState {
		c := newCast(t, 1)
		for i := range 3 {
			c.hears(i, 21*time.Second)
		}
		c.lists(5, true, 2*time.Second, 0, 1, 2)
		edit(c)
		return c.see().State
	}
	require.Equal(t, FleetStopped, stopped(func(*cast) {}))
	require.Equal(t, FleetStopped, stopped(func(c *cast) { c.hears(2, time.Second) }), "one custodian's word keeps no primary at work")
	require.Equal(t, FleetStopping, stopped(func(c *cast) { c.hears(1, 20*time.Second); c.hears(2, time.Second) }), "two may have")
	require.Equal(t, FleetStopping, stopped(func(c *cast) { c.says[1].stop, c.says[2].stop = c.says[3].stop, c.says[3].stop }), "two do not hold the stop")
	require.Equal(t, FleetStopping, stopped(func(c *cast) { c.decides(2, 2, time.Second) }), "a move is not closed yet")
	require.Equal(t, FleetStopping, stopped(func(c *cast) { c.says[0] = nil; c.hears(2, time.Second) }), "the one that is gone may have heard it")
	require.Equal(t, FleetStopped, stopped(func(c *cast) { c.says[0] = nil }))
}

// What the primary's own sentinel says last: that it found the model's
// server broken into, or that it was shut down there.
func TestSee_WhatThePrimarySaysLast(t *testing.T) {
	c := newCast(t, 1)
	c.hears(1, 0, func(h *sentinel.Heartbeat) { h.Status = sentinel.StatusCompromised })
	c.shows(FleetAlarm, 1)
	c.decides(0, 2, 0)
	c.decides(1, 2, 0)
	c.shows(FleetMoving, 1)

	c = newCast(t, 1)
	for i := range 3 {
		c.hears(i, time.Minute, func(h *sentinel.Heartbeat) { h.Status = sentinel.StatusStopped })
	}
	got := c.shows(FleetOff, 1)
	require.Equal(t, []float64{60, 0, 0}, []float64{got.Elapsed, got.Wait, got.Limit}, "the custodians leave it so")

	c.ring = fleettest.NewRing(t, 3, func(p *failover.Policy) { p.Triggers.StoppedGraceSeconds = 600 })
	c.pass = passOf(t, c.ring)
	c.lists(1, false, time.Hour, 0, 1, 2, 3)
	for i := range 3 {
		c.hears(i, time.Minute, func(h *sentinel.Heartbeat) { h.Status = sentinel.StatusStopped })
	}
	got = c.shows(FleetOff, 1)
	require.Equal(t, []float64{60, 540, 600}, []float64{got.Elapsed, got.Wait, got.Limit})
}

// Before the ring has begun, and before the first heartbeat of a turn.
func TestSee_BeforeTheFirstHeartbeat(t *testing.T) {
	c := newCast(t, 1)
	unheard := func() {
		for i := range 3 {
			c.says[i].ring.Heartbeat, c.says[i].ring.HeardAt = nil, time.Time{}
		}
	}
	unheard()
	c.shows(FleetWaiting, 1)

	// After a move the silence counts from when the model went on there.
	c = newCast(t, 1, 2)
	unheard()
	for i := range 3 {
		c.says[i].ring.Moves[0].ContinuedAt = c.now.Add(-5 * time.Second)
	}
	c.shows(FleetRunning, 2)
	for i := range 3 {
		c.says[i].ring.Moves[0].ContinuedAt = c.now.Add(-26 * time.Second)
	}
	got := c.shows(FleetSilent, 2)
	require.Equal(t, []float64{25, 5, 30}, []float64{got.Elapsed, got.Wait, got.Limit})
}

// Under the operator's next policy the ring goes on in the turn it is in, on
// the server that policy names its primary: the screen waits for a first word
// there, and tells of no move before the policy — a custodian tells of none.
// Until its daemon is started under the policy the sentinel speaks under the
// one before, and the custodians hear it; whoever held their places then, the
// policy names who holds them now. The moves under the policy are told as ever.
func TestSee_UnderTheNextPolicyTheRingGoesOn(t *testing.T) {
	c := newCastOf(t, fleettest.NewRing(t, 3, func(p *failover.Policy) {
		p.Fleet.Primary = 2
		p.Fleet.GoesOn = &failover.GoesOn{PolicySerial: 5, PolicySHA256: strings.Repeat("05", 32), Turn: 4}
	}), 2)
	for i := range 3 {
		require.EqualValues(t, 4, c.says[i].ring.Turn)
		c.says[i].ring.Heartbeat, c.says[i].ring.HeardAt = nil, time.Time{}
	}
	got := c.shows(FleetWaiting, 2)
	require.EqualValues(t, 4, got.Turn)
	require.Nil(t, got.Last)
	require.Zero(t, got.Since)

	before := func(h *sentinel.Heartbeat) {
		h.Status, h.Custody.PolicySerial, h.Custody.PolicySHA256 = sentinel.StatusStopped, 6, strings.Repeat("06", 32)
		h.Custody.Holders[2].Custodian = "custodian-of-old"
	}
	c.hears(0, 3*time.Second, before)
	got = c.shows(FleetOff, 2)
	require.Equal(t, uint32(3), got.Custodians[2].Custodian, "whoever held the places under that policy")
	require.Nil(t, got.Last)

	// Its daemon started again it speaks on under this policy, and one
	// custodian heard that already.
	c.hears(1, time.Second)
	c.shows(FleetRunning, 2)

	for i := range 3 {
		c.tells(i, 2, 3)
		c.hears(i, time.Second)
	}
	got = c.shows(FleetRunning, 3)
	require.EqualValues(t, 5, got.Turn)
	require.Equal(t, []uint32{2, 3}, []uint32{got.Last.From, got.Last.To})
	require.Equal(t, moment(c.says[0].ring.Moves[0].ContinuedAt), got.Since)
}

// With fewer custodians than are needed the screen says that it cannot tell,
// and shows no server as the primary; and so when they do not agree.
func TestSee_TooFewToTell(t *testing.T) {
	c := newCast(t, 1)
	c.says[0], c.says[2] = nil, nil
	got := c.shows(FleetUnreached, 0)
	require.Equal(t, []uint32{0, 0}, []uint32{got.Next, got.Target})
	require.Equal(t, []int{0, 0, 0}, []int{got.Servers[0].Score, got.Servers[1].Score, got.Servers[2].Score})
	require.Equal(t, "", got.Servers[0].Failed)
	require.Equal(t, MachineAnswers, got.Custodians[1].State)

	// An answer counts for ten seconds.
	c = newCast(t, 1)
	for i := range 3 {
		c.says[i].ago = AnswerKept
	}
	c.shows(FleetRunning, 1)
	c.says[0].ago, c.says[1].ago = AnswerKept+time.Millisecond, AnswerKept+time.Millisecond
	require.Equal(t, MachineSilent, c.shows(FleetUnreached, 0).Custodians[0].State)
	// So does not one from after now: this computer's clock was set back.
	c.says[0].ago, c.says[1].ago = -time.Millisecond, 0
	require.Equal(t, MachineSilent, c.shows(FleetRunning, 1).Custodians[0].State)

	// Two went on, and not to one server: they agree on turn 0, on server 1,
	// and that is over for both.
	c = newCast(t, 1)
	c.says[0] = nil
	c.tells(1, 1, 2)
	c.tells(2, 1, 3)
	c.shows(FleetSplit, 0)
	c.tells(2, 1, 3, 2)
	c.shows(FleetSplit, 0)
}

// Where too few tell of the ring, the screen says what most of them came to:
// they stand under another policy, they do not know this person, or cannot take
// the pass they were given, or the first question to them is under way.
func TestSee_WhyTooFewTell(t *testing.T) {
	for want, state := range map[FleetState]MachineState{FleetOtherPolicy: MachineOtherPolicy, FleetClosed: MachineClosed, FleetPassUntaken: MachinePassUntaken, FleetUnreached: MachineBusy, FleetAsking: MachineAsking} {
		c := newCast(t, 1)
		c.says[1], c.says[2] = nil, nil
		c.state[1], c.state[2], c.policy[1], c.policy[2] = state, state, 8, 6
		got := c.shows(want, 0)
		require.Equal(t, []uint64{7, 0, 8, 6}, []uint64{got.Policy, got.Custodians[0].Policy, got.Custodians[1].Policy, got.Custodians[2].Policy})
		require.Equal(t, []MachineState{MachineAnswers, state, state}, []MachineState{got.Custodians[0].State, got.Custodians[1].State, got.Custodians[2].State})
		// One of them alone is one that is missing.
		c = newCast(t, 1)
		c.says[1], c.state[1] = nil, state
		c.shows(FleetRunning, 1)
		c.says[2], c.state[2] = nil, MachineSilent
		if want != FleetAsking {
			want = FleetUnreached
		}
		c.shows(want, 0)
	}
}

// A machine that can read no stop list releases nothing, and is shown as
// that. What it tells of the ring counts.
func TestSee_ACustodianThatCanReadNoStopList(t *testing.T) {
	c := newCast(t, 1)
	c.says[0] = nil
	c.says[2].stop = failover.StopSeen{Error: "no such file"}
	got := c.shows(FleetRunning, 1).Custodians[2]
	require.Equal(t, MachineLocked, got.State)
	require.False(t, got.Stop)
}

// Which custodians have the operator's last list is told also of those that
// tell of no fleet: a stop reaches one that stands under another policy, and
// one that took it may be silent since.
func TestSee_WhoHasTheStop(t *testing.T) {
	c := newCast(t, 1)
	c.lists(3, true, time.Second, 0)
	c.says[1], c.state[1], c.policy[1], c.holds[1] = nil, MachineOtherPolicy, 8, 3
	c.says[2], c.holds[2] = nil, 2
	shown := c.shows(FleetUnreached, 0)
	require.True(t, shown.StopAll)
	require.Equal(t, []bool{true, true, false, false}, []bool{shown.Custodians[0].Stop, shown.Custodians[1].Stop, shown.Custodians[2].Stop, shown.Custodians[3].Stop})
	require.Equal(t, uint64(8), shown.Custodians[1].Policy)
	// That it is on no record yet is told of those that go by it.
	c.lacks = [4]bool{true, false, true, true}
	shown = c.see()
	require.Equal(t, []bool{true, false, false, false}, []bool{shown.Custodians[0].NotRecorded, shown.Custodians[1].NotRecorded, shown.Custodians[2].NotRecorded, shown.Custodians[3].NotRecorded})
	c.last = nil
	require.False(t, c.see().Custodians[0].Stop, "of no list")
}

// A custodian that was replaced is shown as that, and the machine of the
// reserve that took its place speaks for it: the primary's sentinel names
// who holds each place in every heartbeat.
func TestSee_AReplacedCustodian(t *testing.T) {
	c := newCast(t, 1)
	c.says[3].as = 3
	c.tells(3, 1)
	holders := func(h *sentinel.Heartbeat) { h.Custody.Holders[2].Custodian = "reserve-1" }
	c.hears(0, time.Second, holders)
	c.hears(3, 2*time.Second, holders)
	c.says[1] = nil
	c.tells(2, 1, 2) // the one replaced, which has not heard of it
	got := c.shows(FleetRunning, 1)
	require.Equal(t, []CustodianShown{
		{Custodian: 1, Stands: Stands{Place: "site-1"}, State: MachineAnswers, Stop: true}, {Custodian: 2, Stands: Stands{Place: "site-2"}, State: MachineSilent},
		{Custodian: 3, Stands: Stands{Place: "site-4"}, State: MachineAnswers, Stop: true}, {Stands: Stands{Place: "site-3"}, State: MachineReplaced, Stop: true}}, got.Custodians)

	// A heartbeat that names holders no policy has breaks no screen.
	c = newCast(t, 1)
	c.hears(0, 0, func(h *sentinel.Heartbeat) {
		h.Custody.Holders = append(h.Custody.Holders, sentinel.Holder{Index: 4, Custodian: "nobody"})
	})
	c.shows(FleetRunning, 1)
	c.hears(0, 0, func(h *sentinel.Heartbeat) { h.Custody.Holders[1].Custodian = "nobody" })
	got = c.shows(FleetRunning, 1)
	require.Len(t, got.Custodians, 4)
	require.Equal(t, CustodianShown{Stands: Stands{Place: "site-2"}, State: MachineReplaced, Stop: true}, got.Custodians[2])
}

// An answer is taken whole: under the machine's key, to the question it was
// asked, and with what it tells of others under theirs.
func TestTake_Refusals(t *testing.T) {
	c, other := newCast(t, 1), newCast(t, 1)
	first := c.ring.Custody[0].SigningKeyID
	_, err := c.pass.Take(c.view(0), first, c.question(1), c.now)
	require.ErrorContains(t, err, "answers another question")
	_, err = c.pass.Take(c.view(1), first, c.question(1), c.now)
	require.ErrorContains(t, err, "the view is of")
	_, err = c.pass.Take(other.view(0), first, c.question(0), c.now)
	require.ErrorContains(t, err, "does not verify under the key of custodian-1")

	later := c.ring.Policy
	later.Serial++
	v, err := failover.SignFleetView(later, c.says[0].ring, c.says[0].stop, c.question(0), c.now, c.ring.Custody[0].Custodian, c.ring.Custody[0].Sign)
	require.NoError(t, err)
	raw, err := failover.EncodeFleetView(v)
	require.NoError(t, err)
	_, err = c.pass.Take(raw, first, c.question(0), c.now)
	var under *failover.OtherPolicyError
	require.ErrorAs(t, err, &under)
	require.Equal(t, uint64(8), under.PolicySerial)
	require.Equal(t, c.says[0].stop, under.Stop)

	c.says[0].ring.Heartbeat = other.says[0].ring.Heartbeat
	_, err = c.pass.Take(c.view(0), first, c.question(0), c.now)
	require.ErrorContains(t, err, "the heartbeat custodian-1 tells of")
	c.hears(0, time.Second)
	c.says[0].stop = failover.StopSeen{List: other.ring.StopList(9, true, c.now)}
	_, err = c.pass.Take(c.view(0), first, c.question(0), c.now)
	require.ErrorContains(t, err, "the stop list custodian-1 holds")

	c.lists(9, true, 0, 0)
	told, err := c.pass.Take(c.view(0), first, c.question(0), c.now)
	require.NoError(t, err)
	require.Equal(t, uint64(9), told.Stop.Serial)
	require.Equal(t, sentinel.StatusWatching, told.Heartbeat.Status)
	require.Equal(t, c.now, told.At)
	c.says[0].stop = failover.StopSeen{Error: "no such file"}
	told, err = c.pass.Take(c.view(0), first, c.question(0), c.now)
	require.NoError(t, err)
	require.Nil(t, told.Stop)
}
