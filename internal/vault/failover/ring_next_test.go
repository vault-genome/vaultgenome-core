// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// goingOn is the operator's next policy of the ring p is of, as it stands
// before it is signed: of the serial after p's, it takes the ring up in turn,
// on the fleet server primary.
func goingOn(p Policy, turn uint64, primary uint32) Policy {
	began, fleet := p.RingBegan(), *p.Fleet
	fleet.Servers = slices.Clone(p.Fleet.Servers)
	fleet.Primary, fleet.GoesOn = primary, &GoesOn{PolicySerial: began.Serial, PolicySHA256: began.SHA256, Turn: turn}
	p.Schema, p.Signature, p.Serial, p.Fleet = "", nil, p.Serial+1, &fleet
	return p
}

// nextPolicy is goingOn, signed. edit, when given, changes it before it is.
func nextPolicy(t *testing.T, p Policy, turn uint64, primary uint32, edit func(*Policy)) Policy {
	t.Helper()
	next := goingOn(p, turn, primary)
	if edit != nil {
		edit(&next)
	}
	_, op := operatorKey(t)
	signed, err := Sign(next, op)
	must(t, err)
	return signed
}

// The operator signs the next policy after the one the ring goes round under:
// the ring goes on under it in the turn given, on the server the policy names
// as its primary. The same server may stand elsewhere in the next policy's
// order; and a policy after that one goes on with the same ring.
func TestPolicy_GoesOnWithTheRingOfThePolicyBefore(t *testing.T) {
	first, _ := ringPolicy(t)
	// after is a policy not signed yet, of the servers of p in the order given,
	// the primary its server of that number.
	after := func(p Policy, primary uint32, order ...uint32) Policy {
		next, fleet := p, Fleet{Primary: primary, Rule: p.Fleet.Rule}
		for i, n := range order {
			s, ok := p.FleetServer(n)
			if !ok {
				s = p.Fleet.Servers[0]
				newRingServer(t, "a-new-server", byte(0x40+n)).entry(&s)
			}
			s.Index = uint32(i + 1)
			fleet.Servers = append(fleet.Servers, s)
		}
		next.Schema, next.Signature, next.Serial, next.Fleet = "", nil, p.Serial+1, &fleet
		return next
	}
	began := first.RingBegan()
	second := after(first, 3, 1, 2, 3)
	must(t, second.GoOn(first, 5))
	if want := (GoesOn{PolicySerial: began.Serial, PolicySHA256: began.SHA256, Turn: 5}); second.Fleet.GoesOn == nil || *second.Fleet.GoesOn != want {
		t.Fatalf("the next policy goes on with %+v, want %+v", second.Fleet.GoesOn, want)
	}
	// In the turn the policy before took the ring up in, on its server 3, which
	// stands first in the policy after; and server 1 is taken out of the fleet.
	third := after(second, 1, 3, 2, 9)
	must(t, third.GoOn(second, 5))
	if third.RingBegan() != began || third.RingFrom() != 5 {
		t.Fatalf("the policy after the next goes on with the ring that began under %+v, in turn %d", third.RingBegan(), third.RingFrom())
	}

	one := testPolicy(newRingServer(t, "a-server", 0x77).key.Public())
	alone := one
	alone.Serial = first.Serial + 1
	for name, tc := range map[string]struct {
		next, before Policy
		turn         uint64
		want         string
	}{
		"a policy with one standby":            {alone, first, 0, "a policy that names a fleet to another that names one"},
		"after a policy with one standby":      {after(first, 1, 1, 2, 3), one, 0, "a policy that names a fleet to another that names one"},
		"a serial that is no higher":           {first, first, 0, "policy serial 7 is not after serial 7"},
		"a turn the ring has left":             {after(second, 3, 1, 2, 3), second, 4, "policy serial 8 took the ring up in turn 5, and it is not in turn 4"},
		"a primary past the fleet":             {after(first, 4, 1, 2, 3), first, 0, "fleet.primary 4 is none of the fleet's servers"},
		"on a server the ring never had":       {after(first, 3, 1, 2, 9), first, 2, "names no server with its sentinel"},
		"no move yet, and on another":          {after(first, 2, 1, 2, 3), first, 0, "in turn 0 the ring is on server 1 of policy serial 7; server 2 (b) is that policy's server 2"},
		"no move under the one before, and so": {after(second, 1, 1, 2, 3), second, 5, "in turn 5 the ring is on server 3 of policy serial 8"},
	} {
		was := tc.next.Fleet
		if err := tc.next.GoOn(tc.before, tc.turn); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		if tc.next.Fleet != was {
			t.Errorf("%s: refused, and the policy was changed", name)
		}
	}
}

// A policy says which ring it goes on with, and in which turn that ring is;
// one that does not say begins a ring, in turn 0, and is written without
// the member.
func TestPolicy_SaysWhichRingItGoesOnWith(t *testing.T) {
	first, _ := ringPolicy(t)
	in := sentinel.PolicyName{Serial: 7, SHA256: hex.EncodeToString(first.Digest())}
	if first.RingFrom() != 0 || first.RingBegan() != in || first.RingChain(2) != (sentinel.RingChain{Turn: 2, Began: in, Policy: in}) {
		t.Fatalf("a policy that begins a ring: from turn %d, begun under %+v", first.RingFrom(), first.RingBegan())
	}
	if raw := mustJSON(t, first); bytes.Contains(raw, []byte("goes_on")) {
		t.Fatalf("a policy that begins a ring says it goes on with one: %s", raw)
	}
	one := testPolicy(newRingServer(t, "a-server", 0x77).key.Public())
	if one.RingFrom() != 0 || one.RingBegan().Serial != one.Serial {
		t.Fatalf("a policy that names no fleet: from turn %d, %+v", one.RingFrom(), one.RingBegan())
	}

	opPub, op := operatorKey(t)
	second, err := Sign(goingOn(first, 3, 2), op)
	must(t, err)
	raw := mustJSON(t, second)
	if want := `"goes_on":{"policy_serial":7,"policy_sha256":"` + in.SHA256 + `","turn":3}`; !bytes.Contains(raw, []byte(want)) {
		t.Fatalf("a policy that goes on with a ring is written without %s: %s", want, raw)
	}
	second, err = Parse(raw, opPub, "operator-1")
	must(t, err)
	now := sentinel.PolicyName{Serial: 8, SHA256: hex.EncodeToString(second.Digest())}
	if second.RingFrom() != 3 || second.RingBegan() != in || second.RingChain(4) != (sentinel.RingChain{Turn: 4, Began: in, Policy: now}) {
		t.Fatalf("the next policy: from turn %d, begun under %+v", second.RingFrom(), second.RingBegan())
	}
	// The policy after that names the ring's first policy, and not the one
	// before it: a chain has one name for as long as the ring goes round.
	third := nextPolicy(t, second, 5, 1, nil)
	if third.Serial != 9 || third.RingFrom() != 5 || third.RingBegan() != in || third.RingChain(3).Name("sentinel-x") != first.RingChain(3).Name("sentinel-x") {
		t.Fatalf("the policy after it: serial %d, from turn %d, begun under %+v", third.Serial, third.RingFrom(), third.RingBegan())
	}

	// What it says of the ring is under the operator's signature.
	edited, fleet := second, *second.Fleet
	fleet.GoesOn = &GoesOn{PolicySerial: 7, PolicySHA256: in.SHA256, Turn: 2}
	edited.Fleet = &fleet
	if _, err := Parse(mustJSON(t, edited), opPub, "operator-1"); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("another turn put into a signed policy: %v", err)
	}
	for name, tc := range map[string]struct {
		edit func(*GoesOn)
		want string // empty: it is signed
	}{
		"with a ring of no policy":             {func(g *GoesOn) { g.PolicySerial = 0 }, "fleet.goes_on.policy_serial is 0"},
		"with a ring of its own":               {func(g *GoesOn) { g.PolicySerial = 8 }, "fleet.goes_on.policy_serial is 8: policy serial 8 goes on with a ring that began under a policy before it"},
		"with a ring of a later policy":        {func(g *GoesOn) { g.PolicySerial = 9 }, "fleet.goes_on.policy_serial is 9"},
		"with a policy named by no digest":     {func(g *GoesOn) { g.PolicySHA256 = "" }, "fleet.goes_on.policy_sha256"},
		"with a digest too short":              {func(g *GoesOn) { g.PolicySHA256 = in.SHA256[:12] }, "fleet.goes_on.policy_sha256"},
		"with a digest in capitals":            {func(g *GoesOn) { g.PolicySHA256 = strings.ToUpper(strings.Repeat("ab", 32)) }, "fleet.goes_on.policy_sha256"},
		"in a turn no ring comes to":           {func(g *GoesOn) { g.Turn = MaxTurn + 1 }, "fleet.goes_on.turn is 4294967297"},
		"in the last turn a policy may name":   {func(g *GoesOn) { g.Turn = MaxTurn }, ""},
		"in the turn the ring before it began": {func(g *GoesOn) { g.Turn = 0 }, ""},
	} {
		p := goingOn(first, 3, 2)
		tc.edit(p.Fleet.GoesOn)
		if _, err := Sign(p, op); (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("a policy that goes on %s: %v; want %q", name, err, tc.want)
		}
	}
}

// ringLog is a custodian's log of a ring, as a drill writes it.
type ringLog struct {
	t       *testing.T
	servers []ringServer
	events  []audit_event.AuditEvent
}

func (l *ringLog) add(kind audit_event.Kind, payload any) *ringLog {
	l.t.Helper()
	l.events = append(l.events, eventOf(l.t, len(l.events)+1, kind, payload))
	return l
}

// with is the log with what more writes after what it has.
func (l *ringLog) with(more func(*ringLog)) *ringLog {
	l.t.Helper()
	out := &ringLog{t: l.t, servers: l.servers, events: slices.Clone(l.events)}
	more(out)
	return out
}

func bundleOf(g uint64) string { return strings.Repeat(string(rune('a'+g)), 64) }

func (l *ringLog) inForce(p Policy) *ringLog {
	l.t.Helper()
	return l.add(audit_event.KindPolicyInForce, policyInForcePayload{PolicySerial: p.Serial, PolicySHA256: p.Digest()})
}

// held records that the custodian took its share of a generation the sentinel
// of a server sealed in a turn; of none, for a turn that is nil.
func (l *ringLog) held(p Policy, turn *uint64, server uint32, g uint64) *ringLog {
	l.t.Helper()
	return l.add(audit_event.KindKeyShareHeld, shareHeldPayload{PolicySerial: p.Serial, Sentinel: l.servers[server-1].id(), Turn: turn, Index: 1, Generation: g, KeyID: ids.KeyID(bundleOf(g)[:12])})
}

// stood records that a re-dealing put the custodian's share of a generation
// in force.
func (l *ringLog) stood(p Policy, turn *uint64, server uint32, g uint64) *ringLog {
	l.t.Helper()
	return l.add(audit_event.KindCustodySetChanged, replace.StoodPayload{PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()), Index: 1,
		Generations: []replace.RedealtGeneration{{Generation: g, KeyID: bundleOf(g)[:12], Sentinel: l.servers[server-1].id(), Turn: turn}}})
}

func (l *ringLog) decided(p Policy, id string, turn uint64, server uint32, at time.Time, edit func(*decidedPayload)) *ringLog {
	l.t.Helper()
	until := at.Add(p.Custody.DecisionLife())
	d := decidedPayload{Decision: DecisionFailover, PolicySerial: p.Serial, PolicySHA256: p.Digest(), DecisionID: ids.DecisionID(id), DecidedAt: at, TriggerAt: at,
		Turn: &turn, Server: server, OpenUntil: &until}
	if edit != nil {
		edit(&d)
	}
	return l.add(audit_event.KindFailoverDecided, d)
}

// released records that the custodian's share was released under a decision.
func (l *ringLog) released(id string) *ringLog {
	l.t.Helper()
	return l.add(audit_event.KindKeyReleaseAuthorized, map[string]any{"decision_id": id})
}

func (l *ringLog) restored(id string, g uint64) *ringLog {
	l.t.Helper()
	return l.add(audit_event.KindCrossCloudRestoreCompleted, restoredOn{DecisionID: id, Generation: g, BundleSHA256: bundleOf(g), RestoredAt: t0})
}

func (l *ringLog) closed(p Policy, id string, turn uint64, gaveUp *GaveUpStatement) *ringLog {
	l.t.Helper()
	return l.add(audit_event.KindFailoverNotCompleted, notCompletedPayload{DecisionID: ids.DecisionID(id), PolicySerial: p.Serial, PolicySHA256: p.Digest(), Turn: &turn, ClosedAt: t0, GaveUp: gaveUp})
}

// continued records the move of a turn to a server as done, from generation
// parent: under the custodian's own decision id, or by the words it followed
// where id is empty.
func (l *ringLog) continued(p Policy, id string, turn uint64, server uint32, parent uint64) *ringLog {
	l.t.Helper()
	c := continuedPayload{PolicySerial: p.Serial, PolicySHA256: p.Digest(), DecisionID: ids.DecisionID(id), Sentinel: l.servers[server-1].id(),
		Generation: parent + 1, BundleSHA256: bundleOf(parent + 1), ParentGeneration: parent, ParentBundleSHA256: bundleOf(parent), SealedAt: t0.Add(time.Minute), Turn: &turn, Server: server}
	if id == "" {
		c.FollowedBy = []FollowedWord{{Index: 1, Custodian: "custodian-1", WordSHA256: bytes.Repeat([]byte{1}, 32)}, {Index: 3, Custodian: "custodian-3", WordSHA256: bytes.Repeat([]byte{3}, 32)}}
	}
	return l.add(audit_event.KindChainContinued, c)
}

// moved is a move of a turn from its decision to its end.
func (l *ringLog) moved(p Policy, id string, turn uint64, server uint32, parent uint64) *ringLog {
	l.t.Helper()
	return l.decided(p, id, turn, server, t0, nil).released(id).restored(id, parent).continued(p, id, turn, server, parent)
}

// Under the operator's next policy a custodian reads the ring from its log in
// the turn the policy takes it up in, on the server the policy names, and
// counts the moves under this policy from there on: those before it are the
// ring's of the policies before.
func TestReadProgress_TheRingGoesOnUnderTheNextPolicy(t *testing.T) {
	first, servers := ringPolicy(t)
	log := (&ringLog{t: t, servers: servers}).inForce(first).held(first, turnOf(0), 1, 0).moved(first, "d-0", 0, 2, 0).held(first, turnOf(1), 2, 1).moved(first, "d-1", 1, 3, 1)
	log.held(first, turnOf(2), 3, 2)
	second := nextPolicy(t, first, 2, 3, nil)
	log.inForce(second)
	pr, err := ReadProgress(second, log.events)
	must(t, err)
	if r := pr.Ring; r == nil || r.Turn != 2 || r.Since != 2 || r.Primary != 3 || len(r.Moves) != 0 || pr.Open != nil || pr.Bound != nil || pr.Spent() {
		t.Fatalf("as the next policy takes the ring up: %+v, %+v", pr.Ring, pr)
	}
	for turn := range uint64(4) {
		if m := pr.Ring.moveOf(turn); m != nil {
			t.Fatalf("before any move under the policy, turn %d has %+v", turn, m)
		}
	}
	// The log as the policy before reads it, which its custodian has left.
	if _, err := ReadProgress(first, log.events); err == nil || !strings.Contains(err.Error(), "rollback refused") {
		t.Fatalf("the policy before, read from the log of a custodian that left it: %v", err)
	}

	log.decided(second, "d-2", 2, 1, t0, nil)
	if pr, err = ReadProgress(second, log.events); err != nil || pr.Open == nil || pr.Open.DecisionID != "d-2" || pr.Open.Server != 1 {
		t.Fatalf("the first decision under the policy: %+v, %v", pr, err)
	}
	log.released("d-2").restored("d-2", 2).continued(second, "d-2", 2, 1, 2).held(second, turnOf(3), 1, 3)
	log.continued(second, "", 3, 2, 3)
	pr, err = ReadProgress(second, log.events)
	must(t, err)
	if r := pr.Ring; r.Turn != 4 || r.Since != 2 || r.Primary != 2 || len(r.Moves) != 2 {
		t.Fatalf("after two moves under the policy: %+v", r)
	}
	for turn, want := range map[uint64]*Move{0: nil, 1: nil, 2: {Turn: 2, From: 3, To: 1, DecisionID: "d-2"}, 3: {Turn: 3, From: 1, To: 2}, 4: nil, 5: nil} {
		m := pr.Ring.moveOf(turn)
		if (m == nil) != (want == nil) || (m != nil && (m.Turn != want.Turn || m.From != want.From || m.To != want.To || m.DecisionID != want.DecisionID)) {
			t.Errorf("the move of turn %d is %+v, want %+v", turn, m, want)
		}
	}
	if err := CheckNotSpent(second, log.events); err != nil {
		t.Errorf("a turn still to be moved: %v", err)
	}

	// A record out of its turn is refused under this policy as under any.
	for name, tc := range map[string]struct {
		more func(*ringLog)
		want string
	}{
		"a move of a turn before the policy": {func(l *ringLog) { l.moved(second, "d-x", 1, 1, 1) }, "records the move of turn 1 as done; by the moves on this log before it, it is turn 2 that is to be moved"},
		"a move of a turn to come":           {func(l *ringLog) { l.decided(second, "d-x", 3, 1, t0, nil) }, "holds a decision of turn 3 (d-x"},
		"a decision of a turn before it":     {func(l *ringLog) { l.decided(second, "d-x", 1, 1, t0, nil) }, "holds decision d-x of turn 1"},
	} {
		taken := (&ringLog{t: t, servers: servers, events: slices.Clone(log.events[:slices.IndexFunc(log.events, func(e audit_event.AuditEvent) bool {
			return e.Kind == audit_event.KindPolicyInForce && bytes.Contains(e.Payload, []byte(`"policy_serial":8`))
		})+1])}).with(tc.more)
		if _, err := ReadProgress(second, taken.events); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

// What the operator says of the ring a custodian holds to its own log: a
// policy that begins the ring anew, takes it back to a turn it has left, or
// names another server as the primary of the turn it is in is refused by a
// custodian whose log says otherwise. One whose log has nothing of the ring,
// or has it in a turn before, takes the operator's word.
func TestReadProgress_HoldsTheNextPolicyToTheRingOnItsLog(t *testing.T) {
	first, servers := ringPolicy(t)
	empty := &ringLog{t: t, servers: servers}
	begun := empty.with(func(l *ringLog) { l.inForce(first).held(first, turnOf(0), 1, 0) })
	moved := begun.with(func(l *ringLog) { l.moved(first, "d-0", 0, 2, 0) })
	// Server 2 went on in turn 1 and dealt this custodian a share, and was lost
	// before the move was done on this log.
	lost := begun.with(func(l *ringLog) {
		l.decided(first, "d-0", 0, 2, t0, nil).released("d-0").restored("d-0", 0).held(first, turnOf(1), 2, 1).closed(first, "d-0", 0, nil)
	})
	elsewhere := lost.with(func(l *ringLog) { l.moved(first, "d-1", 0, 3, 0) })
	next := func(turn uint64, primary uint32) Policy { return nextPolicy(t, first, turn, primary, nil) }
	anew := nextPolicy(t, first, 0, 1, func(p *Policy) { p.Fleet.GoesOn = nil })
	third := nextPolicy(t, next(1, 2), 1, 2, nil)
	other := nextPolicy(t, first, 1, 2, func(p *Policy) { p.Fleet.GoesOn.PolicySHA256 = strings.Repeat("0d", 32) })
	of := func(i int) string { return servers[i-1].id() }
	for name, tc := range map[string]struct {
		log  *ringLog
		p    Policy
		want string // empty: the policy is taken
	}{
		"a log with nothing on it, a policy that goes on":       {empty, next(4, 3), ""},
		"a log with nothing on it, a policy that begins a ring": {empty, anew, ""},
		"a policy that ran and dealt nothing, one that begins":  {empty.with(func(l *ringLog) { l.inForce(first) }), anew, ""},
		"a policy that ran and dealt nothing, one that goes on": {empty.with(func(l *ringLog) { l.inForce(first) }), next(0, 1), ""},
		"the turn the ring is in, on its primary":               {begun, next(0, 1), ""},
		"the turn after a move, on the server it went to":       {moved, next(1, 2), ""},
		"a later turn, of moves this custodian was away for":    {moved, next(3, 1), ""},
		"the third policy of the ring":                          {moved.with(func(l *ringLog) { l.inForce(next(1, 2)) }), third, ""},
		"the third, by a custodian the second took in":          {empty.with(func(l *ringLog) { l.inForce(next(1, 2)).held(next(1, 2), turnOf(1), 2, 1) }), third, ""},
		"a move under the policy itself, which came to nothing": {begun.with(func(l *ringLog) { l.decided(first, "d-0", 0, 2, t0, nil).closed(first, "d-0", 0, nil) }), next(0, 1), ""},
		"the turn of a move whose server was lost":              {lost, next(0, 1), ""},
		"the turn that move led into, as the others have it":    {lost, next(1, 2), ""},
		"that turn, once the ring moved elsewhere":              {elsewhere, next(1, 3), ""},
		"that turn, on the server that was lost":                {elsewhere, next(1, 2), "as the primary of turn 1; by this custodian's log it is the server of sentinel " + of(3)},
		"a decision's record that does not decode":              {begun.with(func(l *ringLog) { l.add(audit_event.KindFailoverDecided, "?") }), next(0, 1), "audit event evt-3 does not decode"},
		"a turn a share shows, an alarm of the one before it declined": {begun.with(func(l *ringLog) {
			l.decided(first, "", 0, 0, t0, func(d *decidedPayload) { d.Decision = DecisionDeclined }).stood(first, turnOf(1), 2, 1)
		}), next(0, 1), "it is in turn 1, on the server of sentinel " + of(2)},
		"a turn it took a share in under the policy that has the ring there": {lost.with(func(l *ringLog) {
			l.inForce(next(1, 2)).held(next(1, 2), turnOf(1), 2, 2)
		}), nextPolicy(t, next(1, 2), 1, 3, nil), "as the primary of turn 1; by this custodian's log it is the server of sentinel " + of(2)},
		"a ring begun anew":                                   {begun, anew, "policy serial 8 begins a ring, and this custodian's log holds one: in turn 0 under policy serial 7 (audit event evt-2). Sign a policy that goes on with it"},
		"another server in the turn the ring is in":           {begun, next(0, 2), "has fleet server 2, of sentinel " + of(2) + ", as the primary of turn 0; by this custodian's log it is the server of sentinel " + of(1)},
		"the turn before the move that is done":               {moved, next(0, 1), "takes the ring up in turn 0; by this custodian's log it is in turn 1, on the server of sentinel " + of(2)},
		"the turn after a move, on another server":            {moved, next(1, 3), "as the primary of turn 1; by this custodian's log it is the server of sentinel " + of(2)},
		"the turn of a share it took, of no move on its log":  {begun.with(func(l *ringLog) { l.held(first, turnOf(2), 3, 4) }), next(1, 2), "it is in turn 2, on the server of sentinel " + of(3)},
		"the turn of a share a re-dealing put in force":       {begun.with(func(l *ringLog) { l.stood(first, turnOf(2), 3, 4) }), next(1, 2), "it is in turn 2, on the server of sentinel " + of(3)},
		"a ring that began after the one on the log":          {begun, nextPolicy(t, anew, 0, 1, nil), "goes on with the ring that began under policy serial 8, and this custodian's log holds one from before it: in turn 0 under policy serial 7"},
		"a ring begun under another policy of that serial":    {moved, other, "this custodian ran under another policy of that serial (audit event evt-1)"},
		"shares dealt under a policy with one standby":        {empty.with(func(l *ringLog) { l.held(first, nil, 1, 0) }), next(0, 1), "this custodian's log is of a deployment with one standby (audit event evt-1, under policy serial 7), and policy serial 8 names a fleet"},
		"shares a re-dealing left under one with one standby": {empty.with(func(l *ringLog) { l.stood(first, nil, 1, 0) }), anew, "this custodian's log is of a deployment with one standby"},
		"a share's record that does not decode":               {empty.with(func(l *ringLog) { l.add(audit_event.KindKeyShareHeld, "?") }), next(0, 1), "audit event evt-1 does not decode"},
		"a re-dealing's record that does not decode":          {empty.with(func(l *ringLog) { l.add(audit_event.KindCustodySetChanged, "?") }), next(0, 1), "audit event evt-1 does not decode"},
		"a continuation's record that does not decode":        {empty.with(func(l *ringLog) { l.add(audit_event.KindChainContinued, "?") }), next(0, 1), "audit event evt-1 does not decode"},
	} {
		pr, err := ReadProgress(tc.p, tc.log.events)
		switch {
		case tc.want == "" && (err != nil || pr.Ring.Turn != tc.p.RingFrom() || pr.Ring.Primary != tc.p.Fleet.Primary):
			t.Errorf("%s: %+v, %v; the policy was to be taken", name, pr.Ring, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(pr, Progress{})):
			t.Errorf("%s: %+v, %v; want %q", name, pr, err, tc.want)
		}
	}

	// And the other way round: the log of a ring's custodian is none of a
	// deployment with one standby.
	_, op := operatorKey(t)
	one := v3Policy(t, servers[0].key.Public())
	one.Serial = first.Serial + 1
	one, err := Sign(one, op)
	must(t, err)
	const want = "this custodian's log is of a ring (audit event evt-2, under policy serial 7), and policy serial 8 names one standby: the custodians of a deployment with one standby begin with directories of their own"
	if pr, err := ReadProgress(one, moved.events); err == nil || !strings.Contains(err.Error(), want) || !reflect.DeepEqual(pr, Progress{}) {
		t.Errorf("a policy with one standby on a ring's log: %+v, %v; want %q", pr, err, want)
	}
	if _, err := ReadProgress(one, empty.with(func(l *ringLog) { l.inForce(first).held(first, nil, 1, 0) }).events); err != nil {
		t.Errorf("a policy with one standby on the log of a deployment with one: %v", err)
	}
}

// A share released under a decision of the policy before binds its custodian
// under the next as it did: until the end of the life that decision was given,
// unless the server it went to said it gave the share up. No two servers hold
// shares of one custodian's in one turn, whatever policy each was released
// under.
func TestReadProgress_ADecisionOfThePolicyBeforeBinds(t *testing.T) {
	first, servers := ringPolicy(t)
	second := nextPolicy(t, first, 1, 2, nil)
	at := t0.Add(time.Hour)
	log := (&ringLog{t: t, servers: servers}).inForce(first).moved(first, "d-0", 0, 2, 0).held(first, turnOf(1), 2, 1)
	life := first.Custody.DecisionLife()
	gaveUp := &GaveUpStatement{Server: 3}
	bound := func(id string, until time.Time) *BoundDecision {
		return &BoundDecision{DecisionID: ids.DecisionID(id), PolicySerial: 7, Server: 3, Until: until}
	}
	for name, tc := range map[string]struct {
		more func(*ringLog)
		want *BoundDecision
	}{
		"left open, a share released under it":  {func(l *ringLog) { l.decided(first, "d-1", 1, 3, at, nil).released("d-1") }, bound("d-1", at.Add(life))},
		"left open, no share released under it": {func(l *ringLog) { l.decided(first, "d-1", 1, 3, at, nil) }, nil},
		"closed on no statement":                {func(l *ringLog) { l.decided(first, "d-1", 1, 3, at, nil).released("d-1").closed(first, "d-1", 1, nil) }, bound("d-1", at.Add(life))},
		"closed on the server's statement": {func(l *ringLog) {
			l.decided(first, "d-1", 1, 3, at, nil).released("d-1").closed(first, "d-1", 1, gaveUp)
		}, nil},
		"of a turn before the one it takes up": {func(l *ringLog) { l.decided(first, "d-1", 0, 3, at, nil).released("d-1") }, nil},
		"declined": {func(l *ringLog) {
			l.decided(first, "d-1", 1, 3, at, func(d *decidedPayload) { d.Decision = DecisionDeclined }).released("d-1")
		}, nil},
		"the one that stands open longest of two": {func(l *ringLog) {
			l.decided(first, "d-1", 1, 3, at.Add(time.Minute), nil).released("d-1").decided(first, "d-2", 1, 3, at, nil).released("d-2")
		}, bound("d-1", at.Add(time.Minute+life))},
	} {
		with := log.with(tc.more).inForce(second)
		pr, err := ReadProgress(second, with.events)
		must(t, err)
		if !reflect.DeepEqual(pr.Bound, tc.want) || pr.Open != nil || pr.Ring.Turn != 1 {
			t.Errorf("a decision of the policy before %s: bound by %+v, want %+v (open %+v)", name, pr.Bound, tc.want, pr.Open)
		}
	}

	// One whose record does not say until when it stands open is not counted
	// as over: the log is refused.
	silent := log.with(func(l *ringLog) {
		l.decided(first, "d-1", 1, 3, at, func(d *decidedPayload) { d.OpenUntil = nil }).released("d-1")
	})
	if _, err := ReadProgress(second, silent.events); err == nil || !strings.Contains(err.Error(), "records a move of turn 1 under policy serial 7, and not until when it stands open") {
		t.Errorf("a decision that does not say until when it stands open: %v", err)
	}

	// Under the next policy it binds the turn the policy takes the ring up in;
	// once the ring has moved on by the others, no more, and none after the
	// custodian decided under the policy itself, which it did when the first
	// had run out: a log that has it decide before that is none to go by.
	left := log.with(func(l *ringLog) { l.decided(first, "d-1", 1, 3, at, nil).released("d-1").inForce(second) })
	if pr, err := ReadProgress(second, left.with(func(l *ringLog) { l.continued(second, "", 1, 1, 1) }).events); err != nil || pr.Ring.Turn != 2 || pr.Bound != nil {
		t.Errorf("after the ring moved on: %+v, %v", pr, err)
	}
	later := at.Add(life)
	own := left.with(func(l *ringLog) {
		l.decided(second, "d-3", 1, 1, later, nil).released("d-3").closed(second, "d-3", 1, nil)
	})
	if pr, err := ReadProgress(second, own.events); err != nil || !reflect.DeepEqual(pr.Bound, &BoundDecision{DecisionID: "d-3", PolicySerial: 8, Server: 1, Until: later.Add(life)}) {
		t.Errorf("after a decision under the policy itself: %+v, %v", pr.Bound, err)
	}
	open := left.with(func(l *ringLog) { l.decided(second, "d-3", 1, 1, later, nil) })
	if pr, err := ReadProgress(second, open.events); err != nil || pr.Bound != nil || pr.Open == nil || pr.Open.DecisionID != "d-3" {
		t.Errorf("with a decision under the policy itself open: %+v, %v", pr, err)
	}
	// Under a third policy of the ring what stands open longest of both
	// policies before binds: the second's, taken when the first's had run out.
	third := nextPolicy(t, second, 1, 2, nil)
	both := left.with(func(l *ringLog) { l.decided(second, "d-3", 1, 1, later, nil).released("d-3").inForce(third) })
	if pr, err := ReadProgress(third, both.events); err != nil || !reflect.DeepEqual(pr.Bound, &BoundDecision{DecisionID: "d-3", PolicySerial: 8, Server: 1, Until: later.Add(life)}) {
		t.Errorf("what both policies before left: %+v, %v", pr.Bound, err)
	}
	early := left.with(func(l *ringLog) { l.decided(second, "d-3", 1, 1, later.Add(-time.Second), nil) })
	if _, err := ReadProgress(second, early.events); err == nil || !strings.Contains(err.Error(), "records decision d-3 of turn 1 while decision d-1 of that turn, under policy serial 7, bound this custodian: a share was released under it to fleet server 3, and it stood open until "+later.Format(time.RFC3339)) {
		t.Errorf("a decision under the policy itself while the one before bound: %v", err)
	}
}
