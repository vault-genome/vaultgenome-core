// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// The operator's next policy of a ring that goes round (ADR 0044, decision
// 2). A fleet is changed by a signature: a server taken in or out, a new
// image, another rule, a policy whose time runs out. The machines are started
// under the next policy one after another, and the ring goes on under it from
// the turn it is in: the policy says which ring that is and which turn
// (Fleet.GoesOn), and the turns are numbered on. So the chain of a turn is one
// chain under every policy the turn stood under. Its sentinel seals on where
// it was, what a custodian holds of it under the policy before it holds under
// this one, and a move under this policy releases it.
//
// What the operator says of the ring a custodian holds to its own log
// (takesUp), as it holds everything else: a policy that takes the ring back to
// a turn it has left, or that has another server as the primary of the turn it
// is in, is refused by whoever that log says otherwise to.

// GoesOn names the ring a policy goes on with.
type GoesOn struct {
	// PolicySerial and PolicySHA256 (hex) name the policy the ring began
	// under: the first of those it has gone round under.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Turn is the turn the ring is in. Its primary is Fleet.Primary.
	Turn uint64 `json:"turn"`
}

// MaxTurn bounds the turn a policy says its ring is in: far above what a ring
// that moves comes to, and a number every reader of a policy counts exactly.
const MaxTurn = 1 << 32

func (g GoesOn) validate(serial uint64) error {
	switch {
	case g.PolicySerial == 0 || g.PolicySerial >= serial:
		return fmt.Errorf("failover: fleet.goes_on.policy_serial is %d: policy serial %d goes on with a ring that began under a policy before it", g.PolicySerial, serial)
	case !digestRE.MatchString(g.PolicySHA256):
		return errors.New("failover: fleet.goes_on.policy_sha256 is the digest of the policy the ring began under: 64 hex digits, lower case")
	case g.Turn > MaxTurn:
		return fmt.Errorf("failover: fleet.goes_on.turn is %d: a ring is in a turn up to %d", g.Turn, uint64(MaxTurn))
	}
	return nil
}

// RingFrom is the turn this policy takes its ring up in: turn 0 for a ring
// that begins with it, and for one that goes on the turn it is in. 0 for a
// policy that names no fleet.
func (p Policy) RingFrom() uint64 {
	if p.Fleet == nil || p.Fleet.GoesOn == nil {
		return 0
	}
	return p.Fleet.GoesOn.Turn
}

// RingBegan names the policy this policy's ring began under: this one, or the
// one it says (Fleet.GoesOn).
func (p Policy) RingBegan() sentinel.PolicyName {
	if p.Fleet != nil && p.Fleet.GoesOn != nil {
		return sentinel.PolicyName{Serial: p.Fleet.GoesOn.PolicySerial, SHA256: p.Fleet.GoesOn.PolicySHA256}
	}
	return p.name()
}

// name is how a record names this policy.
func (p Policy) name() sentinel.PolicyName {
	return sentinel.PolicyName{Serial: p.Serial, SHA256: hex.EncodeToString(p.Digest())}
}

// GoOn has p, a policy the operator has not signed yet, go on with the ring
// that goes round under the policy before it and is in the turn given, on the
// server p names as its primary. That is one whose sentinel the policy before
// names too — it alone holds the chain the ring goes on in —, and in the turn
// that policy took the ring up in, its own primary. Whether the ring is where
// the operator says, each custodian holds to its own log.
func (p *Policy) GoOn(before Policy, turn uint64) error {
	switch {
	case p.Fleet == nil || before.Fleet == nil:
		return errors.New("failover: a ring goes on from a policy that names a fleet to another that names one")
	case p.Serial <= before.Serial:
		return fmt.Errorf("failover: policy serial %d is not after serial %d, whose ring it is to go on with", p.Serial, before.Serial)
	case turn < before.RingFrom():
		return fmt.Errorf("failover: policy serial %d took the ring up in turn %d, and it is not in turn %d", before.Serial, before.RingFrom(), turn)
	}
	on, ok := p.FleetServer(p.Fleet.Primary)
	if !ok {
		return fmt.Errorf("failover: fleet.primary %d is none of the fleet's servers", p.Fleet.Primary)
	}
	_, sid := on.SentinelKey()
	was, _ := before.FleetServer(before.serverOf(sid))
	switch {
	case was.Index == 0:
		return fmt.Errorf("failover: the ring cannot be on server %d (%s): policy serial %d names no server with its sentinel %s, and the ring goes on where it is. Name the server it is on, and take that one out after the ring has left it", on.Index, on.Label, before.Serial, sid)
	case turn == before.RingFrom() && was.Index != before.Fleet.Primary:
		return fmt.Errorf("failover: in turn %d the ring is on server %d of policy serial %d; server %d (%s) is that policy's server %d", turn, before.Fleet.Primary, before.Serial, on.Index, on.Label, was.Index)
	}
	began, fleet := before.RingBegan(), *p.Fleet
	fleet.GoesOn = &GoesOn{PolicySerial: began.Serial, PolicySHA256: began.SHA256, Turn: turn}
	p.Fleet = &fleet
	return nil
}

// RingChain is the chain of a turn of the ring as this policy counts it: what
// the sentinel of that turn's primary seals and says in it, under this policy
// and under those before it the ring has gone round under.
func (p Policy) RingChain(turn uint64) sentinel.RingChain {
	return sentinel.RingChain{Turn: turn, Began: p.RingBegan(), Policy: p.name()}
}

// ringOnLog is where a custodian's own log has the ring under the policies
// before the one it is read for: the latest turn it shows, and the sentinel in
// force in it. Shown by a share it took of a generation that sentinel sealed
// in that turn, or that a re-dealing put in force for it, or by a move it has
// as done, which is the turn after it. What a policy says is not among them:
// one signed by mistake leaves nothing here that would hold the next to it.
// Nor is a share of the turn a move of its own leads into: a custodian takes
// it from the server the move goes to before the move is done on its log, and
// that server may be lost before it ever is.
type ringOnLog struct {
	turn     uint64
	sentinel string
	serial   uint64
	by       ids.AuditEventID
}

// ringBefore reads ringOnLog. Nil when the log shows no ring before this
// policy. A log that shows a chain under a policy that named no fleet is of no
// ring: an error.
func (p Policy) ringBefore(events []audit_event.AuditEvent) (*ringOnLog, error) {
	into, err := movesInto(events)
	if err != nil {
		return nil, err
	}
	var at *ringOnLog
	err = p.chainsShown(events, func(c chainShown) error {
		switch {
		case c.turn == nil:
			return fmt.Errorf("failover: this custodian's log is of a deployment with one standby (audit event %s, under policy serial %d), and policy serial %d names a fleet: the custodians of a fleet begin with directories of their own", c.by, c.serial, p.Serial)
		case !c.moved && into[turnUnder{c.serial, *c.turn}]:
			// The move into that turn says where the ring is, once it is done.
		case at == nil || *c.turn > at.turn:
			at = &ringOnLog{turn: *c.turn, sentinel: c.sentinel, serial: c.serial, by: c.by}
		}
		return nil
	})
	return at, err
}

// turnUnder is a turn as a policy of a serial has it.
type turnUnder struct{ serial, turn uint64 }

// movesInto are the turns this custodian decided a move into, each under the
// policy of its decision, whether or not the move was done.
func movesInto(events []audit_event.AuditEvent) (map[turnUnder]bool, error) {
	out := map[turnUnder]bool{}
	for _, e := range events {
		if e.Kind != audit_event.KindFailoverDecided {
			continue
		}
		var d decidedPayload
		if json.Unmarshal(e.Payload, &d) != nil {
			return nil, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if d.Decision == DecisionFailover && d.Turn != nil {
			out[turnUnder{d.PolicySerial, *d.Turn + 1}] = true
		}
	}
	return out, nil
}

// noRingOn holds a policy that names one standby to the custodian's own log,
// as ringBefore holds one that names a fleet: a log that shows a chain of a
// ring's under a policy before is no log of a deployment with one standby.
func (p Policy) noRingOn(events []audit_event.AuditEvent) error {
	return p.chainsShown(events, func(c chainShown) error {
		if c.turn == nil {
			return nil
		}
		return fmt.Errorf("failover: this custodian's log is of a ring (audit event %s, under policy serial %d), and policy serial %d names one standby: the custodians of a deployment with one standby begin with directories of their own", c.by, c.serial, p.Serial)
	})
}

// chainShown is a chain as one record of a custodian's log shows it: the
// policy the record was made under, the sentinel, and the turn under a policy
// that named a fleet.
type chainShown struct {
	by       ids.AuditEventID
	serial   uint64
	sentinel string
	turn     *uint64
	// moved says that the record is of the move, or the failover, the chain
	// went on by. It is of a share this custodian holds otherwise, or of the
	// chain a move left.
	moved bool
}

// chainsShown calls shown, record by record, for the chains this custodian's
// log has under the policies before this one: of a generation whose share it
// took, or a re-dealing put in force for it; the one that went on after a
// move — in the turn after the one it moved — or after a failover; and, of a
// move it followed, the one the words it followed name as what the genome
// moved away from.
func (p Policy) chainsShown(events []audit_event.AuditEvent, shown func(chainShown) error) error {
	for _, e := range events {
		var chains []chainShown
		switch e.Kind {
		case audit_event.KindKeyShareHeld:
			var h shareHeldPayload
			if json.Unmarshal(e.Payload, &h) != nil {
				return fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			chains = append(chains, chainShown{serial: h.PolicySerial, sentinel: h.Sentinel, turn: h.Turn})
		case audit_event.KindCustodySetChanged:
			var s replace.StoodPayload
			if json.Unmarshal(e.Payload, &s) != nil {
				return fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			for _, g := range s.Generations {
				chains = append(chains, chainShown{serial: s.PolicySerial, sentinel: g.Sentinel, turn: g.Turn})
			}
		case audit_event.KindChainContinued:
			var c continuedPayload
			if json.Unmarshal(e.Payload, &c) != nil {
				return fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			on := chainShown{serial: c.PolicySerial, sentinel: c.Sentinel, moved: true}
			if c.Turn != nil {
				n := *c.Turn + 1
				on.turn = &n
				if cause := causeNamed(c.FollowedBy); cause != nil {
					chains = append(chains, chainShown{serial: c.PolicySerial, sentinel: cause.Sentinel, turn: c.Turn})
				}
			}
			chains = append(chains, on)
		}
		for _, c := range chains {
			if c.by = e.EventID; c.serial >= p.Serial {
				continue
			}
			if err := shown(c); err != nil {
				return err
			}
		}
	}
	return nil
}

// takesUp holds what this policy says of its ring to the ring as the
// custodian's own log has it under the policies before (ringBefore). A log
// that has none is held to nothing: that of a custodian the policy takes in.
// One that has the ring in a turn before the policy's is behind: the others
// moved it without this custodian, and the operator says so.
func (p Policy) takesUp(events []audit_event.AuditEvent) error {
	at, err := p.ringBefore(events)
	if err != nil || at == nil {
		return err
	}
	if p.Fleet.GoesOn == nil {
		return fmt.Errorf("failover: policy serial %d begins a ring, and this custodian's log holds one: in turn %d under policy serial %d (audit event %s). Sign a policy that goes on with it (acpctl failover issue --after), or give the custodians of a new ring directories of their own",
			p.Serial, at.turn, at.serial, at.by)
	}
	began, from := p.RingBegan(), p.RingFrom()
	if at.serial < began.Serial {
		return fmt.Errorf("failover: policy serial %d goes on with the ring that began under policy serial %d, and this custodian's log holds one from before it: in turn %d under policy serial %d (audit event %s)",
			p.Serial, began.Serial, at.turn, at.serial, at.by)
	}
	if err := p.beganOn(events); err != nil {
		return err
	}
	primary, _ := p.FleetServer(p.Fleet.Primary)
	switch _, sid := primary.SentinelKey(); {
	case at.turn > from:
		return fmt.Errorf("failover: policy serial %d takes the ring up in turn %d; by this custodian's log it is in turn %d, on the server of sentinel %s (audit event %s). Sign the policy with that turn, and that server as its primary",
			p.Serial, from, at.turn, at.sentinel, at.by)
	case at.turn == from && at.sentinel != sid:
		return fmt.Errorf("failover: policy serial %d has fleet server %d, of sentinel %s, as the primary of turn %d; by this custodian's log it is the server of sentinel %s (audit event %s)",
			p.Serial, p.Fleet.Primary, sid, from, at.sentinel, at.by)
	}
	return nil
}

// beganOn holds the policy the ring began under, as this one names it, to the
// policy of that serial this custodian ran under, where its log has one.
func (p Policy) beganOn(events []audit_event.AuditEvent) error {
	began := p.RingBegan()
	var other ids.AuditEventID
	for _, e := range events {
		if e.Kind != audit_event.KindPolicyInForce {
			continue
		}
		var in policyInForcePayload
		if json.Unmarshal(e.Payload, &in) != nil {
			return fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if in.PolicySerial != began.Serial {
			continue
		}
		if hex.EncodeToString(in.PolicySHA256) == began.SHA256 {
			return nil
		}
		other = e.EventID
	}
	if other == "" {
		return nil
	}
	return fmt.Errorf("failover: policy serial %d goes on with the ring that began under policy serial %d (%.12s); this custodian ran under another policy of that serial (audit event %s)",
		p.Serial, began.Serial, began.SHA256, other)
}

// boundBefore is the decision of a policy before this one that binds this
// custodian still (Progress.Bound): a share was released under it, in the turn
// this policy takes the ring up in, and nothing on the log says that the server
// it went to gave the share up. The custodian was started under this policy in
// the middle of that move. So no two servers hold shares of one custodian's in
// one turn, also across policies. The decision's life is the one it was given
// (decidedPayload.OpenUntil).
func (p Policy) boundBefore(events []audit_event.AuditEvent, released map[ids.DecisionID]bool) (*BoundDecision, error) {
	over := map[ids.DecisionID]bool{}
	for _, e := range events {
		if e.Kind != audit_event.KindFailoverNotCompleted {
			continue
		}
		var c notCompletedPayload
		if json.Unmarshal(e.Payload, &c) != nil {
			return nil, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		over[c.DecisionID] = over[c.DecisionID] || c.GaveUp != nil
	}
	var bound *BoundDecision
	for _, e := range events {
		if e.Kind != audit_event.KindFailoverDecided {
			continue
		}
		var d decidedPayload
		if json.Unmarshal(e.Payload, &d) != nil {
			return nil, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if d.PolicySerial >= p.Serial || d.Decision != DecisionFailover || d.Turn == nil || *d.Turn != p.RingFrom() || !released[d.DecisionID] || over[d.DecisionID] {
			continue
		}
		if d.OpenUntil == nil {
			return nil, fmt.Errorf("failover: audit event %s records a move of turn %d under policy serial %d, and not until when it stands open", e.EventID, *d.Turn, d.PolicySerial)
		}
		if bound == nil || d.OpenUntil.After(bound.Until) {
			bound = &BoundDecision{DecisionID: d.DecisionID, PolicySerial: d.PolicySerial, Server: d.Server, Until: *d.OpenUntil}
		}
	}
	return bound, nil
}

// openUntil is when a decision taken at a time stands open no more, as its
// record says it under a policy that names a fleet; nil under one that names
// one standby.
func (e *Executor) openUntil(decidedAt time.Time) *time.Time {
	if e.ring == nil {
		return nil
	}
	until := decidedAt.Add(e.cfg.Policy.Custody.DecisionLife())
	return &until
}
