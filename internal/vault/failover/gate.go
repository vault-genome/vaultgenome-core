// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"errors"
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// Gate narrows a release policy to the policy's standby: a failover
// release goes to the destination the operator named, or nowhere, even
// when the allow-list would admit others. Compose it inside the operator
// stop list (revocation.NewGate(failover.NewGate(allowList, p), stop)), so
// a stop still refuses first and the stop serial stays last in the
// recorded policy version.
type Gate struct {
	inner kms.KeyReleasePolicy
	p     Policy
	// to is where the policy's move goes: the standby it names.
	to Destination
}

// NewGate wraps inner with the policy's standby.
func NewGate(inner kms.KeyReleasePolicy, p Policy) *Gate {
	return &Gate{inner: inner, p: p, to: p.standby()}
}

// AuthorizeKeyRelease implements kms.KeyReleasePolicy.
func (g *Gate) AuthorizeKeyRelease(kind tee.Provider, measurement []byte, decision ids.DecisionID, keyIDs []ids.KeyID) (kms.PolicyVerdict, error) {
	if !g.to.Allows(kind, measurement) {
		return kms.PolicyVerdict{Authorized: false, Reason: fmt.Sprintf(
			"failover policy serial %d releases only to its standby (%s, measurement %v); %s %x is not it",
			g.p.Serial, g.to.Kind, g.to.Measurements, kind, measurement)}, nil
	}
	return g.inner.AuthorizeKeyRelease(kind, measurement, decision, keyIDs)
}

// PolicyVersion implements kms.KeyReleasePolicy: the inner version and the
// failover policy's serial.
func (g *Gate) PolicyVersion() string {
	return fmt.Sprintf("%s;failover=%d", g.inner.PolicyVersion(), g.p.Serial)
}

// RingGate narrows a release policy to the one move of the turn the ring is
// in, under a policy that names a fleet (ADR 0044, decision 2): a share is
// released under the decision that is open on this custodian's log in that
// turn, to the fleet server that decision names, and to nothing else — not
// to another server of the fleet, not under a decision that was closed, or
// one of a turn whose move is done. One turn performs at most one move, and
// what a custodian releases in it goes one way. Composed as Gate is, inside
// the operator's stop list.
type RingGate struct {
	inner  kms.KeyReleasePolicy
	p      Policy
	events func() ([]audit_event.AuditEvent, error)
}

// NewRingGate wraps inner with the fleet policy p and this custodian's log,
// as events reads it: a log it cannot read releases nothing, and its
// error is the answer.
func NewRingGate(inner kms.KeyReleasePolicy, p Policy, events func() ([]audit_event.AuditEvent, error)) (*RingGate, error) {
	switch {
	case !p.NamesFleet():
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: its release is narrowed to its standby by NewGate", p.Serial)
	case inner == nil || events == nil:
		return nil, errors.New("failover: a release policy and this custodian's audit log are required")
	}
	return &RingGate{inner: inner, p: p, events: events}, nil
}

// AuthorizeKeyRelease implements kms.KeyReleasePolicy.
func (g *RingGate) AuthorizeKeyRelease(kind tee.Provider, measurement []byte, decision ids.DecisionID, keyIDs []ids.KeyID) (kms.PolicyVerdict, error) {
	refuse := func(why string) (kms.PolicyVerdict, error) {
		return kms.PolicyVerdict{Authorized: false, Reason: fmt.Sprintf("failover policy serial %d releases a share only in the move of the turn its ring is in: %s", g.p.Serial, why)}, nil
	}
	events, err := g.events()
	if err != nil {
		return kms.PolicyVerdict{}, err
	}
	pr, err := ReadProgress(g.p, events)
	switch {
	case err != nil:
		return kms.PolicyVerdict{}, err
	case pr.Open == nil:
		return refuse(fmt.Sprintf("no decision is open in turn %d", pr.Ring.Turn))
	case pr.Open.DecisionID != decision:
		return refuse(fmt.Sprintf("the decision open in turn %d is %s, not %s", pr.Ring.Turn, pr.Open.DecisionID, decision))
	}
	to, err := g.p.destinationOf(pr.Open.Server)
	switch {
	case err != nil:
		return kms.PolicyVerdict{}, err
	case !to.Allows(kind, measurement):
		return refuse(fmt.Sprintf("decision %s moves to fleet server %d (%s, measurement %v); %s %x is not it", decision, to.Server, to.Kind, to.Measurements, kind, measurement))
	}
	return g.inner.AuthorizeKeyRelease(kind, measurement, decision, keyIDs)
}

// PolicyVersion implements kms.KeyReleasePolicy: the inner version and the
// failover policy's serial.
func (g *RingGate) PolicyVersion() string {
	return fmt.Sprintf("%s;failover=%d", g.inner.PolicyVersion(), g.p.Serial)
}
