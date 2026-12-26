// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// The policy and the set of custodians in force (ADR 0042, decisions 8 and
// 9). The operator's policy names the custodians and, in the operator's
// order, the machines of its reserve. When a custodian is lost the rest
// replace it with the next machine of the reserve, and nobody signs a new
// policy: the set in force is then the policy's custodians and every
// re-dealing that has come to stand since (replace.Lineage). What is here
// is the policy's side of that — the machines it names, what the statements
// of each are held to, and the re-dealing it lets a set make: a
// replacement. A renewal, by which a set would deal its shares anew to
// itself, it names none: nothing here starts one or takes part in one.

// MachineVerifiers are the verifiers of the TEEs of every machine a policy
// names — its custodians and the machines of its reserve — by signing key
// ID: a machine of the reserve has no index until it takes a place.
type MachineVerifiers map[string]tee.Verifier

// machines are the machines the policy names: its custodians in the order
// of their places, then the machines of its reserve in the operator's.
func (p Policy) machines() []Custodian {
	return append(slices.Clone(p.Custody.Custodians), p.Custody.Reserve...)
}

// machine is the machine the policy names under that signing key ID.
func (p Policy) machine(id string) (Custodian, bool) {
	for _, m := range p.machines() {
		if m.SigningKeyID == id {
			return m, true
		}
	}
	return Custodian{}, false
}

// MachineVerifiers builds, for every machine the policy names, the verifier
// of its TEE at the measurements the policy pins for it, as
// CustodianVerifiers does for the custodians. anchor gives what verifies a
// report of a TEE kind; a kind it has nothing for is an error, said before
// anything runs.
func (p Policy) MachineVerifiers(anchor func(kind tee.Provider) *tee.VerifierSpec) (MachineVerifiers, error) {
	if p.Custody == nil {
		return nil, nil
	}
	out := MachineVerifiers{}
	for i, m := range p.machines() {
		who := fmt.Sprintf("custodian %d", m.Index)
		if m.Index == 0 {
			who = fmt.Sprintf("reserve machine %d", i-len(p.Custody.Custodians)+1)
		}
		kind, err := tee.ParseProvider(m.Kind)
		if err != nil {
			return nil, fmt.Errorf("failover: %s kind: %w", who, err)
		}
		v, err := PinnedVerifier(who, m.Kind, m.Measurements, m.AttestorPublicKey, anchor(kind))
		if err != nil {
			return nil, err
		}
		out[m.SigningKeyID] = v
	}
	return out, nil
}

// In gives the verifiers of the custodians of a set by their places there:
// what a word of the machine in a place is verified with.
func (v MachineVerifiers) In(set []Custodian) CustodianVerifiers {
	out := make(CustodianVerifiers, len(set))
	for _, m := range set {
		if verifier, ok := v[m.SigningKeyID]; ok {
			out[m.Index] = verifier
		}
	}
	return out
}

// HeardSet is the set in force a lineage shows, held to the policy with
// every machine's TEE verified (HoldLineage), with the verifiers of its
// machines by their places (In): what a fleet server holds the custodians'
// words in a primary's statement to. With no lineage it is the policy's
// own set; a lineage that does not hold gives the policy's own set, and
// why.
func (p Policy) HeardSet(machines MachineVerifiers, lineage []byte) ([]Custodian, CustodianVerifiers, error) {
	own := p.Custody.Custodians
	if len(lineage) == 0 {
		return own, machines.In(own), nil
	}
	members, _, err := p.HoldLineage(machines, lineage)
	if err != nil {
		return own, machines.In(own), err
	}
	return members, machines.In(members), nil
}

// ReserveFor returns this machine among the machines of the policy's
// reserve — by its escrow key and the signing key it signs under —, and
// whether it is one of them: a machine that takes the place of a lost
// custodian when the custodians that stay replace it (ADR 0042, decision
// 8). Its place is the one the replacement that brings it in gives it.
func (p Policy) ReserveFor(escrowKey escrow.PublicKey, signingKeyID ids.KeyID) (Custodian, bool) {
	if p.Custody == nil {
		return Custodian{}, false
	}
	return p.reserveOf(escrowKey, signingKeyID)
}

// reserveOf finds, among the machines of the policy's reserve, the one this
// machine is: by its escrow key, and held to the signing key it signs
// under, as custodianOf holds a custodian.
func (p Policy) reserveOf(escrowKey escrow.PublicKey, signingKeyID ids.KeyID) (Custodian, bool) {
	tag := escrow.KeyTag(escrowKey)
	for _, m := range p.Custody.Reserve {
		if m.escrowTag() == tag && m.SigningKeyID == string(signingKeyID) {
			return m, true
		}
	}
	return Custodian{}, false
}

// Set is the set of custodians the policy names, as a re-dealing names a
// set: each in its place, by its signing key ID.
func (p Policy) Set() []statement.Seat {
	set := make([]statement.Seat, len(p.Custody.Custodians))
	for i, m := range p.Custody.Custodians {
		set[i] = statement.Seat{Place: m.Index, ID: m.SigningKeyID}
	}
	return set
}

// Named is the policy as a set in force is held to it: its custodians, its
// reserve in the operator's order, and what the statements of each machine
// are held to in a place — the signing key the policy names for it, and
// its TEE's report at a measurement the policy pins. A machine the policy
// does not name, or one with no verifier given, is held to nothing: no
// statement is taken as its.
func (p Policy) Named(verifiers MachineVerifiers) replace.Named {
	return p.named(hex.EncodeToString(p.Digest()), verifiers)
}

// named is Named, the policy's digest given in hex: what holds the policy
// for its life computes it once.
func (p Policy) named(digest string, verifiers MachineVerifiers) replace.Named {
	n := replace.Named{PolicySerial: p.Serial, PolicySHA256: digest, Threshold: p.Custody.Threshold, Custodians: p.Set()}
	for _, m := range p.Custody.Reserve {
		n.Reserve = append(n.Reserve, m.SigningKeyID)
	}
	n.Machine = func(id string, place uint32) (statement.Check, bool) {
		m, named := p.machine(id)
		v, verified := verifiers[id]
		if !named || !verified {
			return statement.Check{}, false
		}
		return statement.Check{PolicySerial: n.PolicySerial, PolicySHA256: n.PolicySHA256, From: id, Place: place,
			Key: m.SigningKey(), Verifier: v, Measurements: m.Measurements}, true
	}
	return n
}

// InForce returns the custodians of a set as the policy names each
// machine, each in the place the set gives it. The set is one a lineage
// showed (replace.Named.Set): this names the machines, and holds the set
// to nothing.
func (p Policy) InForce(set []statement.Seat) ([]Custodian, error) {
	out := make([]Custodian, len(set))
	for i, s := range set {
		m, ok := p.machine(s.ID)
		if !ok {
			return nil, fmt.Errorf("failover: policy serial %d names no machine %s, which the set has in place %d", p.Serial, s.ID, s.Place)
		}
		m.Index = s.Place
		out[i] = m
	}
	return out, nil
}

// Replacement names the re-dealing by which a set replaces the custodian in
// the place lost with the machine the policy's reserve has at rank: the
// shares of that set, dealt anew to the set with that one seat changed.
func (p Policy) Replacement(from []statement.Seat, lost, rank uint32) (statement.Redealing, error) {
	return p.replacement(hex.EncodeToString(p.Digest()), from, lost, rank)
}

// replacement is Replacement, the policy's digest given in hex.
func (p Policy) replacement(digest string, from []statement.Seat, lost, rank uint32) (statement.Redealing, error) {
	switch {
	case rank < 1 || int(rank) > len(p.Custody.Reserve):
		return statement.Redealing{}, fmt.Errorf("failover: the reserve of policy serial %d has %d machines, and none at rank %d", p.Serial, len(p.Custody.Reserve), rank)
	case lost < 1 || int(lost) > len(from):
		return statement.Redealing{}, fmt.Errorf("failover: the set has %d places, and none numbered %d", len(from), lost)
	}
	to := slices.Clone(from)
	to[lost-1] = statement.Seat{Place: lost, ID: p.Custody.Reserve[rank-1].SigningKeyID}
	r := statement.Redealing{PolicySerial: p.Serial, PolicySHA256: digest, From: slices.Clone(from), To: to, Rank: rank}
	return r, r.Validate()
}
