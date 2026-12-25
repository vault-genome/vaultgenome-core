// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// FleetPassSchema names the pass of a fleet, and MaxFleetPassBytes bounds it
// as it is read.
const (
	FleetPassSchema   = "vault-genome/fleet-pass/v1"
	MaxFleetPassBytes = 1 << 20
)

// FleetPass is the file a person opens to watch a fleet in their console,
// and its operator to stop it (ADR 0046): the operator's signed policy,
// which names every machine that keeps the fleet's keys by the key that
// machine signs under; the operator's public key; and where each of those
// machines answers a console. It carries no certificate: each of them issues
// its listener's itself, under the key it signs with
// (failover.Policy.ConsoleIssuer).
//
// Whoever holds the operator's key opens the pass as it is. One made for
// another person carries beside each address a code that works once, as the
// pass of a server does (Pass).
type FleetPass struct {
	Schema string `json:"schema"`
	// OperatorKeyID and OperatorPublicKeyPEM are the key the policy is
	// signed under, and every stop list of the fleet.
	OperatorKeyID        string `json:"operator_key_id"`
	OperatorPublicKeyPEM string `json:"operator_public_key_pem"`
	// SignedPolicy is the operator's policy.
	SignedPolicy json.RawMessage `json:"policy"`
	// Machines are the machines that keep the fleet's keys, as the policy
	// orders them: its custodians, and then their reserve.
	Machines []FleetMachine `json:"machines"`

	policy   failover.Policy
	operator crypto.SuitePublicKey
}

// FleetMachine is where one machine answers a console.
type FleetMachine struct {
	// SigningKeyID is the machine, as the policy names it.
	SigningKeyID string `json:"signing_key_id"`
	Address      string `json:"address"`
	// InviteCode lets a person in once, on this machine.
	InviteCode string `json:"invite_code,omitempty"`
}

// Policy is the operator's policy, held to the operator's key.
func (p FleetPass) Policy() failover.Policy { return p.policy }

// Operator is the operator's public key.
func (p FleetPass) Operator() crypto.SuitePublicKey { return p.operator }

// IsFleetPass says whether a file a person chose names itself the pass of a
// fleet. What it holds is ParseFleetPass's to say.
func IsFleetPass(raw []byte) bool {
	var named struct {
		Schema string `json:"schema"`
	}
	return json.Unmarshal(raw, &named) == nil && named.Schema == FleetPassSchema
}

// NewFleetPass is the pass of the fleet that the signed policy names, under
// the operator's key of that ID: at says where each machine of its custody
// answers a console, by the machine's signing key ID.
func NewFleetPass(signedPolicy []byte, operator crypto.SuitePublicKey, operatorKeyID string, at map[string]string) (FleetPass, error) {
	policy, err := failover.Parse(signedPolicy, operator, operatorKeyID)
	if err != nil {
		return FleetPass{}, err
	}
	pem, err := crypto.PublicKeyPEMSuite(operator.Suite, operator.Bytes)
	if err != nil {
		return FleetPass{}, err
	}
	p := FleetPass{Schema: FleetPassSchema, OperatorKeyID: operatorKeyID, OperatorPublicKeyPEM: string(pem), SignedPolicy: signedPolicy, policy: policy, operator: operator}
	custody, err := custodyOf(policy)
	if err != nil {
		return FleetPass{}, err
	}
	for _, m := range custody {
		p.Machines = append(p.Machines, FleetMachine{SigningKeyID: m.SigningKeyID, Address: at[m.SigningKeyID]})
	}
	if err := p.form(); err != nil {
		return FleetPass{}, err
	}
	return p, nil
}

// ParseFleetPass reads the pass of a fleet, and takes it only where the
// policy in it is signed under the operator's key it names, and it says
// where every machine of that policy's custody answers.
func ParseFleetPass(raw []byte) (FleetPass, error) {
	var p FleetPass
	if len(raw) > MaxFleetPassBytes {
		return FleetPass{}, fmt.Errorf("%w: %d bytes; the pass of a fleet is at most %d", ErrNotAPass, len(raw), MaxFleetPassBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return FleetPass{}, fmt.Errorf("%w: %v", ErrNotAPass, err)
	}
	if !safejson.Ended(dec) {
		return FleetPass{}, fmt.Errorf("%w: something follows it", ErrNotAPass)
	}
	if p.Schema != FleetPassSchema {
		return FleetPass{}, fmt.Errorf("%w: schema %q", ErrNotAPass, p.Schema)
	}
	var err error
	if p.operator, err = crypto.ParsePublicKeyFile([]byte(p.OperatorPublicKeyPEM)); err != nil {
		return FleetPass{}, fmt.Errorf("%w: the operator's key: %v", ErrNotAPass, err)
	}
	if p.policy, err = failover.Parse(p.SignedPolicy, p.operator, p.OperatorKeyID); err != nil {
		return FleetPass{}, fmt.Errorf("%w: its policy: %v", ErrNotAPass, err)
	}
	if err := p.form(); err != nil {
		return FleetPass{}, fmt.Errorf("%w: %v", ErrNotAPass, err)
	}
	return p, nil
}

// custodyOf are the machines that keep the keys of the policy's fleet: its
// custodians, and then their reserve. A policy that names a fleet names them.
func custodyOf(p failover.Policy) ([]failover.Custodian, error) {
	if !p.NamesFleet() {
		return nil, fmt.Errorf("policy serial %d names no fleet", p.Serial)
	}
	return slices.Concat(p.Custody.Custodians, p.Custody.Reserve), nil
}

// form holds the machines of the pass to its policy: each machine of the
// custody of its fleet named once and in the policy's order, at an address of
// its own. The operator's key is one a console signs with.
func (p FleetPass) form() error {
	if p.operator.Suite != crypto.SuiteEd25519 {
		return fmt.Errorf("its operator's key is %s, and a person's console signs with Ed25519", p.operator.Suite)
	}
	custody, err := custodyOf(p.policy)
	if err != nil {
		return err
	}
	if len(p.Machines) != len(custody) {
		return fmt.Errorf("it names %d machines; policy serial %d has %d that keep the fleet's keys", len(p.Machines), p.policy.Serial, len(custody))
	}
	at := map[string]string{}
	for i, m := range p.Machines {
		if m.SigningKeyID != custody[i].SigningKeyID {
			return fmt.Errorf("its machine %d is %q; policy serial %d has %q there", i+1, m.SigningKeyID, p.policy.Serial, custody[i].SigningKeyID)
		}
		if !AddressRE.MatchString(m.Address) {
			return fmt.Errorf("the address of %s, %q, is not a host and a port", m.SigningKeyID, m.Address)
		}
		if other, taken := at[m.Address]; taken {
			return fmt.Errorf("%s and %s are named at one address, %s", other, m.SigningKeyID, m.Address)
		}
		at[m.Address] = m.SigningKeyID
	}
	return nil
}
