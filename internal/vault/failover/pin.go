// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// PinnedVerifier builds the verifier for a TEE the policy pins: who is
// pinned (the primary, the standby's sentinel, a custodian), its kind,
// the measurements it must attest one of and, for a simulated TEE, its
// attestation key. anchor holds what verifies a report of that kind
// whatever it measures — the AMD chain, the KDS mirror and the VCEK cache
// of a SEV-SNP entry, the provider of an EC2 entry's VLEK, the boots an
// entry of a vTPM family accepts — and comes from the configuration of
// whoever verifies; its own pin is replaced by the policy's. The chip
// families a machine can be pinned on are tee.PinnableProviders.
func PinnedVerifier(who, kindName string, measurementsHex []string, attestor []byte, anchor *tee.VerifierSpec) (tee.Verifier, error) {
	kind, err := tee.ParseProvider(kindName)
	if err != nil {
		return nil, fmt.Errorf("failover: %s kind: %w", who, err)
	}
	if anchor == nil || anchor.Provider != kind {
		return nil, fmt.Errorf("failover: the policy pins a %s %s, and nothing was given to verify a %s report with", kind, who, kind)
	}
	if len(measurementsHex) == 0 {
		return nil, fmt.Errorf("failover: a pinned %s needs at least one measurement", who)
	}
	measurements := make([]tee.Measurement, 0, len(measurementsHex))
	for _, m := range measurementsHex {
		b, err := hex.DecodeString(m)
		if err != nil {
			return nil, fmt.Errorf("failover: %s measurement: %w", who, err)
		}
		measurements = append(measurements, tee.Measurement(b))
	}
	if kind == tee.ProviderSimulated {
		// One verifier per measurement; a record verifies under any. A
		// simulated TEE has no anchors: its entry says only that whoever
		// verifies accepts one.
		verifiers := make([]tee.Verifier, 0, len(measurements))
		for _, m := range measurements {
			verifiers = append(verifiers, tee.NewSimulatedVerifier(crypto.PublicKey(attestor), m))
		}
		return AnyVerifier(verifiers), nil
	}
	// A chip family: its own verifier, with the anchor's chain and — where
	// the family has one — the anchor's boot, held to the policy's
	// measurements (tee.VerifierSpec.Pinned).
	pinnable := tee.PinnableProviders()
	if !slices.Contains(pinnable, kind) {
		names := make([]string, 0, len(pinnable)+1)
		for _, p := range pinnable {
			names = append(names, string(p))
		}
		return nil, fmt.Errorf("failover: the policy pins a %s %s; no verifier this build can run for it (supported: %s)", kind, who, strings.Join(append(names, string(tee.ProviderSimulated)), ", "))
	}
	spec, err := anchor.Pinned(measurements)
	if err != nil {
		return nil, fmt.Errorf("failover: %s: %w", who, err)
	}
	return tee.BuildVerifier(spec)
}

// AnyVerifier accepts evidence any of its verifiers accepts.
type AnyVerifier []tee.Verifier

func (a AnyVerifier) Verify(ev tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	m, _, err := a.VerifyDetailed(ev, nonce)
	return m, err
}

// VerifyDetailed keeps the accepting verifier's detail.
func (a AnyVerifier) VerifyDetailed(ev tee.Evidence, nonce tee.Nonce) (tee.Measurement, *tee.AttestationDetail, error) {
	var last error
	for _, v := range a {
		m, d, err := tee.VerifyDetailed(v, ev, nonce)
		if err == nil {
			return m, d, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("no verifier")
	}
	return nil, nil, last
}

// Claimed implements tee.Claimer: what the report claims, as the first of
// its verifiers that reads it does.
func (a AnyVerifier) Claimed(ev tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	var last error
	for _, v := range a {
		c := tee.ClaimerOf(v)
		if c == nil {
			continue
		}
		m, err := c.Claimed(ev, nonce)
		if err == nil {
			return m, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("failover: none of the verifiers reads what a report claims")
	}
	return nil, last
}

// CustodianVerifiers are the verifiers of the custodians' TEEs, by index:
// what a custodian's word is verified with.
type CustodianVerifiers map[uint32]tee.Verifier

// CustodianVerifiers builds, for every custodian the policy names, the
// verifier of its TEE at the measurements the policy pins for it. anchor
// gives what verifies a report of a TEE kind; a kind it has nothing for
// is an error, said before anything runs.
func (p Policy) CustodianVerifiers(anchor func(kind tee.Provider) *tee.VerifierSpec) (CustodianVerifiers, error) {
	if p.Custody == nil {
		return nil, nil
	}
	out := make(CustodianVerifiers, len(p.Custody.Custodians))
	for _, m := range p.Custody.Custodians {
		kind, err := tee.ParseProvider(m.Kind)
		if err != nil {
			return nil, fmt.Errorf("failover: custodian %d kind: %w", m.Index, err)
		}
		v, err := PinnedVerifier(fmt.Sprintf("custodian %d", m.Index), m.Kind, m.Measurements, m.AttestorPublicKey, anchor(kind))
		if err != nil {
			return nil, err
		}
		out[m.Index] = v
	}
	return out, nil
}

// WordCheck is what custodian m's word is held to under this policy, by
// the sentinel sentinelID or by whoever reads a word that sentinel took.
func (p Policy) WordCheck(m Custodian, sentinelID string, verifiers CustodianVerifiers) (sentinel.WordCheck, error) {
	standing, err := m.EscrowKey()
	if err != nil {
		return sentinel.WordCheck{}, fmt.Errorf("failover: custodian %d: %w", m.Index, err)
	}
	v, ok := verifiers[m.Index]
	if !ok {
		return sentinel.WordCheck{}, fmt.Errorf("failover: no verifier for the TEE of custodian %d", m.Index)
	}
	return sentinel.WordCheck{
		PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()), Sentinel: sentinelID,
		Custodian: m.SigningKeyID, Index: m.Index, Key: m.SigningKey(), Suite: standing.Suite(),
		Verifier: v, Measurements: m.Measurements,
	}, nil
}

// checkWordVerifiers says, before anything runs, whether a word of each
// of the policy's custodians can be verified. A custodian holds every
// share of a generation to its custodian's word, not its own alone, so
// one verifier missing would be found at the first share dealt to a
// word's key — in a failover, at the trigger.
func (p Policy) checkWordVerifiers(verifiers CustodianVerifiers) error {
	for _, m := range p.Custody.Custodians {
		if _, err := p.WordCheck(m, "", verifiers); err != nil {
			return err
		}
	}
	return nil
}

// SentinelCustody is the custodians of this policy as a sentinel is
// configured with them: the threshold, the policy's serial and digest, and
// each custodian's signing key, escrow key, endpoint and pinned TEE. How the
// sentinel asks for their words and for the lineage of their set is the
// caller's to add. machines verifies the TEE of every machine the policy
// names, its reserve with its custodians: with it, the sentinel holds a
// lineage a custodian gives to this policy (SetOf), and deals to the set it
// shows in force (ADR 0042, decision 9).
func (p Policy) SentinelCustody(machines MachineVerifiers) (*sentinel.CustodyConfig, error) {
	if p.NamesFleet() {
		return nil, fmt.Errorf("failover: policy serial %d names a fleet: the sentinel of a fleet server deals in a turn of the ring (RingSentinelCustody)", p.Serial)
	}
	return p.sentinelCustody(machines)
}

// RingSentinelCustody is SentinelCustody under a policy that names a fleet
// (ADR 0044, decision 2): the custody a fleet server's sentinel deals by as
// the primary's of that turn. Every record it writes names the turn, and
// it takes a custodian's word of that turn only. In the turn the policy takes
// the ring up in it begins the chain, or goes on with it in the outbox it has
// (RingFrom); in every later turn it goes on from the generation the move
// before restored on its server (sentinel.CustodyConfig.Continues).
//
// In every turn it seals its first generation only once it holds the words
// of as many custodians as give a key back (WordsBeforeFirstSeal). A turn
// has an outbox of its own, and the sentinel holds no word there when it
// starts: a first generation sealed at once would go to the custodians'
// escrow keys of the policy, which they may hold no more — they moved their
// shares off those keys in a turn before, or under the policy before, and
// may have destroyed them. And the move into a turn is done by that first
// seal, under those words.
func (p Policy) RingSentinelCustody(machines MachineVerifiers, turn uint64, server uint32) (*sentinel.CustodyConfig, error) {
	if !p.NamesFleet() {
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: its sentinel deals in no turn (SentinelCustody)", p.Serial)
	}
	if _, ok := p.FleetServer(server); !ok {
		return nil, fmt.Errorf("failover: policy serial %d names no fleet server of index %d for the sentinel of turn %d to run on", p.Serial, server, turn)
	}
	c, err := p.sentinelCustody(machines)
	if err != nil {
		return nil, err
	}
	c.Turn, c.From, c.Began, c.WordsBeforeFirstSeal = &turn, p.RingFrom(), p.RingBegan(), p.Custody.Threshold
	c.Continues = turn > c.From
	// The operator's stop list a custodian's word carries is held to the key
	// the policy is signed with, under its signing key ID; the sentinel goes
	// on under the rule's lease (ADR 0045, decisions 3 and 5).
	if len(p.signer.Bytes) == 0 {
		return nil, fmt.Errorf("failover: policy serial %d was not read under the operator's key: the sentinel of its ring holds the operator's stop list to that key (Parse)", p.Serial)
	}
	c.Operator, c.OperatorKey, c.Lease, c.Server = p.signer, p.SigningKeyID, p.Fleet.Rule.Lease(), server
	return c, nil
}

// sentinelCustody is the custody a sentinel deals by under this policy,
// whichever turn it is of.
func (p Policy) sentinelCustody(machines MachineVerifiers) (*sentinel.CustodyConfig, error) {
	if p.Custody == nil {
		return nil, fmt.Errorf("failover: policy serial %d names no custodians", p.Serial)
	}
	c := &sentinel.CustodyConfig{Threshold: p.Custody.Threshold, PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest())}
	var err error
	if c.Custodians, err = p.sentinelSet(p.Custody.Custodians, machines); err != nil {
		return nil, err
	}
	set := func(hold func(MachineVerifiers, []byte) ([]Custodian, []string, error)) func([]byte) (sentinel.InForce, error) {
		return func(raw []byte) (sentinel.InForce, error) {
			members, redealings, err := hold(machines, raw)
			if err != nil {
				return sentinel.InForce{}, err
			}
			in := sentinel.InForce{Redealings: redealings}
			if in.Custodians, err = p.sentinelSet(members, machines); err != nil {
				return sentinel.InForce{}, err
			}
			return in, nil
		}
	}
	c.SetOf, c.SetTaken = set(p.HoldLineage), set(p.ShownLineage)
	return c, nil
}

// HoldLineage holds a lineage to this policy as anybody given one holds it
// (Policy.Named) — the sentinel, the standby, a machine that came into a
// set — and gives the set it shows in force, each machine as this policy
// names it in its place, and the IDs of its re-dealings in their order.
// machines verifies the TEE of every machine the policy names. A lineage
// longer than one may be, one that does not decode, and one that does not
// hold give none.
func (p Policy) HoldLineage(machines MachineVerifiers, raw []byte) ([]Custodian, []string, error) {
	return p.lineage(machines, raw, replace.Named.Set)
}

// ShownLineage is HoldLineage for whoever held that lineage before and
// knows it again by its digest, under a record of its own (a sentinel that
// is started again: sentinel.CustodyConfig.SetTaken): the set it shows by
// its re-dealings alone, each under this policy, of the set the one before
// it left, the reserve gone through in its order (replace.Named.Shown). No
// statement of it is held to its maker a second time, so no chip's maker is
// asked, and a certificate that has run out since the lineage was held
// does not unmake the set.
func (p Policy) ShownLineage(machines MachineVerifiers, raw []byte) ([]Custodian, []string, error) {
	return p.lineage(machines, raw, replace.Named.Shown)
}

func (p Policy) lineage(machines MachineVerifiers, raw []byte, set func(replace.Named, replace.Lineage) ([]statement.Seat, error)) ([]Custodian, []string, error) {
	if len(raw) > sentinel.MaxLineageBytes {
		return nil, nil, fmt.Errorf("failover: a lineage of %d bytes; one is at most %d", len(raw), sentinel.MaxLineageBytes)
	}
	l, err := replace.ParseLineage(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("failover: a lineage that does not decode: %w", err)
	}
	seats, err := set(p.Named(machines), l)
	if err != nil {
		return nil, nil, err
	}
	members, err := p.InForce(seats)
	if err != nil {
		return nil, nil, err
	}
	redealings := make([]string, 0, len(l.Steps))
	for _, s := range l.Steps {
		redealings = append(redealings, s.Redealing.ID())
	}
	return members, redealings, nil
}

// sentinelSet is a set of custodians as a sentinel deals to it: each
// machine in its place, with its signing key, its escrow key in the policy,
// its endpoint and its pinned TEE.
func (p Policy) sentinelSet(set []Custodian, machines MachineVerifiers) ([]sentinel.CustodianConfig, error) {
	out := make([]sentinel.CustodianConfig, 0, len(set))
	for _, m := range set {
		standing, err := m.EscrowKey()
		if err != nil {
			return nil, fmt.Errorf("failover: custodian %d: %w", m.Index, err)
		}
		v, ok := machines[m.SigningKeyID]
		if !ok {
			return nil, fmt.Errorf("failover: no verifier for the TEE of %s, which the set has in place %d", m.SigningKeyID, m.Index)
		}
		out = append(out, sentinel.CustodianConfig{
			Custodian: m.SigningKeyID, Key: m.SigningKey(), Standing: standing, Endpoint: m.Endpoint,
			Verifier: v, Measurements: m.Measurements,
		})
	}
	return out, nil
}
