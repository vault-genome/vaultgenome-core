// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Fleet is the operator's servers a genome may go round, in a v5 policy
// (ADR 0044, decision 1): the servers, the one the ring is on as the policy
// takes it up, and the rule by which the custodians choose among them. It
// stands where the one standby of the schemas before it stood.
type Fleet struct {
	// Servers are the fleet, in the operator's order: the order of their
	// indices from 1. Three at the least.
	Servers []FleetServer `json:"servers"`
	// Primary is the index of the server the ring is on as the policy takes
	// it up: the primary of turn 0, where the ring begins with this policy,
	// and of GoesOn.Turn where it goes on (decision 2).
	Primary uint32 `json:"primary"`
	// GoesOn is, in a policy the operator signs while a ring goes round, that
	// ring: the policy takes it up in the turn it is in (ring_next.go). Absent,
	// a ring begins with this policy.
	GoesOn *GoesOn `json:"goes_on,omitempty"`
	// Rule is how a custodian chooses among the servers, and the lease a
	// primary works under (decision 4; ADR 0045, decision 5).
	Rule Rule `json:"rule,omitzero"`
}

// FleetServer is one server of the fleet, as the policy names it.
type FleetServer struct {
	// Index is the server's place in the operator's order, from 1. Where
	// two servers stand equal, the lower index goes first.
	Index uint32 `json:"index"`
	// Label is what a person calls the server. It decides nothing.
	Label string `json:"label"`
	// Place names what one failure or one administration can take at once,
	// as a custodian's does: a move goes to a place other than the
	// primary's.
	Place string `json:"place"`
	// Kind is the server's TEE and Endpoint where it is reached.
	Kind     string `json:"kind"`
	Endpoint string `json:"endpoint"`
	// Measurements (hex) the server's TEE must attest one of before a share
	// is released to it.
	Measurements []string `json:"measurements"`
	// Pin is what the family lets the policy pin beside the measurement.
	Pin FleetPin `json:"pin,omitzero"`
	// Sentinel is the server's own sentinel: its key, made and sealed on
	// the server before the policy is signed, and what its records must
	// carry.
	Sentinel FleetSentinel `json:"sentinel"`
}

// FleetPin is what a fleet entry pins beside the measurement (ADR 0044,
// decision 1): the chip's identifier where the family's report names the
// chip, the provider's identifier where it names none, and a floor under
// the firmware.
//
// A report under a chip's own key (a VCEK) names the chip, and the entry
// is then one machine's. A report under a provider's key (a VLEK, on EC2)
// names no chip — CHIP_ID is zero — and a file sealed there opens on any
// guest of the same launch measurement and guest policy (ADR 0038): such
// an entry names the provider, and what tells its server from another is
// the sentinel's key alone. A simulated server is pinned by its sentinel's
// attestation key and names nothing here.
type FleetPin struct {
	// ChipID is the chip's CHIP_ID: sixty-four bytes of lower-case hex, as
	// `identity` and the records print it.
	ChipID string `json:"chip_id,omitempty"`
	// CSPIDs are the providers whose key may sign the server's report, as
	// the VLEK's CSP_ID extension spells them.
	CSPIDs []string `json:"csp_ids,omitempty"`
	// TCBFloor is the firmware the server's report must be at or above,
	// component by component. Without one the verifier's own floor holds.
	TCBFloor *tee.SEVTCBFloor `json:"tcb_floor,omitempty"`
}

// FleetSentinel is a fleet server's own sentinel, as the policy pins it:
// the key its records are signed under, the report every one of them must
// carry — from the server's TEE, at one of these measurements — and, when
// the policy names it, the arming its tripwires stand on (ADR 0043).
type FleetSentinel struct {
	// PublicKey is the sentinel's signing key, read under Alg (ADR 0031):
	// absent for ed25519, the suite id otherwise.
	PublicKey []byte                `json:"public_key"`
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	// Measurements (hex) its TEE must attest one of.
	Measurements []string `json:"measurements"`
	// AttestorPublicKey is a simulated server's attestation key (32
	// bytes); a hardware kind leaves it empty.
	AttestorPublicKey []byte `json:"attestor_public_key,omitempty"`
	// Arming is the digest of the sentinel's arming record (hex): a
	// heartbeat or a compromise report of this server then counts only on
	// that arming.
	Arming string `json:"arming,omitempty"`
}

// Rule is how a custodian chooses among the fleet's servers (ADR 0044,
// decision 4), and the lease a primary works under (ADR 0045, decision 5).
// What it does not say it says by default.
type Rule struct {
	// FreshSeconds is how old a server's statement may be when a custodian
	// chooses by it: sixty seconds when absent.
	FreshSeconds int64 `json:"fresh_seconds,omitempty"`
	// LagSeconds is how long before the newest generation a custodian
	// holds a record of the newest a server holds whole may have been
	// sealed: a hundred and twenty seconds when absent.
	LagSeconds int64 `json:"lag_seconds,omitempty"`
	// LeaseSeconds is how long a custodian's word keeps a primary at work,
	// counted from the heartbeat the word names: twenty seconds when
	// absent, and shorter than the heartbeat timeout by a third of it.
	LeaseSeconds int64 `json:"lease_seconds,omitempty"`
	// AnswerSeconds is how long a custodian waits for a server's statement
	// when it asks at a trigger (ADR 0044, decision 5): five seconds when
	// absent, and no longer than a statement may be old.
	AnswerSeconds int64 `json:"answer_seconds,omitempty"`
	// Resources is what a server must have for the model.
	Resources *Resources `json:"resources,omitempty"`
	// Weights are what the four parts of a score count for.
	Weights *Weights `json:"weights,omitempty"`
}

// Resources is what a server must have before a custodian chooses it.
type Resources struct {
	MinProcessors      int64 `json:"min_processors,omitempty"`
	MinMemoryBytes     int64 `json:"min_memory_bytes,omitempty"`
	MinBundleRoomBytes int64 `json:"min_bundle_room_bytes,omitempty"`
	MinAccelerators    int64 `json:"min_accelerators,omitempty"`
}

// Weights are what the parts of a server's score count for, of a hundred:
// how fresh its copy is, how long its answer took, what it has above what
// is asked, and whether its processor is the one the newest generation was
// sealed on.
type Weights struct {
	Copy      int `json:"copy"`
	Answer    int `json:"answer"`
	Headroom  int `json:"headroom"`
	Processor int `json:"processor"`
}

// A fleet is three servers at the least — with fewer there is no choice to
// make — and as many as an index of one byte names at the most, as
// custodians are.
const (
	MinFleetServers = 3
	MaxFleetServers = 255
)

// What a rule says when the policy does not, and the most it may say.
const (
	DefaultFresh  = 60 * time.Second
	DefaultLag    = 120 * time.Second
	DefaultLease  = 20 * time.Second
	DefaultAnswer = 5 * time.Second
	MaxRuleWait   = 24 * time.Hour
)

// DefaultWeights is what the parts of a score count for when the rule does
// not say.
var DefaultWeights = Weights{Copy: 40, Answer: 20, Headroom: 20, Processor: 20}

// Fresh is how old a server's statement may be when a custodian chooses by
// it.
func (r Rule) Fresh() time.Duration { return seconds(r.FreshSeconds, DefaultFresh) }

// Lag is how far behind the newest generation a server's copy may be.
func (r Rule) Lag() time.Duration { return seconds(r.LagSeconds, DefaultLag) }

// Lease is how long a custodian's word keeps a primary at work.
func (r Rule) Lease() time.Duration { return seconds(r.LeaseSeconds, DefaultLease) }

// Answer is how long a custodian waits for a server's statement when it
// asks at a trigger: a server that has not answered by then is not chosen
// on that trigger.
func (r Rule) Answer() time.Duration { return seconds(r.AnswerSeconds, DefaultAnswer) }

// Weight is what the parts of a score count for.
func (r Rule) Weight() Weights {
	if r.Weights == nil {
		return DefaultWeights
	}
	return *r.Weights
}

func seconds(n int64, otherwise time.Duration) time.Duration {
	if n == 0 {
		return otherwise
	}
	return time.Duration(n) * time.Second
}

// NamesFleet reports whether the policy names a fleet (ADR 0044).
func (p Policy) NamesFleet() bool { return p.Fleet != nil }

// OneStandby refuses a policy that names a fleet: such a policy is carried
// out as a ring, turn after turn, each move chosen by the custodians, and
// what carries out one failover to the one standby a policy names has no
// part in it.
func (p Policy) OneStandby() error {
	if f := p.Fleet; f != nil {
		return fmt.Errorf("failover: policy serial %d names a fleet of %d servers (ADR 0044): it is carried out as a ring, turn after turn, and not as the one failover to one standby that this carries out",
			p.Serial, len(f.Servers))
	}
	return nil
}

// FleetServer returns the fleet's server of that index; ok is false for a
// policy with no fleet and for an index the fleet does not have.
func (p Policy) FleetServer(index uint32) (s FleetServer, ok bool) {
	if p.Fleet == nil || index == 0 || int(index) > len(p.Fleet.Servers) {
		return FleetServer{}, false
	}
	return p.Fleet.Servers[index-1], true
}

// SentinelKey returns the server's pinned sentinel key and its ID.
func (s FleetServer) SentinelKey() (crypto.SuitePublicKey, string) {
	suite, err := crypto.RecordSuite(s.Sentinel.Alg)
	if err != nil {
		suite = crypto.SuiteEd25519
	}
	pub := crypto.SuitePublicKey{Suite: suite, Bytes: s.Sentinel.PublicKey}
	return pub, sentinel.KeyID(pub)
}

// labelRE is what a server may be called: one line a person reads.
var labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,63}$`)

// chipRE is a CHIP_ID as a policy names it.
var chipRE = regexp.MustCompile(`^[0-9a-f]{128}$`)

// cspRE is a provider as a VLEK's CSP_ID extension spells it.
var cspRE = regexp.MustCompile(`^[!-~][ -~]{0,254}$`)

// What a family lets a fleet entry pin beside the measurement.
const (
	pinAttestor = iota // a simulated server: its sentinel's attestation key
	pinChip            // the report names the chip
	pinProvider        // the report names no chip: the provider
)

// fleetPinOf says what a fleet entry of the family pins. A family this
// build has not been told about is refused: what pins a server is said
// here, and not supposed.
func fleetPinOf(kind tee.Provider) (int, error) {
	switch kind {
	case tee.ProviderSimulated:
		return pinAttestor, nil
	case tee.ProviderGCPSEVSNP, tee.ProviderGCPSEVSNPVTPM, tee.ProviderAzureSEVSNP:
		return pinChip, nil
	case tee.ProviderAWSSEVSNP:
		return pinProvider, nil
	default:
		return 0, fmt.Errorf("this build does not say what pins a %s server of a fleet beside its measurement", kind)
	}
}

// FleetVerifiers builds what verifies the reports of one fleet server, by
// its entry in the policy and by nothing else (ADR 0044, decision 1): the
// reports of the server's own TEE — which takes a genome key, restores,
// and answers for what it holds — at the measurements the entry names, and
// the reports of its sentinel at the sentinel's. Both are held to the one
// machine the entry pins: the chip, where the family's report names it;
// the providers whose key may sign the report, where it names none; the
// firmware floor; and for a simulated server its attestation key. An image
// is not a machine: another machine that runs the same image attests the
// same measurement, and is no server of the fleet.
//
// anchor gives, for a TEE kind, what verifies a report of that kind
// whatever it measures (PinnedVerifier): the configuration of whoever
// verifies. The pin narrows what that entry accepts, and widens nothing.
func (p Policy) FleetVerifiers(server uint32, anchor func(kind tee.Provider) *tee.VerifierSpec) (machine, itsSentinel tee.Verifier, err error) {
	s, ok := p.FleetServer(server)
	switch {
	case !ok:
		return nil, nil, fmt.Errorf("failover: policy serial %d names no fleet server of index %d", p.Serial, server)
	case anchor == nil:
		return nil, nil, fmt.Errorf("failover: fleet server %d: nothing was given to verify a report with", server)
	}
	kind, err := tee.ParseProvider(s.Kind)
	if err != nil {
		return nil, nil, fmt.Errorf("failover: fleet server %d kind: %w", server, err)
	}
	who := fmt.Sprintf("fleet server %d", server)
	if kind == tee.ProviderSimulated {
		// A simulated server is pinned by its attestation key, which its
		// sentinel's entry names: one machine, one key.
		if machine, err = PinnedVerifier(who, s.Kind, s.Measurements, s.Sentinel.AttestorPublicKey, anchor(kind)); err != nil {
			return nil, nil, err
		}
		if itsSentinel, err = PinnedVerifier(who+"'s sentinel", s.Kind, s.Sentinel.Measurements, s.Sentinel.AttestorPublicKey, anchor(kind)); err != nil {
			return nil, nil, err
		}
		return machine, itsSentinel, nil
	}
	a := anchor(kind)
	if a == nil || a.Provider != kind {
		return nil, nil, fmt.Errorf("failover: the policy pins %s on %s, and nothing was given to verify a %s report with", who, kind, kind)
	}
	pin := tee.MachinePin{CSPIDs: s.Pin.CSPIDs, TCBFloor: s.Pin.TCBFloor}
	if s.Pin.ChipID != "" {
		raw, err := hex.DecodeString(s.Pin.ChipID)
		if err != nil || len(raw) != 64 {
			return nil, nil, fmt.Errorf("failover: %s: its chip_id is not 64 bytes of hex", who)
		}
		var chip [64]byte
		copy(chip[:], raw)
		pin.ChipID = &chip
	}
	build := func(who string, measurementsHex []string) (tee.Verifier, error) {
		measurements := make([]tee.Measurement, 0, len(measurementsHex))
		for _, m := range measurementsHex {
			b, err := hex.DecodeString(m)
			if err != nil {
				return nil, fmt.Errorf("failover: %s measurement: %w", who, err)
			}
			measurements = append(measurements, tee.Measurement(b))
		}
		spec, err := a.PinnedTo(measurements, pin)
		if err != nil {
			return nil, fmt.Errorf("failover: %s: %w", who, err)
		}
		return tee.BuildVerifier(spec)
	}
	if machine, err = build(who, s.Measurements); err != nil {
		return nil, nil, err
	}
	if itsSentinel, err = build(who+"'s sentinel", s.Sentinel.Measurements); err != nil {
		return nil, nil, err
	}
	return machine, itsSentinel, nil
}

// validateFleetSchema holds the fleet to its schema — v5 has it, the
// schemas before it do not — and a v5 policy to what stands beside a
// fleet: custodians, a heartbeat whose silence is counted, and neither a
// standby nor a sentinel of the policy's own.
func (p Policy) validateFleetSchema() error {
	switch {
	case p.Fleet == nil && p.Schema != SchemaV5:
		return nil
	case p.Fleet == nil:
		return fmt.Errorf("failover: schema %q names a fleet in fleet; a policy without one is %q, %q, %q or %q", SchemaV5, Schema, SchemaV2, SchemaV3, SchemaV4)
	case p.Schema != SchemaV5:
		return fmt.Errorf("failover: fleet needs schema %q", SchemaV5)
	case p.Standby.Kind != "" || p.Standby.Endpoint != "" || len(p.Standby.Measurements) != 0 || p.Standby.Sentinel != nil:
		return errors.New("failover: a policy with a fleet names no standby: the fleet stands where the standby stood")
	case len(p.SentinelPublicKey) != 0 || p.SentinelAlg != "":
		return errors.New("failover: a policy with a fleet names no sentinel_public_key and no sentinel_alg: the sentinel in force in a turn is its primary's, as the fleet names it")
	case p.SentinelArming != "":
		return errors.New("failover: a policy with a fleet names no sentinel_arming: each server's sentinel names its arming in the fleet")
	case p.Primary != nil:
		return errors.New("failover: a policy with a fleet names no primary: each server is pinned in the fleet, the one the ring is on among them")
	case p.Custody == nil:
		return errors.New("failover: a policy with a fleet names the custodians that carry it out, in custody: a ring goes round under custodians and under nothing else (ADR 0044)")
	case p.Triggers.HeartbeatTimeoutSeconds <= 0:
		return errors.New("failover: a policy with a fleet counts a primary's silence, and its lease by it: triggers.heartbeat_timeout_seconds is required")
	}
	return nil
}

// validateFleet holds the fleet to what it must be: three servers or more,
// named in the order of their indices; each with a label, a place, a TEE
// that can keep a key, an endpoint, a measurement, the pin its family
// gives and a sentinel of its own; no two with one endpoint, one sentinel
// key or one chip; the fleet in two places or more; the ring on one of them,
// and begun under a policy before this one where the policy goes on with it;
// and a rule whose lease has run out before the custodians count a primary
// silent. It returns what the servers have of their own, for the custodians
// to be held against.
func (p Policy) validateFleet() (machines, error) {
	f := p.Fleet
	named := machines{signing: map[string]string{}, endpoints: map[string]string{}}
	switch {
	case len(f.Servers) < MinFleetServers:
		return named, fmt.Errorf("failover: a fleet of %d servers: a ring goes round at least %d", len(f.Servers), MinFleetServers)
	case len(f.Servers) > MaxFleetServers:
		return named, fmt.Errorf("failover: a fleet of %d servers; at most %d", len(f.Servers), MaxFleetServers)
	case f.Primary == 0 || int(f.Primary) > len(f.Servers):
		return named, fmt.Errorf("failover: fleet.primary %d: the ring is on one of the fleet's servers, named by its index from 1 to %d", f.Primary, len(f.Servers))
	}
	if f.GoesOn != nil {
		if err := f.GoesOn.validate(p.Serial); err != nil {
			return named, err
		}
	}
	if err := f.Rule.validate(p.Triggers.HeartbeatTimeoutSeconds); err != nil {
		return named, err
	}
	chips := map[string]string{}
	places := map[string]bool{}
	for i, s := range f.Servers {
		who := fmt.Sprintf("fleet server %d", i+1)
		if s.Index != uint32(i+1) {
			return named, fmt.Errorf("failover: %s names the index %d; the servers are named in the order of their indices from 1", who, s.Index)
		}
		if !labelRE.MatchString(s.Label) {
			return named, fmt.Errorf("failover: %s: label %q: a label is one line of letters, digits, spaces and . _ : / -, at most 64 of them", who, s.Label)
		}
		if !placeRE.MatchString(s.Place) {
			return named, fmt.Errorf("failover: %s: place %q: a place is named in lower-case letters, digits and . _ : / -, at most 128 of them", who, s.Place)
		}
		kind, err := tee.ParseProvider(s.Kind)
		if err != nil {
			return named, fmt.Errorf("failover: %s kind: %w", who, err)
		}
		pins, err := fleetPinOf(kind)
		if err != nil {
			return named, fmt.Errorf("failover: %s: %w", who, err)
		}
		if _, err := tee.SealsToOneMachine(kind); err != nil {
			return named, fmt.Errorf("failover: %s cannot keep its sentinel's key: %w", who, err)
		}
		host, err := checkEndpoint(who, s.Endpoint)
		if err != nil {
			return named, err
		}
		if len(s.Measurements) == 0 {
			return named, fmt.Errorf("failover: %s must be pinned to at least one measurement", who)
		}
		if err := checkMeasurements(who, s.Measurements); err != nil {
			return named, err
		}
		suite, err := crypto.RecordSuite(s.Sentinel.Alg)
		if err != nil {
			return named, fmt.Errorf("failover: %s: the sentinel's alg: %w", who, err)
		}
		if len(s.Sentinel.PublicKey) != suite.PublicKeySize() {
			return named, fmt.Errorf("failover: %s: the sentinel's public_key must be %d bytes for %s", who, suite.PublicKeySize(), suite)
		}
		if err := checkPin(who+"'s sentinel", s.Kind, s.Sentinel.Measurements, s.Sentinel.AttestorPublicKey); err != nil {
			return named, err
		}
		if s.Sentinel.Arming != "" && !digestRE.MatchString(s.Sentinel.Arming) {
			return named, fmt.Errorf("failover: %s: the sentinel's arming is the digest of its arming record: 64 hex digits, lower case", who)
		}
		if err := s.Pin.validate(who, kind, pins); err != nil {
			return named, err
		}
		for _, err := range []error{
			own(named.endpoints, host, who, "endpoint"),
			own(named.signing, string(s.Sentinel.PublicKey), who+"'s sentinel", "sentinel key"),
		} {
			if err != nil {
				return named, err
			}
		}
		if s.Pin.ChipID != "" {
			if other, ok := chips[s.Pin.ChipID]; ok {
				return named, fmt.Errorf("failover: %s is pinned to the chip of %s; every server stands on its own", who, other)
			}
			chips[s.Pin.ChipID] = who
		}
		places[s.Place] = true
	}
	if len(places) < 2 {
		return named, fmt.Errorf("failover: the fleet stands in one place, %q: a ring stands in two places or more, so that a move leaves the place the primary was lost in", f.Servers[0].Place)
	}
	return named, nil
}

// validate holds the pin to what the server's family gives.
func (pin FleetPin) validate(who string, kind tee.Provider, pins int) error {
	switch pins {
	case pinAttestor:
		if pin.ChipID != "" || len(pin.CSPIDs) != 0 || pin.TCBFloor != nil {
			return fmt.Errorf("failover: %s: pin: a %s server is pinned by its sentinel's attestation key, and names no chip, no provider and no floor", who, kind)
		}
		return nil
	case pinChip:
		if !chipRE.MatchString(pin.ChipID) {
			return fmt.Errorf("failover: %s: pin.chip_id: a %s server is pinned to its chip, by its CHIP_ID as identity prints it: 64 bytes of lower-case hex", who, kind)
		}
		if len(pin.CSPIDs) != 0 {
			return fmt.Errorf("failover: %s: pin.csp_ids: a %s report names its chip; a provider is named for a server whose report names none", who, kind)
		}
	case pinProvider:
		if pin.ChipID != "" {
			return fmt.Errorf("failover: %s: pin.chip_id: a %s report names no chip (CHIP_ID is zero under a VLEK, ADR 0038); pin.csp_ids names the provider", who, kind)
		}
		if len(pin.CSPIDs) == 0 {
			return fmt.Errorf("failover: %s: pin.csp_ids: a %s server is pinned to the provider whose key signs its report: name it as the VLEK's CSP_ID spells it", who, kind)
		}
		seen := map[string]bool{}
		for _, id := range pin.CSPIDs {
			if !cspRE.MatchString(id) || strings.TrimSpace(id) != id || seen[id] {
				return fmt.Errorf("failover: %s: pin.csp_ids: %q: a provider is named once, in printable characters, at most 255 of them", who, id)
			}
			seen[id] = true
		}
	}
	if pin.TCBFloor != nil && *pin.TCBFloor == (tee.SEVTCBFloor{}) {
		return fmt.Errorf("failover: %s: pin.tcb_floor names no component of the firmware; leave it out for the verifier's own floor", who)
	}
	return nil
}

// validate holds the rule to its bounds, and the lease to the silence the
// custodians count: a primary they do not hear has halted before any of
// them decides a move (ADR 0045, decision 5).
func (r Rule) validate(heartbeatTimeout int64) error {
	most := int64(MaxRuleWait / time.Second)
	for _, d := range []struct {
		name    string
		seconds int64
		says    string
	}{
		{"fresh_seconds", r.FreshSeconds, DefaultFresh.String()},
		{"lag_seconds", r.LagSeconds, DefaultLag.String()},
		{"lease_seconds", r.LeaseSeconds, DefaultLease.String()},
		{"answer_seconds", r.AnswerSeconds, DefaultAnswer.String()},
	} {
		if d.seconds < 0 || d.seconds > most {
			return fmt.Errorf("failover: fleet.rule.%s %d: 1 second to %s (%s when the policy does not say)", d.name, d.seconds, MaxRuleWait, d.says)
		}
	}
	if lease := int64(r.Lease() / time.Second); 3*lease > 2*heartbeatTimeout {
		return fmt.Errorf("failover: fleet.rule.lease_seconds %d with a heartbeat timeout of %d seconds: the lease must be shorter than the heartbeat timeout by a third of it (at most %d here), so that a primary the custodians do not hear has halted before they move",
			lease, heartbeatTimeout, 2*heartbeatTimeout/3)
	}
	if answer, fresh := r.Answer(), r.Fresh(); answer > fresh {
		return fmt.Errorf("failover: fleet.rule.answer_seconds %d with fresh_seconds %d: a custodian waits for a server's statement no longer than a statement may be old",
			int64(answer/time.Second), int64(fresh/time.Second))
	}
	if w := r.Weights; w != nil {
		for _, n := range []int{w.Copy, w.Answer, w.Headroom, w.Processor} {
			if n < 0 || n > 100 {
				return fmt.Errorf("failover: fleet.rule.weights: a weight is 0 to 100, and %d is not", n)
			}
		}
		if sum := w.Copy + w.Answer + w.Headroom + w.Processor; sum != 100 {
			return fmt.Errorf("failover: fleet.rule.weights %d, %d, %d and %d: the weights add to 100, and these to %d", w.Copy, w.Answer, w.Headroom, w.Processor, sum)
		}
	}
	if res := r.Resources; res != nil {
		for _, n := range []int64{res.MinProcessors, res.MinMemoryBytes, res.MinBundleRoomBytes, res.MinAccelerators} {
			if n < 0 {
				return fmt.Errorf("failover: fleet.rule.resources: what a server must have is not negative, and %d is", n)
			}
		}
		if *res == (Resources{}) {
			return errors.New("failover: fleet.rule.resources names nothing a server must have; leave it out")
		}
	}
	return nil
}
