// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package failover moves a genome to a standby when its primary can no
// longer be trusted, under a policy the operator signed in advance
// (ADR 0012).
//
// The decision is never the model's, the primary's, or the release
// authority's own. The operator signs a failover policy with the same key
// that signs the stop list (ADR 0010). The policy names the primary's
// sentinel by its public key. It names the one standby a genome may go to,
// by TEE kind, endpoint and measurement. It says which signs of failure
// count: a compromise report, or a heartbeat that stops. It also says what
// the restore must prove: a gate verdict. The release authority's executor
// only carries the policy out:
//
//   - it watches the primary's outbox, accepting nothing that does not
//     verify under the pinned sentinel key;
//   - when a trigger fires, it chooses the newest genome the sentinel
//     sealed before the trigger. It checks that genome's chain and files,
//     and it records its decision (FAILOVER_DECIDED) before any key moves;
//   - it opens the genome's escrowed key and releases it, through the
//     ordinary attested release, only to the standby the policy names. The
//     operator's stop list still applies in front of everything;
//   - it confirms the standby's signed restore, with the gate verdict the
//     policy requires, and reports how long it all took (RTO) and how much
//     state the chosen genome misses (RPO).
//
// One policy serial performs at most one failover. Moving again takes a new
// policy, and so a new operator signature for every hop. Nothing can make a
// genome travel on its own.
//
// A policy may also name the standby's own sentinel, in advance (v2, ADR
// 0041). The executor's work then goes on after the restore, and moves no
// key:
//
//   - it reads the standby's outbox for the generation after the one
//     released, checks it as it checked the primary's — the standby
//     sentinel's key, the standby TEE's report, the parent, the files — and
//     records the chain the standby continues (CHAIN_CONTINUED), once;
//   - it watches the standby as it watched the primary, and records a
//     trigger there as a failover declined: the policy names nowhere
//     further to go;
//   - restarted, it reads from its own audit log how far it got.
//
// A policy may name custodians in place of the one release authority (v3,
// ADR 0042): how many of them give a genome key back, who they are — each
// with a signing key, an escrow key, a TEE and a place of its own — and
// which machines, in which order, take the place of one that is lost.
//
// A policy may name the arming of the primary's sentinel (v4, ADR 0043):
// what its tripwires were armed with, by the digest of the record the
// sentinel keeps of it. A heartbeat or a compromise report then counts
// only on that arming, so a sentinel whose tripwires were armed anew
// without the operator's signature is, to every authority, silent.
//
// A policy may name a fleet in place of the one standby (v5, ADR 0044):
// the operator's servers a genome may go round, each with its place, its
// pin and a sentinel key of its own, the server the ring is on, and
// the rule by which the custodians choose among them. It names custodians,
// and neither a standby nor a sentinel beside the fleet's: the sentinel in
// force in a turn is its primary's. One turn of it performs at most one
// move, and it moves turn after turn with no new signature.
package failover

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/exposure"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
)

// Schema identifies version 1 of the failover policy. SchemaV2 is version
// 1 with one section more, standby.sentinel (ADR 0041): a policy carries
// it exactly when it names the standby's own sentinel, so a policy without
// the section is the v1 it always was, to the byte. SchemaV3 is a policy
// with the section custody (ADR 0042), whether or not it names the
// standby's sentinel: a policy carries it exactly when it names
// custodians, so a policy without it is the v1 or the v2 it was, to the
// byte. SchemaV4 is a policy that names the arming of the primary's
// sentinel in sentinel_arming (ADR 0043), whatever else it names — the
// standby's sentinel or not, custodians or not: a policy carries the field
// exactly when it is v4, so one without it is the v1, v2 or v3 it was, to
// the byte. SchemaV5 is a policy that names a fleet in fleet (ADR 0044),
// where the schemas before it name the one standby: it carries the fleet
// and the custodians, and no standby, no sentinel and no primary beside
// them. A policy carries the fleet exactly when it is v5, so one without it
// is the v1, v2, v3 or v4 it was, to the byte.
const (
	Schema   = "vault-genome/failover-policy/v1"
	SchemaV2 = "vault-genome/failover-policy/v2"
	SchemaV3 = "vault-genome/failover-policy/v3"
	SchemaV4 = "vault-genome/failover-policy/v4"
	SchemaV5 = "vault-genome/failover-policy/v5"
)

// Policy is the operator's signed, standing instruction for one failover.
type Policy struct {
	Schema   string    `json:"schema"`
	Serial   uint64    `json:"serial"`
	IssuedAt time.Time `json:"issued_at"`
	// NotAfter bounds how long the instruction stands.
	NotAfter time.Time `json:"not_after"`
	// SentinelPublicKey is the primary's sentinel key (Ed25519, 32 bytes):
	// only records, heartbeats and reports it signed count. A policy with
	// a fleet has none: each server's sentinel is named in the fleet.
	SentinelPublicKey []byte `json:"sentinel_public_key,omitempty"`
	// SentinelAlg is the signature suite of the sentinel's key (ADR
	// 0031): absent for ed25519, the suite id otherwise. The pinned key
	// is read under it, never guessed from its length.
	SentinelAlg crypto.SignatureSuite `json:"sentinel_alg,omitempty"`
	// SentinelArming, in a v4 policy, pins what the sentinel's tripwires
	// were armed with (ADR 0043): the digest of its arming record
	// (sentinel.Arming.Digest, hex). A heartbeat or a compromise report
	// counts only when it names this arming: the baseline of the tripwires
	// is then the operator's to change, by a new policy, and no start of
	// the sentinel's and no hand on the primary changes it quietly.
	SentinelArming string `json:"sentinel_arming,omitempty"`
	// Primary, when set, pins the primary's TEE (ADR 0017): a record from
	// the outbox counts only when it carries a report from that TEE, at
	// one of these measurements, bound to the record's content. The
	// sentinel's key alone is then not enough to keep the authority quiet.
	Primary *Primary `json:"primary,omitempty"`
	// Standby is the one destination a policy of schema v1 to v4 lets a
	// genome go to; a policy with a fleet has none.
	Standby Standby `json:"standby,omitzero"`
	// Fleet, in a v5 policy, names the servers a genome may go round, in
	// place of the one standby (ADR 0044).
	Fleet *Fleet `json:"fleet,omitempty"`
	// Custody, in a v3 policy, names the custodians that hold every genome
	// key in shares, in place of one release authority (ADR 0042).
	Custody  *Custody `json:"custody,omitempty"`
	Triggers Triggers `json:"triggers"`
	// QuarantineSeconds distrusts genomes sealed within this long before
	// the trigger: an intrusion may start before a wire sees it.
	QuarantineSeconds int64 `json:"quarantine_seconds,omitempty"`
	// MaxRPOSeconds declines a failover whose newest trustworthy genome is
	// older than this at the trigger; 0 sets no bound.
	MaxRPOSeconds int64 `json:"max_rpo_seconds,omitempty"`
	// RequireGate is the gate verdict the standby's receipt must carry:
	// EQUIVALENT (or better), EXACT, or empty for none.
	RequireGate  string `json:"require_gate,omitempty"`
	Reason       string `json:"reason,omitempty"`
	SigningKeyID string `json:"signing_key_id"`
	// Alg is the signature suite the policy was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
	// signer is the operator's key the policy was signed under (Sign) or
	// read under (Parse); not part of the document. The sentinel of the
	// policy's ring holds the operator's stop list to it (ADR 0045,
	// decision 3: the key its policy is signed with).
	signer crypto.SuitePublicKey
}

// Primary is the primary's TEE, as the policy pins it.
type Primary struct {
	Kind string `json:"kind"`
	// Measurements (hex) the primary's TEE must attest one of.
	Measurements []string `json:"measurements"`
	// AttestorPublicKey is the simulated primary's attestation key (32
	// bytes); a hardware kind leaves it empty, its chain being the
	// authority's own anchor.
	AttestorPublicKey []byte `json:"attestor_public_key,omitempty"`
}

// Standby is the one destination the policy lets a genome go to.
type Standby struct {
	Kind     string `json:"kind"`
	Endpoint string `json:"endpoint"`
	// Measurements (hex) the standby's TEE must attest one of. The release
	// also still needs the release authority's allow-list.
	Measurements []string `json:"measurements"`
	// Sentinel, in a v2 policy, names the standby's own sentinel (ADR
	// 0041): said in advance, as SentinelPublicKey and Primary say the
	// primary's.
	Sentinel *StandbySentinel `json:"sentinel,omitempty"`
}

// StandbySentinel is the standby's own sentinel, as the policy pins it:
// the key its records are signed under, and the report every one of them
// must carry — from the standby's TEE (its kind is Standby.Kind: one
// machine, one chip), at one of these measurements.
//
// Machines of one image attest one measurement, so the report says the
// record was made on such a machine and the key says on which: the key is
// sealed to the standby's chip, and must not be the primary's.
type StandbySentinel struct {
	// PublicKey is the standby sentinel's signing key, read under Alg.
	PublicKey []byte `json:"public_key"`
	// Alg is the signature suite of that key (ADR 0031): absent for
	// ed25519, the suite id otherwise.
	Alg crypto.SignatureSuite `json:"alg,omitempty"`
	// Measurements (hex) its TEE must attest one of.
	Measurements []string `json:"measurements"`
	// AttestorPublicKey is a simulated standby's attestation key (32
	// bytes); a hardware kind leaves it empty.
	AttestorPublicKey []byte `json:"attestor_public_key,omitempty"`
}

// Custody is the set of custodians that hold every genome key in shares
// (ADR 0042, decision 7): how many of them give a key back, who they are,
// and who takes the place of one that is lost.
type Custody struct {
	// Threshold is how many custodians' shares give a key back, and so
	// how many custodians must each decide before a key is released: at
	// least two.
	Threshold int `json:"threshold"`
	// Custodians hold the shares, in the order of the shares' indices
	// from 1.
	Custodians []Custodian `json:"custodians"`
	// Reserve are machines provisioned as the custodians are, their keys
	// made and sealed on them before the policy is signed. The next of
	// them, in this order, takes the place of a custodian that is lost;
	// nobody chooses.
	Reserve []Custodian `json:"reserve,omitempty"`
	// RetainGenerations is how many of the newest generations a custodian
	// keeps what opens its shares of (decision 9): two when absent. It
	// keeps more when the policy's quarantine could have a failover choose
	// an older one, and destroys the rest.
	RetainGenerations int `json:"retain_generations,omitempty"`
	// DecisionSeconds is how long a custodian's decision is open, and how
	// long the standby keeps a share it has taken (decisions 5 and 6):
	// fifteen minutes when absent. Each counts it by its own clock.
	DecisionSeconds int64 `json:"decision_seconds,omitempty"`
	// LostSeconds is how long a custodian goes without an answer of
	// another before it holds it lost (decision 8): five minutes when
	// absent. Each counts it by its own clock, and from its own start at
	// the earliest: a custodian that was not listening heard nothing, and
	// that is not the other's silence.
	LostSeconds int64 `json:"lost_seconds,omitempty"`
}

// DefaultRetainGenerations is how many generations' shares a custodian
// keeps when the policy does not say; MaxRetainGenerations bounds what it
// may say: a custodian's word names every share it holds.
const (
	DefaultRetainGenerations = 2
	MaxRetainGenerations     = sentinel.MaxWordHeld / 2
	// MaxRetainUnderQuarantine bounds retain_generations under a quarantine:
	// of a word's room, two retains and two segments of the quarantine at
	// the least, and the two runs more its window touches
	// (sentinel.Retention).
	MaxRetainUnderQuarantine = (sentinel.MaxWordHeld - 4) / 2
)

// DefaultDecisionLife is how long a custodian's decision is open when the
// policy does not say; MaxDecisionLife bounds what it may say. A standby
// must restore and gate within it for one decision to see the restore: a
// larger model takes a longer life.
const (
	DefaultDecisionLife = 15 * time.Minute
	MaxDecisionLife     = 24 * time.Hour
)

// DefaultLostAfter is how long a custodian goes without an answer of
// another before it holds it lost, when the policy does not say;
// MaxLostAfter bounds what it may say. Shorter, and a break in the
// network between two custodians is taken for a loss; longer, and the set
// stands a custodian short for that much longer.
const (
	DefaultLostAfter = 5 * time.Minute
	MaxLostAfter     = 24 * time.Hour
)

// LostAfter is how long a custodian goes without an answer of another
// before it holds it lost.
func (c *Custody) LostAfter() time.Duration {
	if c.LostSeconds == 0 {
		return DefaultLostAfter
	}
	return time.Duration(c.LostSeconds) * time.Second
}

// AnswerWait is how long a machine of the policy waits for another's
// answer in the re-dealings of its set: as long as a custodian's hearing
// waits for one when nothing else is said (hearing.AnswerWait), a sixth of
// the time after which a silent custodian is held lost. A round of a
// re-dealing waits on no member longer than that (Replacements.Round).
func (c *Custody) AnswerWait() time.Duration {
	return hearing.AnswerWait(c.LostAfter())
}

// DecisionLife is how long a custodian's decision is open, and how long
// the standby keeps a share it has taken.
func (c *Custody) DecisionLife() time.Duration {
	if c.DecisionSeconds == 0 {
		return DefaultDecisionLife
	}
	return time.Duration(c.DecisionSeconds) * time.Second
}

// Retain is how many of the newest generations a custodian keeps what
// opens its shares of.
func (c *Custody) Retain() int {
	if c.RetainGenerations == 0 {
		return DefaultRetainGenerations
	}
	return c.RetainGenerations
}

// Retention is the policy's rule of what a custodian keeps and names of a
// sentinel's chain, and of what a failover under its quarantine may
// restore (sentinel.Retention): its retain_generations, under custodians,
// and its quarantine.
func (p Policy) Retention() sentinel.Retention {
	r := sentinel.Retention{Quarantine: time.Duration(p.QuarantineSeconds) * time.Second}
	if p.Custody != nil {
		r.Retain = p.Custody.Retain()
	}
	return r
}

// Custodian is one custodian, or one machine of the reserve, as the
// policy names it.
type Custodian struct {
	// Index is the index of the custodian's shares: its place among the
	// custodians, from 1. A machine of the reserve has none until it
	// takes a place.
	Index uint32 `json:"index,omitempty"`
	// SigningKeyID and SigningPublicKey are the key the custodian signs
	// what it releases under, read under SigningAlg (ADR 0031): absent
	// for ed25519, the suite id otherwise.
	SigningKeyID     string                `json:"signing_key_id"`
	SigningPublicKey []byte                `json:"signing_public_key"`
	SigningAlg       crypto.SignatureSuite `json:"signing_alg,omitempty"`
	// EscrowPublicKeyPEM is the escrow key its shares are encapsulated
	// to, with its KEM suite (ADR 0029), as its host printed it.
	EscrowPublicKeyPEM string `json:"escrow_public_key_pem"`
	// Kind is the custodian's TEE and Measurements (hex) what it must
	// attest one of; AttestorPublicKey pins a simulated one.
	Kind              string   `json:"kind"`
	Measurements      []string `json:"measurements"`
	AttestorPublicKey []byte   `json:"attestor_public_key,omitempty"`
	// Endpoint is where the custodian is reached.
	Endpoint string `json:"endpoint"`
	// Place names what one failure or one administration can take at
	// once: a site, a provider's region, an account. Machines that name
	// one place count together against the threshold.
	Place string `json:"place"`
}

// Triggers are the signs of failure the policy acts on.
type Triggers struct {
	// CompromiseReport: a signed compromise report from the sentinel.
	CompromiseReport bool `json:"compromise_report"`
	// HeartbeatTimeoutSeconds: no new heartbeat for this long; 0 disables.
	HeartbeatTimeoutSeconds int64 `json:"heartbeat_timeout_seconds,omitempty"`
	// StoppedGraceSeconds bounds how long a heartbeat that says `stopped`
	// stands the authority down: a sentinel that does not come back
	// watching within this long is a trigger (stopped-overdue). 0 honours
	// `stopped` indefinitely, as before ADR 0017. The primary's word
	// should not disarm the authority for good.
	StoppedGraceSeconds int64 `json:"stopped_grace_seconds,omitempty"`
}

// maxDurationSeconds is the most seconds a duration of the policy is: as
// many as time.Duration holds.
const maxDurationSeconds = math.MaxInt64 / int64(time.Second)

func (p Policy) validate() error {
	// A duration is one time.Duration holds: more seconds wrap to a
	// negative one, and a quarantine of 10^10 seconds would quarantine
	// nothing (finding A6-10).
	for _, d := range []struct {
		name    string
		seconds int64
	}{
		{"heartbeat_timeout_seconds", p.Triggers.HeartbeatTimeoutSeconds}, {"stopped_grace_seconds", p.Triggers.StoppedGraceSeconds},
		{"quarantine_seconds", p.QuarantineSeconds}, {"max_rpo_seconds", p.MaxRPOSeconds},
	} {
		if d.seconds > maxDurationSeconds {
			return fmt.Errorf("failover: %s %d: a duration is at most %d seconds, as long as time.Duration holds", d.name, d.seconds, maxDurationSeconds)
		}
	}
	if err := p.validateFleetSchema(); err != nil {
		return err
	}
	switch {
	case p.Schema != Schema && p.Schema != SchemaV2 && p.Schema != SchemaV3 && p.Schema != SchemaV4 && p.Schema != SchemaV5:
		return fmt.Errorf("failover: schema %q, want %q, %q, %q, %q or %q", p.Schema, Schema, SchemaV2, SchemaV3, SchemaV4, SchemaV5)
	case p.SentinelArming == "" && p.Schema == SchemaV4:
		return fmt.Errorf("failover: schema %q names the arming of the sentinel in sentinel_arming; a policy without it is %q, %q or %q", SchemaV4, Schema, SchemaV2, SchemaV3)
	case p.SentinelArming != "" && p.Schema != SchemaV4:
		return fmt.Errorf("failover: sentinel_arming needs schema %q", SchemaV4)
	case p.SentinelArming != "" && !digestRE.MatchString(p.SentinelArming):
		return errors.New("failover: sentinel_arming is the digest of the sentinel's arming record: 64 hex digits, lower case")
	case p.Serial == 0:
		return errors.New("failover: serial must be at least 1")
	case p.IssuedAt.IsZero() || !p.NotAfter.After(p.IssuedAt):
		return errors.New("failover: issued_at required, and not_after must follow it")
	case !p.Triggers.CompromiseReport && p.Triggers.HeartbeatTimeoutSeconds <= 0:
		return errors.New("failover: the policy names no trigger")
	case p.Triggers.HeartbeatTimeoutSeconds < 0 || p.Triggers.StoppedGraceSeconds < 0 || p.QuarantineSeconds < 0 || p.MaxRPOSeconds < 0:
		return errors.New("failover: durations must not be negative")
	case p.RequireGate != "" && p.RequireGate != receipt.GateEquivalent && p.RequireGate != receipt.GateExact:
		return fmt.Errorf("failover: require_gate %q (want %s, %s or none)", p.RequireGate, receipt.GateEquivalent, receipt.GateExact)
	case p.SigningKeyID == "":
		return errors.New("failover: signing_key_id required")
	case p.Custody != nil && p.QuarantineSeconds > 0 && p.Custody.Retain() > MaxRetainUnderQuarantine:
		// What a custodian names under a quarantine is the newest retain,
		// the standby's window of retain, and the first of a run for every
		// segment the quarantine's window touches, and the anchor's
		// (sentinel.Retention): with more than this, no segment has room in
		// a word.
		return fmt.Errorf("failover: retain_generations %d with a quarantine: a custodian keeps the shares of 1 to %d generations under a quarantine, so that its word has room for the generations the quarantine is counted by", p.Custody.Retain(), MaxRetainUnderQuarantine)
	}
	if p.Fleet != nil {
		// A policy with a fleet names no sentinel and no standby of its own:
		// the fleet is held to what it must be, and the custodians against
		// what its servers have of their own.
		if _, err := crypto.RecordSuite(p.Alg); err != nil {
			return fmt.Errorf("failover: alg: %w", err)
		}
		named, err := p.validateFleet()
		if err != nil {
			return err
		}
		return p.validateCustody(named)
	}
	sentinelSuite, err := crypto.RecordSuite(p.SentinelAlg)
	if err != nil {
		return fmt.Errorf("failover: sentinel_alg: %w", err)
	}
	if len(p.SentinelPublicKey) != sentinelSuite.PublicKeySize() {
		return fmt.Errorf("failover: sentinel_public_key must be %d bytes for %s", sentinelSuite.PublicKeySize(), sentinelSuite)
	}
	if _, err := crypto.RecordSuite(p.Alg); err != nil {
		return fmt.Errorf("failover: alg: %w", err)
	}
	if _, err := tee.ParseProvider(p.Standby.Kind); err != nil {
		return fmt.Errorf("failover: standby kind: %w", err)
	}
	standby, err := checkEndpoint("standby", p.Standby.Endpoint)
	if err != nil {
		return err
	}
	if len(p.Standby.Measurements) == 0 {
		return errors.New("failover: the standby must be pinned to at least one measurement")
	}
	if err := checkMeasurements("standby", p.Standby.Measurements); err != nil {
		return err
	}
	if err := p.validateStandbySentinel(); err != nil {
		return err
	}
	named := machines{
		signing:   map[string]string{string(p.SentinelPublicKey): "the primary's sentinel"},
		endpoints: map[string]string{standby: "the standby"},
	}
	if s := p.Standby.Sentinel; s != nil {
		named.signing[string(s.PublicKey)] = "the standby's sentinel"
	}
	if err := p.validateCustody(named); err != nil {
		return err
	}
	return p.Primary.validate()
}

// machines is what the machines a policy has named so far have of their
// own — a signing key, an endpoint — each under the name of the machine
// that has it: every machine a policy names has its own.
type machines struct {
	signing, endpoints map[string]string
}

// own takes key for who, and refuses a key another machine already has.
func own(seen map[string]string, key, who, what string) error {
	if other, ok := seen[key]; ok {
		return fmt.Errorf("failover: %s has the %s of %s; every machine has its own", who, what, other)
	}
	seen[key] = who
	return nil
}

// validateStandbySentinel holds the section to its schema — v2 has it, v1
// does not — and to what it must say.
func (p Policy) validateStandbySentinel() error {
	s := p.Standby.Sentinel
	switch {
	case s == nil && p.Schema == SchemaV2:
		return fmt.Errorf("failover: schema %q names the standby's sentinel in standby.sentinel; a policy without one is %q", SchemaV2, Schema)
	case s == nil:
		return nil
	case p.Schema != SchemaV2 && p.Schema != SchemaV3 && p.Schema != SchemaV4:
		return fmt.Errorf("failover: standby.sentinel needs schema %q", SchemaV2)
	}
	suite, err := crypto.RecordSuite(s.Alg)
	if err != nil {
		return fmt.Errorf("failover: standby sentinel alg: %w", err)
	}
	if len(s.PublicKey) != suite.PublicKeySize() {
		return fmt.Errorf("failover: the standby sentinel's public_key must be %d bytes for %s", suite.PublicKeySize(), suite)
	}
	if bytes.Equal(s.PublicKey, p.SentinelPublicKey) {
		return errors.New("failover: the standby's sentinel key is the primary's; each machine's sentinel signs under its own key, or a record does not say which machine made it")
	}
	return checkPin("standby sentinel", p.Standby.Kind, s.Measurements, s.AttestorPublicKey)
}

// placeRE is what a place may be called: lower-case, so that one place
// written two ways is not counted as two.
var placeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,127}$`)

// digestRE is the digest of a record as a policy names it: an arming's, or
// the one of the policy a ring began under.
var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// validateCustody holds the section to its schema — v3 has it, v1 and v2
// do not — and to what a set of custodians must be: a threshold of at
// least two; every custodian and every machine of the reserve with a
// signing key, an escrow key, a pinned TEE that can seal, an endpoint and
// a place, none of them shared; and no place, and no family whose sealed
// keys open on more than one machine, holding as many machines as the
// threshold. The reserve counts with the custodians in the two last
// rules, because any of its machines may come to stand beside any
// custodian: the rules then hold for every set a replacement can make,
// and a replacement never has to choose. named is what the machines the
// policy names beside the custodians have of their own: the standby and
// the sentinels, or the servers of the fleet.
func (p Policy) validateCustody(named machines) error {
	c := p.Custody
	switch {
	case c == nil && p.Schema == SchemaV3:
		return fmt.Errorf("failover: schema %q names the custodians in custody; a policy without them is %q or %q", SchemaV3, Schema, SchemaV2)
	case c == nil:
		return nil
	case p.Schema != SchemaV3 && p.Schema != SchemaV4 && p.Schema != SchemaV5:
		return fmt.Errorf("failover: custody needs schema %q", SchemaV3)
	case c.Threshold < keyshare.MinThreshold || c.Threshold > len(c.Custodians) || len(c.Custodians) > keyshare.MaxShares:
		return fmt.Errorf("failover: custody of %d of %d: the threshold is at least %d and at most the number of custodians, and there are at most %d custodians",
			c.Threshold, len(c.Custodians), keyshare.MinThreshold, keyshare.MaxShares)
	case 2*c.Threshold <= len(c.Custodians):
		// Two sets of custodians that can each give a key must share a
		// custodian, or they could decide apart: one set moves the genome
		// to the standby while another goes on with the primary, and each
		// chain has custodians enough to go on (ADR 0042, decision 7). Two
		// sets of k among n share a member exactly when 2k > n.
		return fmt.Errorf("failover: custody of %d of %d: the threshold is more than half the custodians (at least %d of %d), so that any two sets of them that can each give a key share a custodian and cannot decide apart",
			c.Threshold, len(c.Custodians), len(c.Custodians)/2+1, len(c.Custodians))
	case len(c.Reserve) > keyshare.MaxShares:
		return fmt.Errorf("failover: a reserve of %d machines; at most %d", len(c.Reserve), keyshare.MaxShares)
	case c.RetainGenerations < 0 || c.RetainGenerations > MaxRetainGenerations:
		return fmt.Errorf("failover: retain_generations %d: a custodian keeps the shares of 1 to %d generations (%d when the policy does not say)", c.RetainGenerations, MaxRetainGenerations, DefaultRetainGenerations)
	case c.DecisionSeconds < 0 || c.DecisionSeconds > int64(MaxDecisionLife/time.Second):
		return fmt.Errorf("failover: decision_seconds %d: a custodian's decision is open for 1 second to %s (%s when the policy does not say)", c.DecisionSeconds, MaxDecisionLife, DefaultDecisionLife)
	case c.LostSeconds < 0 || c.LostSeconds > int64(MaxLostAfter/time.Second):
		return fmt.Errorf("failover: lost_seconds %d: a custodian holds another lost after 1 second to %s without an answer of it (%s when the policy does not say)", c.LostSeconds, MaxLostAfter, DefaultLostAfter)
	case len(c.Reserve) > 0 && len(c.Custodians) == c.Threshold:
		// A lost custodian is replaced by as many of the others as the
		// threshold, each dealing its share anew (ADR 0042, decision 8).
		return fmt.Errorf("failover: a reserve is of no use to %d of %d custodians: with one lost, fewer than %d remain to deal its replacement a share", c.Threshold, len(c.Custodians), c.Threshold)
	}
	var (
		kids      = map[string]string{}
		signing   = named.signing
		escrows   = map[string]string{}
		endpoints = named.endpoints
		places    = map[string]int{}
		// elsewhere counts, by family, the machines whose sealed keys open
		// on more than the one machine.
		elsewhere = map[string]int{}
	)
	check := func(who string, m Custodian, index uint32) error {
		if m.Index != index {
			if index == 0 {
				return fmt.Errorf("failover: %s names the index %d; a machine of the reserve has none until it takes a place", who, m.Index)
			}
			return fmt.Errorf("failover: %s names the index %d; the custodians are named in the order of their indices from 1", who, m.Index)
		}
		if m.SigningKeyID == "" {
			return fmt.Errorf("failover: %s: signing_key_id required", who)
		}
		suite, err := crypto.RecordSuite(m.SigningAlg)
		if err != nil {
			return fmt.Errorf("failover: %s: signing_alg: %w", who, err)
		}
		if len(m.SigningPublicKey) != suite.PublicKeySize() {
			return fmt.Errorf("failover: %s: signing_public_key must be %d bytes for %s", who, suite.PublicKeySize(), suite)
		}
		pub, err := escrow.ParsePublicPEM([]byte(m.EscrowPublicKeyPEM))
		if err != nil {
			return fmt.Errorf("failover: %s: escrow_public_key_pem: %w", who, err)
		}
		if err := checkPin(who, m.Kind, m.Measurements, m.AttestorPublicKey); err != nil {
			return err
		}
		ownKey, err := tee.SealsToOneMachine(tee.Provider(m.Kind))
		if err != nil {
			return fmt.Errorf("failover: %s cannot keep its keys: %w", who, err)
		}
		host, err := checkEndpoint(who, m.Endpoint)
		if err != nil {
			return err
		}
		if !placeRE.MatchString(m.Place) {
			return fmt.Errorf("failover: %s: place %q: a place is named in lower-case letters, digits and . _ : / -, at most 128 of them", who, m.Place)
		}
		for _, err := range []error{
			own(kids, m.SigningKeyID, who, "signing key ID"),
			own(signing, string(m.SigningPublicKey), who, "signing key"),
			own(escrows, escrow.KeyTag(pub), who, "escrow key"),
			own(endpoints, host, who, "endpoint"),
		} {
			if err != nil {
				return err
			}
		}
		places[m.Place]++
		if !ownKey {
			elsewhere[m.Kind]++
		}
		return nil
	}
	for i, m := range c.Custodians {
		if err := check(fmt.Sprintf("custodian %d", i+1), m, uint32(i+1)); err != nil {
			return err
		}
	}
	for i, m := range c.Reserve {
		if err := check(fmt.Sprintf("reserve machine %d", i+1), m, 0); err != nil {
			return err
		}
	}
	for _, place := range slices.Sorted(maps.Keys(places)) {
		if n := places[place]; n >= c.Threshold {
			return fmt.Errorf("failover: %d of the custodians and their reserve stand in the place %q: as many as the threshold of %d, so one place could hold enough shares for a key", n, place, c.Threshold)
		}
	}
	shared := 0
	for _, n := range elsewhere {
		shared += n
	}
	if shared >= c.Threshold {
		kinds := slices.Sorted(maps.Keys(elsewhere))
		return fmt.Errorf("failover: %d of the custodians and their reserve are %s, whose sealed keys open on any machine of the same measurement: fewer than the threshold of %d may be", shared, strings.Join(kinds, " or "), c.Threshold)
	}
	return nil
}

func (pr *Primary) validate() error {
	if pr == nil {
		return nil
	}
	return checkPin("primary", pr.Kind, pr.Measurements, pr.AttestorPublicKey)
}

// checkPin validates a TEE the policy pins a sentinel's records to: its
// kind, at least one measurement, and an attestation key exactly when the
// kind is the simulated one.
func checkPin(who, kindName string, measurements []string, attestor []byte) error {
	kind, err := tee.ParseProvider(kindName)
	if err != nil {
		return fmt.Errorf("failover: %s kind: %w", who, err)
	}
	if len(measurements) == 0 {
		return fmt.Errorf("failover: a pinned %s needs at least one measurement", who)
	}
	if err := checkMeasurements(who, measurements); err != nil {
		return err
	}
	switch {
	case kind == tee.ProviderSimulated && len(attestor) != crypto.Ed25519PublicKeySize:
		return fmt.Errorf("failover: a simulated %s is pinned by its attestation key (%d bytes)", who, crypto.Ed25519PublicKeySize)
	case kind != tee.ProviderSimulated && len(attestor) != 0:
		return fmt.Errorf("failover: a %s %s has no attestation key to pin; its chain is the authority's anchor", kind, who)
	}
	return nil
}

func checkMeasurements(who string, ms []string) error {
	for _, m := range ms {
		b, err := hex.DecodeString(m)
		if err != nil || hex.EncodeToString(b) != m {
			return fmt.Errorf("failover: %s measurement %q is not lower-case hex", who, m)
		}
		if _, err := tee.MeasurementFromBytes(b); err != nil {
			return fmt.Errorf("failover: %s measurement: %w", who, err)
		}
	}
	return nil
}

// PinsPrimary reports whether the policy pins the primary's TEE.
func (p Policy) PinsPrimary() bool { return p.Primary != nil }

// PrimaryAllows reports whether measurement is one the policy pins the
// primary at.
func (p Policy) PrimaryAllows(measurement tee.Measurement) bool {
	return p.Primary != nil && slices.Contains(p.Primary.Measurements, hex.EncodeToString(measurement))
}

// PinsArming reports whether the policy names the arming of the primary's
// sentinel.
func (p Policy) PinsArming() bool { return p.SentinelArming != "" }

// CountsArming says whether what the sentinel said on the arming of that
// digest counts under the policy: nil when the policy names no arming, or
// names this one. A heartbeat or a compromise report that names another,
// or none, is no word of the sentinel the operator armed: whoever reads it
// reads silence.
func (p Policy) CountsArming(arming string) error {
	return p.primarySentinel().CountsArming(arming)
}

// checkEndpoint accepts https, and plain http only to a loopback host. It
// returns the machine the endpoint is reached at — its host and port,
// lower-case, with the scheme's port when none is written — so that one
// machine written two ways is one machine.
func checkEndpoint(who, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("failover: %s endpoint %q is not an absolute URL", who, raw)
	}
	port := u.Port()
	switch {
	case u.Scheme == "https":
		if port == "" {
			port = "443"
		}
	case u.Scheme == "http" && exposure.IsLoopbackHost(u.Hostname()):
		if port == "" {
			port = "80"
		}
	default:
		return "", fmt.Errorf("failover: %s endpoint %q: https required (plain http only to a loopback host)", who, raw)
	}
	return strings.ToLower(u.Hostname()) + ":" + port, nil
}

func (p Policy) signedBytes() ([]byte, error) {
	p.Signature = nil
	return crypto.CanonicalJSON(p)
}

// Sign validates p and signs it with the operator key. Schema is filled in
// when empty: v5 for a policy that names a fleet; otherwise v4 for one that
// names the arming of the sentinel, v3 for one that names custodians, v2
// for one that names the standby's sentinel, and v1 for one that does none
// of these.
func Sign(p Policy, key *crypto.SigningKey) (Policy, error) {
	if key == nil {
		return Policy{}, errors.New("failover: operator key required")
	}
	if p.Schema == "" {
		p.Schema = Schema
		if p.Standby.Sentinel != nil {
			p.Schema = SchemaV2
		}
		if p.Custody != nil {
			p.Schema = SchemaV3
		}
		if p.SentinelArming != "" {
			p.Schema = SchemaV4
		}
		if p.Fleet != nil {
			p.Schema = SchemaV5
		}
	}
	p.Alg = crypto.RecordAlg(key.Suite())
	if err := p.validate(); err != nil {
		return Policy{}, err
	}
	msg, err := p.signedBytes()
	if err != nil {
		return Policy{}, err
	}
	p.Signature, err = key.Sign(msg)
	if err != nil {
		return Policy{}, err
	}
	p.signer = key.Public()
	return p, nil
}

// Parse decodes a signed policy and accepts it only if it is well formed,
// names kid as its signer and verifies under the operator key pub.
func Parse(raw []byte, pub crypto.SuitePublicKey, kid string) (Policy, error) {
	p, err := decode(raw)
	if err != nil {
		return Policy{}, err
	}
	if p.SigningKeyID != kid {
		return Policy{}, fmt.Errorf("failover: the policy is signed by %q; this authority trusts operator key %q", p.SigningKeyID, kid)
	}
	msg, err := p.signedBytes()
	if err != nil {
		return Policy{}, err
	}
	if err := pub.VerifyRecord(p.Alg, msg, p.Signature); err != nil {
		return Policy{}, fmt.Errorf("failover: signature does not verify under the operator key: %w", err)
	}
	p.signer = pub
	return p, nil
}

// decode reads a policy that has no field this build does not know, and is
// well formed. Its signature is not looked at. It is one document, with
// nothing after it, and it reads the same to every reader
// (safejson.Exact): the signature holds what was read, and the file shows
// that and nothing else to whoever inspects it (finding A6-10).
func decode(raw []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("failover: decode: %w", err)
	}
	if !safejson.Ended(dec) {
		return Policy{}, errors.New("failover: decode: trailing data after the policy")
	}
	if err := safejson.Exact(raw, p); err != nil {
		return Policy{}, fmt.Errorf("failover: decode: %w", err)
	}
	if err := p.validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// StandbySentinel returns the standby sentinel's pinned key and its ID;
// ok is false for a policy that names none.
func (p Policy) StandbySentinel() (pub crypto.SuitePublicKey, id string, ok bool) {
	s := p.Standby.Sentinel
	if s == nil {
		return crypto.SuitePublicKey{}, "", false
	}
	suite, err := crypto.RecordSuite(s.Alg)
	if err != nil {
		suite = crypto.SuiteEd25519
	}
	pub = crypto.SuitePublicKey{Suite: suite, Bytes: s.PublicKey}
	return pub, sentinel.KeyID(pub), true
}

// OneAuthority refuses a policy that names custodians: such a policy is
// carried out by them, each with its share and its own decision, and a
// release authority that is one authority, with one escrow key, has no
// part in it.
func (p Policy) OneAuthority() error {
	if c := p.Custody; c != nil {
		return fmt.Errorf("failover: policy serial %d names custodians, %d of %d (ADR 0042): it is carried out by them, each with its share, and not by one release authority with an escrow key",
			p.Serial, c.Threshold, len(c.Custodians))
	}
	return nil
}

// SigningKey is the key the custodian signs under.
func (m Custodian) SigningKey() crypto.SuitePublicKey {
	suite, err := crypto.RecordSuite(m.SigningAlg)
	if err != nil {
		suite = crypto.SuiteEd25519
	}
	return crypto.SuitePublicKey{Suite: suite, Bytes: m.SigningPublicKey}
}

// EscrowKey is the escrow key the custodian's shares are encapsulated to.
func (m Custodian) EscrowKey() (escrow.PublicKey, error) {
	return escrow.ParsePublicPEM([]byte(m.EscrowPublicKeyPEM))
}

// Sentinel returns the pinned sentinel key and its ID.
func (p Policy) Sentinel() (crypto.SuitePublicKey, string) {
	suite, err := crypto.RecordSuite(p.SentinelAlg)
	if err != nil {
		suite = crypto.SuiteEd25519
	}
	pub := crypto.SuitePublicKey{Suite: suite, Bytes: p.SentinelPublicKey}
	return pub, sentinel.KeyID(pub)
}

// Digest is the SHA-256 of the signed policy, as recorded with every
// decision taken under it.
func (p Policy) Digest() []byte {
	raw, _ := crypto.CanonicalJSON(p)
	sum := sha256.Sum256(raw)
	return sum[:]
}

// Allows reports whether the policy lets a genome go to measurement on kind.
func (p Policy) Allows(kind tee.Provider, measurement []byte) bool {
	return string(kind) == p.Standby.Kind && slices.Contains(p.Standby.Measurements, hex.EncodeToString(measurement))
}

// ActiveAt reports whether the policy stands at t.
func (p Policy) ActiveAt(t time.Time) error {
	if t.Before(p.IssuedAt.Add(-5 * time.Minute)) {
		return fmt.Errorf("failover: policy serial %d is issued at %s, in the future", p.Serial, p.IssuedAt.Format(time.RFC3339))
	}
	if !t.Before(p.NotAfter) {
		return fmt.Errorf("failover: policy serial %d expired at %s", p.Serial, p.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// CheckNotSpent refuses a policy that already carried out a failover, and
// one older than a policy the host already ran under (notRolledBack), per
// the verified audit log.
func CheckNotSpent(p Policy, events []audit_event.AuditEvent) error {
	if p.Custody != nil {
		// For a custodian the policy is spent by a restore it confirmed: a
		// decision that came to nothing is closed on its record (decision 5).
		pr, err := ReadProgress(p, events)
		switch {
		case err != nil:
			return err
		case pr.Ring != nil && pr.Spent():
			return fmt.Errorf("failover: turn %d of policy serial %d already carried out its move (decision %s): its restore is confirmed, and what is left of the turn is the chain fleet server %d goes on with",
				pr.Ring.Turn, p.Serial, pr.DecisionID, pr.Open.Server)
		case pr.Spent():
			return fmt.Errorf("failover: policy serial %d already carried out a failover (decision %s); moving again needs a new policy", p.Serial, pr.DecisionID)
		}
		return nil
	}
	for _, e := range events {
		if e.Kind != audit_event.KindFailoverDecided {
			continue
		}
		var d struct {
			Decision     string `json:"decision"`
			PolicySerial uint64 `json:"policy_serial"`
		}
		if json.Unmarshal(e.Payload, &d) != nil {
			return fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if d.PolicySerial == p.Serial && d.Decision == DecisionFailover {
			return fmt.Errorf("failover: policy serial %d already carried out a failover (audit event %s); moving again needs a new policy", p.Serial, e.EventID)
		}
	}
	return notRolledBack(p, events)
}
