// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sentinel keeps a running model's state sealed while it runs, and
// says when the machine it runs on can no longer be trusted (ADR 0012).
//
// The sentinel runs beside the workload on the primary. Whenever the state
// it watches settles into something new, it seals it as the next
// generation of a genome chain — the key encapsulated to the release
// authority's escrow key or, when the authority is a set of custodians
// (ADR 0042), split into shares with one encapsulated to each custodian's,
// so the primary keeps nothing that opens what it sealed — and signs a
// seal record for it. Every tick it also checks its tripwires and writes
// a signed heartbeat. When a tripwire fires it stops sealing, writes a
// signed compromise report naming the last genome sealed before it, and
// exits.
//
// Everything it writes goes to an outbox directory, replicated wherever the
// operator likes: bundles, escrow envelopes and shares are ciphertext, and
// records are public statements. The release authority reads the outbox
// with the sentinel's public key, which the operator pins in a signed
// failover policy (internal/vault/failover); a record that does not verify
// under it is ignored, so whoever can write to the outbox can hide genomes
// but never add one.
package sentinel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Schemas of the records a sentinel signs. A seal record is v2 when the
// generation's key is held by custodians in shares (ADR 0042), and the v1
// it always was when it is escrowed to one release authority. A heartbeat
// is v3 exactly when it names the arming the sentinel stands on (ADR
// 0043), whether or not it says what the custodians hold; without one it
// is v2 when it says what the custodians hold, and the v1 it always was
// otherwise. A compromise report is v2 exactly when it names the arming,
// and the v1 it always was otherwise. A sentinel of this build stands on
// an arming, and says so in both.
//
// Under a policy that names a fleet a record names the turn of the ring
// it belongs to (ADR 0044, decision 2), and is of the schema that says so
// exactly when it does: a seal record v3, a heartbeat v4, a compromise
// report v3, whatever else it names. A record that names no turn is of
// the schema it was before a policy could name a fleet, to the byte.
const (
	SealSchema         = "vault-genome/seal-record/v1"
	SealSchemaV2       = "vault-genome/seal-record/v2"
	SealSchemaV3       = "vault-genome/seal-record/v3"
	HeartbeatSchema    = "vault-genome/heartbeat/v1"
	HeartbeatSchemaV2  = "vault-genome/heartbeat/v2"
	HeartbeatSchemaV3  = "vault-genome/heartbeat/v3"
	HeartbeatSchemaV4  = "vault-genome/heartbeat/v4"
	CompromiseSchema   = "vault-genome/compromise/v1"
	CompromiseSchemaV2 = "vault-genome/compromise/v2"
	CompromiseSchemaV3 = "vault-genome/compromise/v3"
)

// Heartbeat statuses.
const (
	StatusWatching    = "watching"    // alive, sealing, wires clean
	StatusStopped     = "stopped"     // stopped by its operator: no failover
	StatusCompromised = "compromised" // a wire fired: see the compromise report
)

// Why a sentinel of a fleet's ring stops by itself (ADR 0045), as its
// stopped heartbeat says (Halt).
const (
	// HaltOperator: the operator's stop list the sentinel holds stops
	// everything, or revokes this server's measurement (decision 3).
	HaltOperator = "operator"
	// HaltNotHeard: the sentinel holds the words of fewer custodians that
	// answer a heartbeat it wrote within the lease than give a key back
	// (decision 5).
	HaltNotHeard = "not_heard"
	// HaltTurnMoved: as many custodians as give a key back are in a later
	// turn of the ring (decision 6). The sentinel's run is over.
	HaltTurnMoved = "turn_moved"
)

// HeartbeatNonceBytes is the size of the number a heartbeat of a fleet's
// ring carries (Heartbeat.Nonce).
const HeartbeatNonceBytes = 16

// Outbox file names.
const (
	HeartbeatFile  = "heartbeat.json"
	CompromiseFile = "compromise.json"
)

// BundleName, EscrowName, SharesName and RecordName are the outbox files
// of generation g: beside the bundle stands its escrow envelope or, under
// custody, the shares of its key.
func BundleName(g uint64) string { return fmt.Sprintf("gen-%06d.genome", g) }
func EscrowName(g uint64) string { return BundleName(g) + ".escrow" }
func SharesName(g uint64) string { return BundleName(g) + ".shares" }
func RecordName(g uint64) string { return fmt.Sprintf("gen-%06d.seal.json", g) }

var (
	recordNameRE = regexp.MustCompile(`^gen-([0-9]{6,})\.seal\.json$`)
	sentinelIDRE = regexp.MustCompile(`^sentinel-[0-9a-f]{16}$`)
	hexDigestRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// alarmRE is the kind of an alarm, as a record names it.
	alarmRE = regexp.MustCompile(`^[a-z][a-z-]{0,62}[a-z]$`)
)

// KeyID names a sentinel key: "sentinel-" and the first 16 hex digits of the
// SHA-256 of its public key.
func KeyID(pub crypto.SuitePublicKey) string {
	sum := sha256.Sum256(pub.Bytes)
	return "sentinel-" + hex.EncodeToString(sum[:8])
}

// IsKeyID says whether id has the form of a sentinel key's ID (KeyID): what
// names a sentinel's chain wherever a chain is named.
func IsKeyID(id string) bool { return sentinelIDRE.MatchString(id) }

// Attestation is the primary's TEE report over a record (ADR 0017). The
// report's REPORT_DATA binds the record's content — its canonical form
// without signature and without this field — so the chip signs what the
// sentinel key signs: a record forged with a stolen sentinel seed, off the
// chip, carries no report a pinning policy accepts, and a report from an
// earlier record does not fit a later one.
type Attestation struct {
	// Kind is the TEE provider that produced Evidence.
	Kind     string `json:"kind"`
	Evidence []byte `json:"evidence"`
}

// ErrUnattested reports a record without an attestation, under a policy
// that pins the primary's TEE.
var ErrUnattested = errors.New("sentinel: the record carries no attestation")

// Link points at one sealed generation.
type Link struct {
	Generation   uint64    `json:"generation"`
	BundleSHA256 string    `json:"bundle_sha256"`
	SealedAt     time.Time `json:"sealed_at"`
}

// RingTurn names one turn of a fleet's ring as a record names it (ADR 0044,
// decision 2): the operator's policy the record was made under, by its
// serial and its digest in hex, and the turn of the ring. The sentinel key in
// force in a turn is its primary's, and the same server may be the primary of
// two turns: a record of its sentinel is of the turn it names and of no other.
type RingTurn struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	Turn         uint64 `json:"turn"`
}

// PolicyName names a policy of the operator's: its serial, and its digest in
// hex.
type PolicyName struct {
	Serial uint64
	SHA256 string
}

// RingChain is the chain of one turn of a fleet's ring, as whoever is under a
// policy counts it (ADR 0044, decision 2). The turns of a ring are numbered
// for as long as it goes round, whatever policy the operator signs meanwhile:
// the next policy goes on with the ring in the turn it is in, the sentinel of
// that turn's primary goes on in the outbox it has, and what it seals there
// is one chain, whose records name the policy each was sealed under.
type RingChain struct {
	Turn uint64
	// Began is the policy the ring began under, and Policy the one the chain
	// is counted under: the same, for a ring that began with that one.
	Began, Policy PolicyName
}

// Has says whether what names a turn is of the chain: it names this turn,
// under the policy the chain is counted under, or under the one the ring
// began under, or under one the operator signed between the two. What was
// said before the ring began, or under a policy after the one the chain is
// counted under, is not.
func (c RingChain) Has(named *RingTurn) bool {
	if named == nil || named.Turn != c.Turn {
		return false
	}
	switch named.PolicySerial {
	case c.Policy.Serial:
		return named.PolicySHA256 == c.Policy.SHA256
	case c.Began.Serial:
		return named.PolicySHA256 == c.Began.SHA256
	}
	return c.Began.Serial < named.PolicySerial && named.PolicySerial < c.Policy.Serial
}

// Under is the turn of the chain as a record made under the policy it is
// counted under names it.
func (c RingChain) Under() RingTurn {
	return RingTurn{PolicySerial: c.Policy.Serial, PolicySHA256: c.Policy.SHA256, Turn: c.Turn}
}

// Name names the chain of the turn whose primary's sentinel has that ID: by
// the sentinel, the serial of the policy the ring began under, and the turn.
// It is the name of the directory a chain is kept in, one and the same for as
// long as the ring goes round.
func (c RingChain) Name(sentinelID string) string {
	return fmt.Sprintf("%s-p%d-t%d", sentinelID, c.Began.Serial, c.Turn)
}

// String names the chain as a refusal names it.
func (c RingChain) String() string {
	if c.Began == c.Policy {
		return fmt.Sprintf("turn %d under policy serial %d", c.Turn, c.Policy.Serial)
	}
	return fmt.Sprintf("turn %d under policy serial %d, of the ring that began under serial %d", c.Turn, c.Policy.Serial, c.Began.Serial)
}

// Validate holds the chain to what a policy can say of a ring: the policy it
// began under is the one in force, or one before it.
func (c RingChain) Validate() error {
	switch {
	case c.Policy.Serial == 0 || !hexDigestRE.MatchString(c.Policy.SHA256):
		return errors.New("sentinel: a chain of a ring is counted under the operator's policy: its serial and its digest required")
	case c.Began.Serial == 0 || !hexDigestRE.MatchString(c.Began.SHA256):
		return errors.New("sentinel: the policy a ring began under is named by its serial and its digest")
	case c.Began.Serial > c.Policy.Serial:
		return fmt.Errorf("sentinel: a ring under policy serial %d that began under serial %d, a later one", c.Policy.Serial, c.Began.Serial)
	case (c.Began.Serial == c.Policy.Serial) != (c.Began.SHA256 == c.Policy.SHA256):
		return fmt.Errorf("sentinel: a ring under policy serial %d (%s) that began under serial %d (%s): one policy has one serial and one digest",
			c.Policy.Serial, shortDigest(c.Policy.SHA256), c.Began.Serial, shortDigest(c.Began.SHA256))
	}
	return nil
}

// ringTurn is the turn a record's custody names under its policy; nil when
// it names none.
func ringTurn(policySerial uint64, policySHA256 string, turn *uint64) *RingTurn {
	if turn == nil {
		return nil
	}
	return &RingTurn{PolicySerial: policySerial, PolicySHA256: policySHA256, Turn: *turn}
}

// turnName names a turn, or the lack of one, as a refusal names it.
func turnName(turn *uint64) string {
	if turn == nil {
		return "no turn"
	}
	return fmt.Sprintf("turn %d", *turn)
}

func (l *Link) validate() error {
	if l == nil {
		return nil
	}
	if !hexDigestRE.MatchString(l.BundleSHA256) || l.SealedAt.IsZero() {
		return errors.New("sentinel: malformed link")
	}
	return nil
}

// Custody says how a generation's key is held when custodians hold it in
// shares (ADR 0042): the sharing and its commitments, the file of the
// shares, which custodian was dealt which index, and the set of custodians
// they are. It is under the sentinel's signature and the chip's report like
// the rest of the record, so the commitments every share is checked against
// are the sentinel's, and so is the set the shares are dealt to.
type Custody struct {
	Scheme    string `json:"scheme"`
	Threshold int    `json:"threshold"`
	// Commitments are the commitments of the sharing (keyshare.Commitments).
	Commitments keyshare.Commitments `json:"commitments"`
	// Shares is the outbox file of the custodians' shares, and SharesSHA256
	// the SHA-256 of that file as the sentinel wrote it, in hex. Whoever
	// holds a copy has that file or has not what the sentinel dealt
	// (ErrOtherShares): another hand can put an envelope in the place of
	// one of the sentinel's — to the same key, which is public —, and a
	// share that then does not open is no dealing of the sentinel's, and
	// nothing to hold against it.
	Shares       string      `json:"shares"`
	SharesSHA256 string      `json:"shares_sha256"`
	Custodians   []Custodian `json:"custodians"`
	// InForce names the set of custodians the shares are dealt to: the
	// re-dealing by which that set came to be in force, by its ID — the last
	// of the lineage the sentinel kept when it dealt them (LineageFile) —,
	// or none for the custodians the policy names (ADR 0042, decision 9).
	// Whoever holds the record holds the dealing to that set, and to no
	// other: a set it does not know yet is one it cannot judge the dealing
	// by yet.
	InForce string `json:"in_force,omitempty"`
	// PolicySerial and PolicySHA256 are the operator's policy the sentinel
	// dealt the shares under: the policy whose own set none in InForce
	// names, and under which the re-dealing it names stands. The set of a
	// record is that policy's, whatever policy its reader is under (ADR
	// 0042, decision 8, under the operator's next policy): the custodians
	// of a later policy hold a dealing to the set of the policy before by
	// that set, and never by their own.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Turn is, under a policy that names a fleet, the turn of the ring the
	// generation was sealed in (ADR 0044, decision 2): the sentinel that
	// sealed it was the primary's of that turn. None under a policy that
	// names no fleet.
	Turn *uint64 `json:"turn,omitempty"`
}

// Custodian is one custodian of a sharing: the index its share has, the
// tag of the escrow key the share is encapsulated to, and the machine the
// set the share is dealt to has in that place, by its signing key ID — as
// the heartbeat names it (ADR 0042, decision 8). With the places of all of
// them the record names the set it is dealt to itself, the same for every
// reader under whatever policy: a re-dealing to that set deals nothing of
// the generation anew.
type Custodian struct {
	Index     uint32 `json:"index"`
	EscrowKey string `json:"escrow_key"`
	Custodian string `json:"custodian"`
}

// CustodyOf is the custody a seal record states for a key dealt as doc,
// whose shares stand in the outbox file named — written is that file, byte
// for byte —, to the set of custodians in force by the re-dealing named
// (none: the policy's own) — machines are the signing key IDs of that
// set's machines, in the order of their places —, under the operator's
// policy of that serial and digest — in that turn of its ring, when the
// policy names a fleet; none when it names none. A place machines names no
// machine of is left unnamed, and the record is refused.
func CustodyOf(doc escrow.Shares, file string, written []byte, inForce string, machines []string, policySerial uint64, policySHA256 string, turn *uint64) *Custody {
	c := &Custody{Scheme: doc.Scheme, Threshold: doc.Threshold, Commitments: doc.Commitments, Shares: file, SharesSHA256: SharesDigest(written),
		Custodians: make([]Custodian, len(doc.Shares)), InForce: inForce, PolicySerial: policySerial, PolicySHA256: policySHA256}
	if turn != nil {
		n := *turn
		c.Turn = &n
	}
	for i, sh := range doc.Shares {
		c.Custodians[i] = Custodian{Index: sh.Index, EscrowKey: sh.Custodian}
		if i < len(machines) {
			c.Custodians[i].Custodian = machines[i]
		}
	}
	return c
}

// SharesDigest names a shares file as a seal record names it: the hex
// SHA-256 of its bytes.
func SharesDigest(file []byte) string {
	sum := sha256.Sum256(file)
	return hex.EncodeToString(sum[:])
}

func (c *Custody) validate(generation uint64) error {
	switch {
	case c.Scheme != keyshare.Scheme:
		return fmt.Errorf("sentinel: the key's shares are of scheme %q, this build reads %q", c.Scheme, keyshare.Scheme)
	case c.Threshold < keyshare.MinThreshold || c.Threshold != c.Commitments.Threshold():
		return fmt.Errorf("sentinel: a threshold of %d with %d commitments", c.Threshold, c.Commitments.Threshold())
	case c.Shares != SharesName(generation):
		return fmt.Errorf("sentinel: generation %d names the shares file %q", generation, c.Shares)
	case !hexDigestRE.MatchString(c.SharesSHA256):
		return fmt.Errorf("sentinel: generation %d names its shares file by no digest of it", generation)
	case len(c.Custodians) < c.Threshold || len(c.Custodians) > keyshare.MaxShares:
		return fmt.Errorf("sentinel: %d custodians for a threshold of %d", len(c.Custodians), c.Threshold)
	case c.InForce != "" && !hexDigestRE.MatchString(c.InForce):
		return fmt.Errorf("sentinel: generation %d names the re-dealing the set of custodians it is dealt to came by, by its ID", generation)
	case c.PolicySerial == 0 || !hexDigestRE.MatchString(c.PolicySHA256):
		return fmt.Errorf("sentinel: generation %d names no operator's policy its shares were dealt under, by serial and digest", generation)
	}
	if err := c.Commitments.Validate(); err != nil {
		return fmt.Errorf("sentinel: the commitments of generation %d: %w", generation, err)
	}
	seen, machines := make(map[string]bool, len(c.Custodians)), make(map[string]bool, len(c.Custodians))
	for i, cu := range c.Custodians {
		if cu.Index != uint32(i+1) || cu.EscrowKey == "" || seen[cu.EscrowKey] {
			return errors.New("sentinel: the custodians are named in the order of their indices from 1, each with an escrow key of its own")
		}
		if cu.Custodian == "" || machines[cu.Custodian] {
			return fmt.Errorf("sentinel: generation %d names the machine in each place of the set its shares are dealt to, each machine in one place", generation)
		}
		seen[cu.EscrowKey], machines[cu.Custodian] = true, true
	}
	return nil
}

// SealRecord is the sentinel's signed statement that it sealed a
// generation: which files hold it, what they hash to, which key opens it
// (by ID) and where that key went — to one release authority's escrow
// key, or in shares to custodians — and the generation before it.
type SealRecord struct {
	Schema             string    `json:"schema"`
	Sentinel           string    `json:"sentinel"`
	Generation         uint64    `json:"generation"`
	Bundle             string    `json:"bundle"`
	BundleSHA256       string    `json:"bundle_sha256"`
	BundleBytes        int64     `json:"bundle_bytes"`
	KeyID              string    `json:"key_id"`
	Escrow             string    `json:"escrow,omitempty"`
	EscrowKey          string    `json:"escrow_key,omitempty"`
	Custody            *Custody  `json:"custody,omitempty"`
	PayloadSHA256      string    `json:"payload_sha256"`
	ParentBundleSHA256 string    `json:"parent_bundle_sha256,omitempty"`
	SealedAt           time.Time `json:"sealed_at"`
	// Attestation is the primary's TEE report over this record, when the
	// sentinel attests (acpctl sentinel watch --tee).
	Attestation *Attestation `json:"attestation,omitempty"`
	// Alg is the signature suite the record was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise. Under the signature,
	// outside the attestation (which binds the content alone).
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// Digest names the record and no other: the SHA-256, in hex, of its
// canonical form whole — the sentinel's signature and the chip's report
// with it. A record of the same key, sharing and generation that differs in
// any byte has another. Whoever took the record so names it on its own log
// (failover: KEY_SHARE_HELD, record_sha256).
func (r SealRecord) Digest() (string, error) {
	msg, err := crypto.CanonicalJSON(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:]), nil
}

// Link returns the record's link.
func (r SealRecord) Link() Link {
	return Link{Generation: r.Generation, BundleSHA256: r.BundleSHA256, SealedAt: r.SealedAt}
}

// Turn is the turn of a fleet's ring the generation was sealed in, under
// the policy its shares were dealt under; nil when the record names none.
func (r SealRecord) Turn() *RingTurn {
	if r.Custody == nil {
		return nil
	}
	return ringTurn(r.Custody.PolicySerial, r.Custody.PolicySHA256, r.Custody.Turn)
}

// schema is the schema a record has by where its key went, and by whether
// it names the turn it was sealed in.
func (r SealRecord) schema() string {
	switch {
	case r.Custody != nil && r.Custody.Turn != nil:
		return SealSchemaV3
	case r.Custody != nil:
		return SealSchemaV2
	}
	return SealSchema
}

func (r SealRecord) validate() error {
	switch {
	case r.Schema != SealSchema && r.Schema != SealSchemaV2 && r.Schema != SealSchemaV3:
		return fmt.Errorf("sentinel: schema %q, want %q, %q or %q", r.Schema, SealSchema, SealSchemaV2, SealSchemaV3)
	case r.Schema != r.schema():
		return fmt.Errorf("sentinel: the record is %q and says where its key went as %q does", r.Schema, r.schema())
	case !sentinelIDRE.MatchString(r.Sentinel):
		return fmt.Errorf("sentinel: %q is not a sentinel key id", r.Sentinel)
	case r.Bundle != BundleName(r.Generation):
		return fmt.Errorf("sentinel: generation %d names the bundle %q", r.Generation, r.Bundle)
	case !hexDigestRE.MatchString(r.BundleSHA256) || r.BundleBytes <= 0:
		return errors.New("sentinel: bundle digest and size required")
	case !bundle.IsKeyID(r.KeyID):
		return fmt.Errorf("sentinel: %q is not a genome key id", r.KeyID)
	case !keyOf(r.KeyID, r.Generation):
		// A key's ID names its generation (bundle.NewKeyID), and whoever
		// counts generations by their keys counts on that: the record of one
		// generation names no key of another.
		return fmt.Errorf("sentinel: generation %d names the key %q, which is the key of another generation", r.Generation, r.KeyID)
	case r.Custody == nil && r.Escrow != EscrowName(r.Generation):
		return fmt.Errorf("sentinel: generation %d names files %q and %q", r.Generation, r.Bundle, r.Escrow)
	case r.Custody == nil && r.EscrowKey == "":
		return errors.New("sentinel: escrow key tag required")
	case r.Custody != nil && (r.Escrow != "" || r.EscrowKey != ""):
		return errors.New("sentinel: a key held in shares has no escrow envelope")
	case len(r.PayloadSHA256) != len("sha256:")+64:
		return errors.New("sentinel: payload digest required")
	case (r.Generation > 0) != (r.ParentBundleSHA256 != ""):
		return errors.New("sentinel: a parent is named exactly when the generation is above 0")
	case r.ParentBundleSHA256 != "" && !hexDigestRE.MatchString(r.ParentBundleSHA256):
		return errors.New("sentinel: malformed parent digest")
	case r.SealedAt.IsZero():
		return errors.New("sentinel: sealed_at required")
	}
	if r.Custody != nil {
		if err := r.Custody.validate(r.Generation); err != nil {
			return err
		}
	}
	return r.Attestation.validate()
}

// keyOf says whether a genome key's ID names that generation.
func keyOf(keyID string, generation uint64) bool {
	g, ok := bundle.GenerationOf(keyID)
	return ok && g == generation
}

func (a *Attestation) validate() error {
	if a == nil {
		return nil
	}
	if _, err := tee.ParseProvider(a.Kind); err != nil {
		return fmt.Errorf("sentinel: attestation kind: %w", err)
	}
	if len(a.Evidence) == 0 {
		return errors.New("sentinel: attestation without evidence")
	}
	return nil
}

// Heartbeat is the sentinel's signed statement that it is alive, what it
// last sealed, and whether its wires are clean. Seq rises with every one.
type Heartbeat struct {
	Schema    string    `json:"schema"`
	Sentinel  string    `json:"sentinel"`
	Seq       uint64    `json:"seq"`
	At        time.Time `json:"at"`
	StartedAt time.Time `json:"started_at"`
	Status    string    `json:"status"`
	// Last is the newest generation sealed, nil before the first.
	Last *Link `json:"last,omitempty"`
	// Wires is how many tripwires are armed.
	Wires int `json:"wires"`
	// Arming, in a v3 heartbeat, is the digest of the arming record the
	// sentinel stands on (Arming.Digest; ADR 0043): what its tripwires
	// were armed with. A policy that names an arming counts no heartbeat
	// on another.
	Arming string `json:"arming,omitempty"`
	// Custody is what the custodians the sentinel deals to have said they
	// hold (ADR 0042, decision 4).
	Custody *HeartbeatCustody `json:"custody,omitempty"`
	// Nonce, StopSerial and Halt are said by the sentinel of a fleet's ring,
	// in a heartbeat that names its turn (v4), and in no other (ADR 0045).
	// Nonce is a number of HeartbeatNonceBytes drawn at random for this
	// heartbeat: a custodian's word names the newest it holds
	// (Word.Answers), and the sentinel counts that word from when it wrote
	// this heartbeat, by its own clock (decision 5). StopSerial is the
	// serial of the operator's stop list the sentinel holds, or, in a
	// heartbeat stopped by the operator, of the one it is stopped by; none
	// while it holds none (decision 3). Halt, in a stopped heartbeat, is why
	// the sentinel stopped by itself; one whose run was ended says none.
	Nonce       []byte       `json:"nonce,omitempty"`
	StopSerial  uint64       `json:"stop_serial,omitempty"`
	Halt        *Halt        `json:"halt,omitempty"`
	Attestation *Attestation `json:"attestation,omitempty"`
	// Alg is the signature suite the record was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise. Under the signature,
	// outside the attestation (which binds the content alone).
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// Halt is why a sentinel of a fleet's ring stopped by itself (HaltOperator,
// HaltNotHeard, HaltTurnMoved). When the ring moved on, Turn and Server are
// where it is: the turn — a later one, or the sentinel's own on a server
// of a lower index (ADR 0045, decision 6) — and the index of its primary.
type Halt struct {
	Reason string  `json:"reason"`
	Turn   *uint64 `json:"turn,omitempty"`
	Server uint32  `json:"server,omitempty"`
}

// check holds a halt to the heartbeat of turn turn that says it, under the
// stop list of serial stopSerial.
func (h *Halt) check(turn, stopSerial uint64) error {
	switch h.Reason {
	case HaltOperator:
		if stopSerial == 0 {
			return errors.New("sentinel: a heartbeat stopped under the operator's stop list names the list's serial")
		}
	case HaltNotHeard:
	case HaltTurnMoved:
		if h.Turn == nil || *h.Turn < turn || h.Server == 0 {
			return fmt.Errorf("sentinel: a heartbeat of turn %d stopped because the ring moved on names where it is: the turn, its own or a later one, and the index of that turn's primary", turn)
		}
		return nil
	default:
		return fmt.Errorf("sentinel: a heartbeat stopped for %q; a sentinel stops by itself for %q, %q or %q", h.Reason, HaltOperator, HaltNotHeard, HaltTurnMoved)
	}
	if h.Turn != nil || h.Server != 0 {
		return fmt.Errorf("sentinel: a heartbeat stopped for %q names a turn or a server; only one the ring moved on from does", h.Reason)
	}
	return nil
}

// Ended says whether the heartbeat is the last its sentinel writes: its
// process was stopped, and it names no halt, or the ring moved on from it.
// A sentinel of a ring that halted under the operator's stop, or because
// its custodians do not hear it, runs on and writes again (ADR 0045,
// decisions 3 to 6).
func (h Heartbeat) Ended() bool {
	return h.Status == StatusStopped && (h.Halt == nil || h.Halt.Reason == HaltTurnMoved)
}

// StoppedByOperator says whether the heartbeat says that the sentinel was
// stopped by its operator: its process was stopped, and it names no halt,
// or it halted under the operator's stop list. Either is a sign of life a
// custodian counts. A sentinel of a ring that halted because its
// custodians do not hear it, or because the ring moved on, is silent to
// them: they count the silence from its last heartbeat that was not so
// (ADR 0045, decisions 5 and 6).
func (h Heartbeat) StoppedByOperator() bool {
	return h.Status == StatusStopped && (h.Halt == nil || h.Halt.Reason == HaltOperator)
}

// ProcessStopped says whether the heartbeat says that the sentinel's
// operator stopped its process: it is stopped and names no halt, the last
// heartbeat the sentinel writes. That is the one stop a custodian stands
// down for, for the policy's stopped_grace_seconds. A sentinel of a ring
// halted under the operator's stop list speaks on: its heartbeats rise,
// and when they no longer do, its custodians count the silence as they
// count a working sentinel's (ADR 0045, decision 3).
func (h Heartbeat) ProcessStopped() bool {
	return h.Status == StatusStopped && h.Halt == nil
}

// HeartbeatCustody is the sentinel's account of its custodians: under
// which policy it deals, and for each custodian what its newest word
// says. It is the sentinel's reading of words the custodians signed; the
// words themselves are in the outbox (WordFile).
type HeartbeatCustody struct {
	// PolicySerial and PolicySHA256 are the operator's policy the sentinel
	// deals under: its serial, and its digest in hex, as the sentinel's
	// records name it (Custody.PolicySHA256). Whoever reads a heartbeat
	// holds it to its policy by the digest, which covers the serial.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Turn is, under a policy that names a fleet, the turn of the ring the
	// sentinel is the primary's of (ADR 0044, decision 2). None under a
	// policy that names no fleet.
	Turn *uint64 `json:"turn,omitempty"`
	// InForce is the re-dealing by which the set the sentinel deals to came
	// to be in force: the last of the lineage it keeps (LineageFile). None
	// while it deals to the custodians the policy names. LineageSHA256
	// names that lineage by the hex SHA-256 of its bytes as the outbox
	// holds them: under the sentinel's signature it says which lineage the
	// sentinel held to the policy, and a sentinel that is started again
	// knows it by that (CustodyConfig.SetTaken).
	InForce       string `json:"in_force,omitempty"`
	LineageSHA256 string `json:"lineage_sha256,omitempty"`
	// Holders are the custodians of that set in the order of their indices
	// from 1.
	Holders []Holder `json:"holders"`
}

// Holder is one custodian in a heartbeat.
type Holder struct {
	Index     uint32 `json:"index"`
	Custodian string `json:"custodian"`
	// Word is the sequence number of the newest word the sentinel holds
	// of the custodian: 0 while it holds none, and deals that custodian's
	// shares to its escrow key in the policy. WordSHA256 names that word
	// by the hex SHA-256 of its bytes as the outbox holds them (WordFile):
	// under the sentinel's signature it says which word the sentinel took,
	// and a sentinel that is started again knows the word by it (WordCheck).
	Word       uint64 `json:"word,omitempty"`
	WordSHA256 string `json:"word_sha256,omitempty"`
	// Held is the newest generation of this sentinel's whose share that
	// word says the custodian holds; absent when it says so of none.
	Held *uint64 `json:"held,omitempty"`
	// Fault is the newest generation of this sentinel's whose share that
	// word says the custodian could not take.
	Fault *HolderFault `json:"fault,omitempty"`
}

// HolderFault is a share a custodian said it could not take.
type HolderFault struct {
	Generation uint64 `json:"generation"`
	Reason     string `json:"reason"`
}

func (c *HeartbeatCustody) validate() error {
	switch {
	case c.PolicySerial == 0 || !hexDigestRE.MatchString(c.PolicySHA256):
		return errors.New("sentinel: a heartbeat names the policy its custodians are under, by its serial and its digest")
	case len(c.Holders) < keyshare.MinThreshold || len(c.Holders) > keyshare.MaxShares:
		return fmt.Errorf("sentinel: a heartbeat of %d custodians", len(c.Holders))
	case c.InForce != "" && !hexDigestRE.MatchString(c.InForce):
		return errors.New("sentinel: a heartbeat names the re-dealing its custodians' set came by, by its ID")
	case (c.InForce == "") != (c.LineageSHA256 == "") || (c.LineageSHA256 != "" && !hexDigestRE.MatchString(c.LineageSHA256)):
		return errors.New("sentinel: a heartbeat names the lineage of its custodians' set by the re-dealing it came by and by the lineage's digest, both or neither")
	}
	seen := make(map[string]bool, len(c.Holders))
	for i, h := range c.Holders {
		switch {
		case h.Index != uint32(i+1) || h.Custodian == "" || len(h.Custodian) > maxWordCustodian || seen[h.Custodian]:
			return errors.New("sentinel: a heartbeat names its custodians in the order of their indices from 1, each once")
		case h.Word == 0 && (h.Held != nil || h.Fault != nil):
			return fmt.Errorf("sentinel: a heartbeat says what custodian %d holds, and names no word of it", h.Index)
		case (h.Word == 0) != (h.WordSHA256 == "") || (h.WordSHA256 != "" && !hexDigestRE.MatchString(h.WordSHA256)):
			return fmt.Errorf("sentinel: a heartbeat names the word it holds of custodian %d by its number and by its digest, both or neither", h.Index)
		case h.Fault != nil && (h.Fault.Reason == "" || len(h.Fault.Reason) > MaxWordFaultReason):
			return fmt.Errorf("sentinel: a heartbeat's fault of custodian %d gives a reason of 1 to %d bytes", h.Index, MaxWordFaultReason)
		}
		seen[h.Custodian] = true
	}
	return nil
}

// Turn is the turn of a fleet's ring the sentinel says it is the primary's
// of, under the policy its custodians are under; nil when the heartbeat
// names none.
func (h Heartbeat) Turn() *RingTurn {
	if h.Custody == nil {
		return nil
	}
	return ringTurn(h.Custody.PolicySerial, h.Custody.PolicySHA256, h.Custody.Turn)
}

// schema is the schema a heartbeat has by what it says.
func (h Heartbeat) schema() string {
	switch {
	case h.Custody != nil && h.Custody.Turn != nil:
		return HeartbeatSchemaV4
	case h.Arming != "":
		return HeartbeatSchemaV3
	case h.Custody != nil:
		return HeartbeatSchemaV2
	}
	return HeartbeatSchema
}

func (h Heartbeat) validate() error {
	switch {
	case h.Schema != HeartbeatSchema && h.Schema != HeartbeatSchemaV2 && h.Schema != HeartbeatSchemaV3 && h.Schema != HeartbeatSchemaV4:
		return fmt.Errorf("sentinel: schema %q, want %q, %q, %q or %q", h.Schema, HeartbeatSchema, HeartbeatSchemaV2, HeartbeatSchemaV3, HeartbeatSchemaV4)
	case h.Schema != h.schema():
		return fmt.Errorf("sentinel: the heartbeat is %q and says of its arming and its custodians as %q does", h.Schema, h.schema())
	case h.Arming != "" && !hexDigestRE.MatchString(h.Arming):
		return errors.New("sentinel: a heartbeat names its arming by the record's digest")
	case !sentinelIDRE.MatchString(h.Sentinel):
		return fmt.Errorf("sentinel: %q is not a sentinel key id", h.Sentinel)
	case h.Seq == 0 || h.At.IsZero() || h.StartedAt.IsZero():
		return errors.New("sentinel: heartbeat seq, at and started_at required")
	case h.Status != StatusWatching && h.Status != StatusStopped && h.Status != StatusCompromised:
		return fmt.Errorf("sentinel: heartbeat status %q", h.Status)
	}
	ring := h.Schema == HeartbeatSchemaV4
	switch {
	case !ring && (len(h.Nonce) != 0 || h.StopSerial != 0 || h.Halt != nil):
		return errors.New("sentinel: a heartbeat says a number of its own, the serial of a stop list and why it halted in a turn of a fleet's ring (v4), and in no other")
	case ring && len(h.Nonce) != HeartbeatNonceBytes:
		return fmt.Errorf("sentinel: a heartbeat in a turn of a fleet's ring carries a number of its own of %d bytes, not %d", HeartbeatNonceBytes, len(h.Nonce))
	case h.Halt != nil && h.Status != StatusStopped:
		return fmt.Errorf("sentinel: a heartbeat that says %q says why it halted; only a stopped one does", h.Status)
	case h.Halt != nil:
		if err := h.Halt.check(*h.Custody.Turn, h.StopSerial); err != nil {
			return err
		}
	}
	if h.Custody != nil {
		if err := h.Custody.validate(); err != nil {
			return err
		}
	}
	if err := h.Attestation.validate(); err != nil {
		return err
	}
	return h.Last.validate()
}

// Trip is one tripwire that fired.
type Trip struct {
	// Wire is "path" or "probe".
	Wire   string `json:"wire"`
	Target string `json:"target"`
	// Want is the baseline a path wire was armed with.
	Want string `json:"want,omitempty"`
	// Got is what the wire found: a path's digest now, "missing", or a
	// probe's exit status.
	Got    string `json:"got"`
	Detail string `json:"detail,omitempty"`
}

// Compromise is the sentinel's signed report that a tripwire fired. It
// names the newest generation sealed before detection; the sentinel sealed
// nothing after.
type Compromise struct {
	Schema     string    `json:"schema"`
	Sentinel   string    `json:"sentinel"`
	DetectedAt time.Time `json:"detected_at"`
	Tripped    []Trip    `json:"tripped"`
	Last       *Link     `json:"last,omitempty"`
	// Arming, in a v2 report, is the digest of the arming record the
	// sentinel stood on when the wire fired (Arming.Digest; ADR 0043). A
	// policy that names an arming counts no report on another.
	Arming string `json:"arming,omitempty"`
	// Ring, in a v3 report, is the turn of a fleet's ring the sentinel was
	// the primary's of when the wire fired, under the operator's policy
	// that names the fleet (ADR 0044, decision 2): a report has no account
	// of custodians to name the policy in, so it names both here. None
	// under a policy that names no fleet.
	Ring        *RingTurn    `json:"ring,omitempty"`
	Attestation *Attestation `json:"attestation,omitempty"`
	// Alg is the signature suite the record was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise. Under the signature,
	// outside the attestation (which binds the content alone).
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// Turn is the turn of a fleet's ring the sentinel was the primary's of when
// the wire fired; nil when the report names none.
func (c Compromise) Turn() *RingTurn {
	if c.Ring == nil {
		return nil
	}
	ring := *c.Ring
	return &ring
}

// schema is the schema a compromise report has by what it says.
func (c Compromise) schema() string {
	switch {
	case c.Ring != nil:
		return CompromiseSchemaV3
	case c.Arming != "":
		return CompromiseSchemaV2
	}
	return CompromiseSchema
}

func (c Compromise) validate() error {
	switch {
	case c.Schema != CompromiseSchema && c.Schema != CompromiseSchemaV2 && c.Schema != CompromiseSchemaV3:
		return fmt.Errorf("sentinel: schema %q, want %q, %q or %q", c.Schema, CompromiseSchema, CompromiseSchemaV2, CompromiseSchemaV3)
	case c.Schema != c.schema():
		return fmt.Errorf("sentinel: the compromise report is %q and says of its arming and its turn as %q does", c.Schema, c.schema())
	case c.Arming != "" && !hexDigestRE.MatchString(c.Arming):
		return errors.New("sentinel: a compromise report names its arming by the record's digest")
	case c.Ring != nil && (c.Ring.PolicySerial == 0 || !hexDigestRE.MatchString(c.Ring.PolicySHA256)):
		return errors.New("sentinel: a compromise report names the turn of its ring under the operator's policy, by serial and digest")
	case !sentinelIDRE.MatchString(c.Sentinel):
		return fmt.Errorf("sentinel: %q is not a sentinel key id", c.Sentinel)
	case c.DetectedAt.IsZero() || len(c.Tripped) == 0:
		return errors.New("sentinel: a compromise report names when and which wires")
	}
	if err := c.Attestation.validate(); err != nil {
		return err
	}
	return c.Last.validate()
}

// attestable is a record that attests over its canonical form without
// signature or attestation.
type attestable interface {
	validate() error
	unattested() any
	attestation() *Attestation
}

// signable is a record of the sentinel's own: it also signs, under the
// sentinel's key, over its canonical form without its signature.
type signable interface {
	attestable
	unsigned() any
	signature() []byte
	alg() crypto.SignatureSuite
	sentinel() string
}

func (r SealRecord) unsigned() any              { r.Signature = nil; return r }
func (r SealRecord) unattested() any            { r.Signature, r.Alg, r.Attestation = nil, "", nil; return r }
func (r SealRecord) attestation() *Attestation  { return r.Attestation }
func (r SealRecord) signature() []byte          { return r.Signature }
func (r SealRecord) alg() crypto.SignatureSuite { return r.Alg }
func (r SealRecord) sentinel() string           { return r.Sentinel }
func (h Heartbeat) unsigned() any               { h.Signature = nil; return h }
func (h Heartbeat) unattested() any             { h.Signature, h.Alg, h.Attestation = nil, "", nil; return h }
func (h Heartbeat) attestation() *Attestation   { return h.Attestation }
func (h Heartbeat) signature() []byte           { return h.Signature }
func (h Heartbeat) alg() crypto.SignatureSuite  { return h.Alg }
func (h Heartbeat) sentinel() string            { return h.Sentinel }
func (c Compromise) unsigned() any              { c.Signature = nil; return c }
func (c Compromise) unattested() any            { c.Signature, c.Alg, c.Attestation = nil, "", nil; return c }
func (c Compromise) attestation() *Attestation  { return c.Attestation }
func (c Compromise) signature() []byte          { return c.Signature }
func (c Compromise) alg() crypto.SignatureSuite { return c.Alg }
func (c Compromise) sentinel() string           { return c.Sentinel }

// attestationNonce is what the TEE report binds: the record's canonical
// form without signature or attestation.
func attestationNonce(v attestable) (tee.Nonce, error) {
	msg, err := crypto.CanonicalJSON(v.unattested())
	if err != nil {
		return nil, err
	}
	return tee.Nonce(msg), nil
}

// attest asks the primary's TEE for a report over v.
func attest(v attestable, producer tee.Producer, kind tee.Provider) (*Attestation, error) {
	if err := v.validate(); err != nil {
		return nil, err
	}
	nonce, err := attestationNonce(v)
	if err != nil {
		return nil, err
	}
	ev, err := producer.Quote(nonce)
	if err != nil {
		return nil, fmt.Errorf("sentinel: attest: %w", err)
	}
	return &Attestation{Kind: string(kind), Evidence: ev}, nil
}

// verifyAttestation checks the record's report under verifier and returns
// the measurement it attests. The caller decides whether that measurement
// is the primary the policy pins.
func verifyAttestation(v attestable, verifier tee.Verifier) (tee.Measurement, error) {
	att := v.attestation()
	if att == nil {
		return nil, ErrUnattested
	}
	if verifier == nil {
		return nil, errors.New("sentinel: no verifier for the record's attestation")
	}
	nonce, err := attestationNonce(v)
	if err != nil {
		return nil, err
	}
	m, err := verifier.Verify(att.Evidence, nonce)
	if err != nil {
		return nil, fmt.Errorf("sentinel: the record's %s attestation does not verify: %w", att.Kind, err)
	}
	return m, nil
}

// claimedAttestation is what the record's report claims of its TEE — the
// measurement it names, over the record —, read with nothing that turns on
// the moment of the read (tee.Claimer): the report is not checked against
// its chip maker's certificates again. A verifier that reads no claims has
// not checked it (tee.ErrUnreachable).
func claimedAttestation(v attestable, verifier tee.Verifier) (tee.Measurement, error) {
	att := v.attestation()
	if att == nil {
		return nil, ErrUnattested
	}
	if verifier == nil {
		return nil, errors.New("sentinel: no verifier for the record's attestation")
	}
	claimer := tee.ClaimerOf(verifier)
	if claimer == nil {
		return nil, fmt.Errorf("sentinel: what the record's %s report claims is read by no verifier here: %w", att.Kind, tee.ErrUnreachable)
	}
	nonce, err := attestationNonce(v)
	if err != nil {
		return nil, err
	}
	m, err := claimer.Claimed(att.Evidence, nonce)
	if err != nil {
		return nil, fmt.Errorf("sentinel: the record's %s report claims nothing of it: %w", att.Kind, err)
	}
	return m, nil
}

// AttestRecord, AttestHeartbeat and AttestCompromise attach the primary
// TEE's report over the record; sign it afterwards, so the signature
// covers the report.
func AttestRecord(r SealRecord, producer tee.Producer, kind tee.Provider) (SealRecord, error) {
	r.Schema = r.schema()
	att, err := attest(r, producer, kind)
	r.Attestation = att
	return r, err
}

func AttestHeartbeat(h Heartbeat, producer tee.Producer, kind tee.Provider) (Heartbeat, error) {
	h.Schema = h.schema()
	att, err := attest(h, producer, kind)
	h.Attestation = att
	return h, err
}

func AttestCompromise(c Compromise, producer tee.Producer, kind tee.Provider) (Compromise, error) {
	c.Schema = c.schema()
	att, err := attest(c, producer, kind)
	c.Attestation = att
	return c, err
}

// Attested verifies the record's attestation under verifier and returns
// the measurement the primary's TEE attests; ErrUnattested when the
// record carries none.
func (r SealRecord) Attested(verifier tee.Verifier) (tee.Measurement, error) {
	return verifyAttestation(r, verifier)
}

// Claimed is what the record's report claims of its TEE — the measurement
// it names, over the record —, read with nothing that turns on the moment
// of the read (tee.Claimer; ADR 0042, "What a later reader cannot check"):
// for whoever checked the report of these very bytes when it took the
// record, and holds it so long after. It verifies nothing of the report.
func (r SealRecord) Claimed(verifier tee.Verifier) (tee.Measurement, error) {
	return claimedAttestation(r, verifier)
}

func (h Heartbeat) Attested(verifier tee.Verifier) (tee.Measurement, error) {
	return verifyAttestation(h, verifier)
}

func (c Compromise) Attested(verifier tee.Verifier) (tee.Measurement, error) {
	return verifyAttestation(c, verifier)
}

func signatureOver(v signable, key *crypto.SigningKey) ([]byte, error) {
	if key == nil {
		return nil, errors.New("sentinel: signing key required")
	}
	if err := v.validate(); err != nil {
		return nil, err
	}
	if v.sentinel() != KeyID(key.Public()) {
		return nil, fmt.Errorf("sentinel: record names %s, the key is %s", v.sentinel(), KeyID(key.Public()))
	}
	if v.alg() != crypto.RecordAlg(key.Suite()) {
		return nil, fmt.Errorf("sentinel: record names suite %q, the key signs under %s", v.alg(), key.Suite())
	}
	msg, err := crypto.CanonicalJSON(v.unsigned())
	if err != nil {
		return nil, err
	}
	return key.Sign(msg)
}

func verify(v signable, pub crypto.SuitePublicKey) error {
	if err := v.validate(); err != nil {
		return err
	}
	if v.sentinel() != KeyID(pub) {
		return fmt.Errorf("sentinel: signed by %s, the pinned sentinel is %s", v.sentinel(), KeyID(pub))
	}
	msg, err := crypto.CanonicalJSON(v.unsigned())
	if err != nil {
		return err
	}
	if err := pub.VerifyRecord(v.alg(), msg, v.signature()); err != nil {
		return fmt.Errorf("sentinel: signature does not verify under the pinned sentinel key: %w", err)
	}
	return nil
}

// SignRecord, SignHeartbeat and SignCompromise sign with the sentinel key.
func SignRecord(r SealRecord, key *crypto.SigningKey) (SealRecord, error) {
	r.Schema = r.schema()
	r.Alg = crypto.RecordAlg(key.Suite())
	sig, err := signatureOver(r, key)
	r.Signature = sig
	return r, err
}

func SignHeartbeat(h Heartbeat, key *crypto.SigningKey) (Heartbeat, error) {
	h.Schema = h.schema()
	h.Alg = crypto.RecordAlg(key.Suite())
	sig, err := signatureOver(h, key)
	h.Signature = sig
	return h, err
}

func SignCompromise(c Compromise, key *crypto.SigningKey) (Compromise, error) {
	c.Schema = c.schema()
	c.Alg = crypto.RecordAlg(key.Suite())
	sig, err := signatureOver(c, key)
	c.Signature = sig
	return c, err
}

func decode(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("sentinel: decode: %w", err)
	}
	if !safejson.Ended(dec) {
		return errors.New("sentinel: trailing data")
	}
	return nil
}

// ParseRecord, ParseHeartbeat and ParseCompromise decode a record and
// accept it only if it is well formed and verifies under pub.
func ParseRecord(raw []byte, pub crypto.SuitePublicKey) (SealRecord, error) {
	var r SealRecord
	if err := decode(raw, &r); err != nil {
		return SealRecord{}, err
	}
	return r, verify(r, pub)
}

func ParseHeartbeat(raw []byte, pub crypto.SuitePublicKey) (Heartbeat, error) {
	var h Heartbeat
	if err := decode(raw, &h); err != nil {
		return Heartbeat{}, err
	}
	return h, verify(h, pub)
}

func ParseCompromise(raw []byte, pub crypto.SuitePublicKey) (Compromise, error) {
	var c Compromise
	if err := decode(raw, &c); err != nil {
		return Compromise{}, err
	}
	return c, verify(c, pub)
}

func encode(v any) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
