// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/machine"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A custodian chooses the server a move of the ring goes to by what each
// server of the fleet says of itself (ADR 0044, decisions 3 to 5), and the
// servers of a fleet read one another's statements. What a server holds,
// what its machine has and the turn it knows are the server's to say. It
// is asked under the asker's signature and with a number of the asker's
// own; it answers under the report of its chip and under its sentinel's
// key, to that asker and that number: an answer to an earlier question, or
// to another's, is no answer to this one (RFC 9334, section 10.2).

// StatementQuerySchema names a question to a fleet server, and
// StatementSchema the server's statement of itself.
const (
	StatementQuerySchema = "vault-genome/fleet-statement-query/v1"
	StatementSchema      = "vault-genome/fleet-statement/v1"
)

// Bounds of a question and of a statement, as of a question to a standby
// and its answer (MaxHoldingNonce, MaxHoldingBytes); and the greatest
// index a server of a fleet has: an index is one byte, as a custodian's.
const (
	MaxStatementNonce = 64
	MaxStatementBytes = 64 << 10
	MaxFleetIndex     = 255
)

// StatementEvery is the pace a fleet server answers one asker at when it
// is not told another: once a second (ADR 0044, decision 3). One that was
// answered within it holds the server's statement as of now.
const StatementEvery = time.Second

// MaxAssembling bounds the keys and turns a statement names shares of, and
// MaxGaveUp the shares it says it gave up: what a server holds of either
// is bounded by what a custodian may have on it at once.
const (
	MaxAssembling = 32
	MaxGaveUp     = 32
)

// Asker is who asks a fleet server for its statement, as the operator's
// policy names it: a custodian, by its signing key ID and its place, or
// another server of the fleet, by its index. One of the two. A
// custodian's question is signed under its signing key, and a server's
// under its sentinel's key.
type Asker struct {
	Custodian string `json:"custodian,omitempty"`
	Index     uint32 `json:"index,omitempty"`
	Server    uint32 `json:"server,omitempty"`
}

var errAsker = errors.New("sentinel: who asks a fleet server is one custodian, by its signing key ID and its place, or one server of the fleet, by its index")

func (a Asker) form() error {
	switch {
	case a.Server != 0:
		if a.Custodian != "" || a.Index != 0 || a.Server > MaxFleetIndex {
			return errAsker
		}
	case a.Custodian == "" || len(a.Custodian) > maxWordCustodian || a.Index < 1 || a.Index > keyshare.MaxShares:
		return errAsker
	}
	return nil
}

// String names the asker as a refusal names it.
func (a Asker) String() string {
	if a.Server != 0 {
		return fmt.Sprintf("fleet server %d", a.Server)
	}
	return fmt.Sprintf("custodian %d (%q)", a.Index, a.Custodian)
}

// StatementQuery is a question to one server of a fleet: what do you
// hold, what has your machine, which turn do you know? It is signed under
// the key the operator's policy names for who asks, so that the server's
// chip answers those the policy names and no one else, and counts each
// one's questions by itself.
type StatementQuery struct {
	Schema string `json:"schema"`
	// PolicySerial and PolicySHA256 are the operator's policy that names
	// the fleet, and Server the server asked, by its index in that policy.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	Server       uint32 `json:"server"`
	// Asker is who asks; SigningKey is the hex SHA-256 of the public key
	// the question is signed under.
	Asker      Asker  `json:"asker"`
	SigningKey string `json:"signing_key"`
	// Nonce is the asker's number for this question: the statement carries
	// it under the chip's report.
	Nonce []byte    `json:"nonce"`
	At    time.Time `json:"at"`
	// GiveUp, in a custodian's question, asks the server to give up the
	// share that custodian released to it, before it answers (ADR 0044,
	// decision 5): the statement then says whether it did. A question
	// without it changes nothing on the server.
	GiveUp *GiveUpAsk `json:"give_up,omitempty"`
	// Alg is the signature suite the question was signed under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// GiveUpAsk names the share a custodian asks a fleet server to give up:
// its own, of a turn of the ring, released under a decision of its.
type GiveUpAsk struct {
	Turn       uint64 `json:"turn"`
	DecisionID string `json:"decision_id"`
}

func (q StatementQuery) unsigned() any { q.Signature = nil; return q }

func (q StatementQuery) form() error {
	switch {
	case q.Schema != StatementQuerySchema:
		return fmt.Errorf("sentinel: schema %q, want %q", q.Schema, StatementQuerySchema)
	case q.PolicySerial == 0 || !hexDigestRE.MatchString(q.PolicySHA256):
		return errors.New("sentinel: a question to a fleet server names the policy it is under, by serial and digest")
	case q.Server < 1 || q.Server > MaxFleetIndex:
		return fmt.Errorf("sentinel: a question to fleet server %d; an index is 1 to %d", q.Server, MaxFleetIndex)
	case !hexDigestRE.MatchString(q.SigningKey):
		return errors.New("sentinel: a question to a fleet server names the key it is signed under")
	case len(q.Nonce) < tee.NonceMinBytes || len(q.Nonce) > MaxStatementNonce:
		return fmt.Errorf("sentinel: a question's number is %d to %d bytes, not %d", tee.NonceMinBytes, MaxStatementNonce, len(q.Nonce))
	case q.At.IsZero():
		return errors.New("sentinel: a question to a fleet server says when it was asked")
	}
	if err := q.Asker.form(); err != nil {
		return err
	}
	if q.Asker.Server == q.Server {
		return fmt.Errorf("sentinel: fleet server %d is asked by itself", q.Server)
	}
	if g := q.GiveUp; g != nil {
		if q.Asker.Server != 0 {
			return errors.New("sentinel: a share is given up at the asking of the custodian that released it, and of no one else")
		}
		if err := ids.CheckWire(g.DecisionID); err != nil {
			return fmt.Errorf("sentinel: a question that asks a share to be given up names the decision it was released under: %w", err)
		}
	}
	return nil
}

// SignStatementQuery signs the question under the asker's key, which signs
// through sign; the question must name that key (SigningKey).
func SignStatementQuery(q StatementQuery, pub crypto.SuitePublicKey, sign func(msg []byte) ([]byte, error)) (StatementQuery, error) {
	if sign == nil {
		return StatementQuery{}, errors.New("sentinel: a question to a fleet server is signed under its asker's key")
	}
	q.Schema = StatementQuerySchema
	q.Alg = crypto.RecordAlg(pub.Suite)
	if err := q.form(); err != nil {
		return StatementQuery{}, err
	}
	if q.SigningKey != SigningKeyDigest(pub) {
		return StatementQuery{}, fmt.Errorf("sentinel: the question names the signing key %s, the key is %s", q.SigningKey, SigningKeyDigest(pub))
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	if err != nil {
		return StatementQuery{}, err
	}
	if q.Signature, err = sign(msg); err != nil {
		return StatementQuery{}, fmt.Errorf("sentinel: sign the question to a fleet server: %w", err)
	}
	return q, nil
}

// EncodeStatementQuery is the question as it is sent.
func EncodeStatementQuery(q StatementQuery) ([]byte, error) { return encode(q) }

// StatementQueryCheck is what a fleet server holds a question for its
// statement to: the policy it stands under, itself, and those the policy
// names.
type StatementQueryCheck struct {
	PolicySerial uint64
	PolicySHA256 string
	// Server is the server that is asked: this one, by its index.
	Server uint32
	// Custodian gives, for a custodian's signing key ID, its signing key
	// and its place in the policy; false for a key that is no custodian's.
	Custodian func(kid string) (crypto.SuitePublicKey, uint32, bool)
	// FleetServer gives, for the index of a server of the fleet, its
	// sentinel's key; false for an index the fleet has not.
	FleetServer func(index uint32) (crypto.SuitePublicKey, bool)
}

// asked holds a question to a fleet server to who it is from and to: it
// is under the server's policy and to this server, and from one the
// policy names — a custodian in the place the policy gives it, or another
// server of the fleet — who signs under the key the question names. It
// returns that key, which the question's signature is then held to.
func (c StatementQueryCheck) asked(policySerial uint64, policySHA256 string, server uint32, asker Asker, signingKey string) (crypto.SuitePublicKey, error) {
	switch {
	case policySerial != c.PolicySerial || policySHA256 != c.PolicySHA256:
		return crypto.SuitePublicKey{}, fmt.Errorf("sentinel: the question is under policy serial %d (%s); this server stands under serial %d (%s)",
			policySerial, shortDigest(policySHA256), c.PolicySerial, shortDigest(c.PolicySHA256))
	case server != c.Server:
		return crypto.SuitePublicKey{}, fmt.Errorf("sentinel: the question is to fleet server %d; this is fleet server %d", server, c.Server)
	}
	var (
		key crypto.SuitePublicKey
		ok  bool
	)
	if asker.Server != 0 {
		if c.FleetServer != nil {
			key, ok = c.FleetServer(asker.Server)
		}
	} else if c.Custodian != nil {
		var index uint32
		if key, index, ok = c.Custodian(asker.Custodian); ok && asker.Index != index {
			return crypto.SuitePublicKey{}, fmt.Errorf("sentinel: the question is custodian %d's (%q); the policy gives that key the place %d", asker.Index, asker.Custodian, index)
		}
	}
	switch {
	case !ok:
		return crypto.SuitePublicKey{}, fmt.Errorf("sentinel: %s is not one this server's policy names: it is not answered", asker)
	case signingKey != SigningKeyDigest(key):
		return crypto.SuitePublicKey{}, fmt.Errorf("sentinel: the question names the signing key %s; the policy's %s signs under %s", shortDigest(signingKey), asker, shortDigest(SigningKeyDigest(key)))
	}
	return key, nil
}

// ParseStatementQuery decodes a question and accepts it only when it is
// well formed, is under the server's policy and to this server, and
// verifies under the key the policy names for who asks.
func ParseStatementQuery(raw []byte, c StatementQueryCheck) (StatementQuery, error) {
	if len(raw) > MaxStatementBytes {
		return StatementQuery{}, fmt.Errorf("sentinel: a question of %d bytes; at most %d", len(raw), MaxStatementBytes)
	}
	var q StatementQuery
	if err := decode(raw, &q); err != nil {
		return StatementQuery{}, err
	}
	if err := q.form(); err != nil {
		return StatementQuery{}, err
	}
	key, err := c.asked(q.PolicySerial, q.PolicySHA256, q.Server, q.Asker, q.SigningKey)
	if err != nil {
		return StatementQuery{}, err
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	if err != nil {
		return StatementQuery{}, err
	}
	if err := key.VerifyRecord(q.Alg, msg, q.Signature); err != nil {
		return StatementQuery{}, fmt.Errorf("sentinel: the question's signature does not verify under the key of %s: %w", q.Asker, err)
	}
	return q, nil
}

// Statement is what a fleet server says of itself, to one asker and one
// number: the policy it stands under and the turn of its ring it knows;
// the newest generation it holds whole, and when that was sealed; and
// what its machine has. It carries the report of the server's TEE over
// all of it, and over the report the signature of the server's sentinel
// key. What a server does not know it does not say: the field is absent,
// and whoever reads the statement sees that it is.
type Statement struct {
	Schema       string `json:"schema"`
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Server is the server that says it, by its index in the policy, and
	// Sentinel the ID of its sentinel's key, which the statement is signed
	// under.
	Server   uint32 `json:"server"`
	Sentinel string `json:"sentinel"`
	// Asker and Nonce are the question's.
	Asker Asker     `json:"asker"`
	Nonce []byte    `json:"nonce"`
	At    time.Time `json:"at"`
	// Turn is the latest turn of the policy's ring the server knows by its
	// own records: the turn a genome key was last assembled on it in, or a
	// later one whose records do not read there; a primary's, the turn its
	// sentinel went on in. Absent when it knows none.
	Turn *uint64 `json:"turn,omitempty"`
	// StopSerial is the serial of the operator's stop list the server's
	// sentinel holds. Absent when it holds none.
	StopSerial *uint64 `json:"stop_serial,omitempty"`
	// Whole is the newest generation the server holds whole. Absent when
	// it holds none.
	Whole *HeldWhole `json:"whole,omitempty"`
	// Machine is what the server's machine has, as its system says it.
	// Absent where the system does not say.
	Machine *machine.Resources `json:"machine,omitempty"`
	// Assembling is what the server holds of genome keys on their way in
	// shares: for each key and each turn of the ring it holds a share of,
	// the custodians whose shares those are, and whether the key has been
	// assembled from them. Absent when it holds no share.
	Assembling []Assembling `json:"assembling,omitempty"`
	// GaveUp are the shares the server gave up at their custodians' asking
	// (StatementQuery.GiveUp) and takes no more: whose, of which turn,
	// under which decision. Absent when it gave none up.
	GaveUp []GaveUp `json:"gave_up,omitempty"`
	// Role is what the server is: the primary of Turn, standing by, or
	// halted.
	Role ServerRole `json:"role"`
	// Words are, from a primary, custodians' words its sentinel holds in
	// Turn — those it went on with, or newer of the same custodians — as
	// many as give a key back, each as its custodian gave it. They show it
	// the primary to whoever asks (ADR 0045, decision 6). Absent from a
	// server that is not the primary.
	Words       [][]byte     `json:"words,omitempty"`
	Attestation *Attestation `json:"attestation,omitempty"`
	// Alg is the signature suite the statement was signed under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// ServerRole is what a fleet server says it is (ADR 0044, decision 3).
type ServerRole string

const (
	// RolePrimary: the server's sentinel went on in the statement's turn,
	// on the words of as many custodians as give a key back, and the model
	// runs under it; the statement carries those words.
	RolePrimary ServerRole = "primary"
	// RoleStandingBy: the server holds copies of the ring's chains and may
	// be chosen; no model runs on it.
	RoleStandingBy ServerRole = "standing_by"
	// RoleHalted: the server's sentinel stopped — it reported a
	// compromise, ended, or could not be heard — and the model on it
	// stopped with it.
	RoleHalted ServerRole = "halted"
)

// wordInStatement is the most one custodian's word takes as the statement
// carries it: escrow.MaxWordBytes in base64, quoted, and the comma after
// it. statementWordBytes is that, and the word once more where the report
// of the server's TEE carries the document it was made over whole — the
// simulated TEE's does (tee.Simulated.Quote); a chip binds a digest.
const (
	wordInStatement    = (escrow.MaxWordBytes+2)/3*4 + 3
	statementWordBytes = wordInStatement + (wordInStatement+2)/3*4
)

// StatementBytesFor is the most a fleet server's statement is read within
// under a policy whose custodians give a key back at threshold:
// MaxStatementBytes, and the words a primary carries — as many as the
// threshold, each at most escrow.MaxWordBytes.
func StatementBytesFor(threshold int) int {
	return MaxStatementBytes + max(threshold, 0)*statementWordBytes
}

// Assembling is a genome key a fleet server holds shares of, of one turn of
// the ring.
type Assembling struct {
	Turn  uint64 `json:"turn"`
	KeyID string `json:"key_id"`
	// Custodians are the custodians whose shares of that key and turn the
	// server holds, by their places in the policy, in rising order.
	Custodians []uint32 `json:"custodians"`
	// Assembled says that the key has been assembled from them.
	Assembled bool `json:"assembled,omitempty"`
}

// GaveUp is a share a fleet server gave up: the custodian whose it was, by
// its place in the policy, the turn of the ring, and the custodian's
// decision the share was released under.
type GaveUp struct {
	Custodian  uint32 `json:"custodian"`
	Turn       uint64 `json:"turn"`
	DecisionID string `json:"decision_id"`
}

// HeldWhole names a generation a fleet server holds whole — its seal
// record under the key of the sentinel that sealed it, the shares that
// record commits to, and the bundle with the digest the record names —
// and when the record says it was sealed.
type HeldWhole struct {
	Generation   uint64    `json:"generation"`
	KeyID        string    `json:"key_id"`
	BundleSHA256 string    `json:"bundle_sha256"`
	SealedAt     time.Time `json:"sealed_at"`
}

func (s Statement) validate() error {
	switch {
	case s.Schema != StatementSchema:
		return fmt.Errorf("sentinel: schema %q, want %q", s.Schema, StatementSchema)
	case s.PolicySerial == 0 || !hexDigestRE.MatchString(s.PolicySHA256):
		return errors.New("sentinel: a fleet server's statement names the policy it is under, by serial and digest")
	case s.Server < 1 || s.Server > MaxFleetIndex:
		return fmt.Errorf("sentinel: a statement of fleet server %d; an index is 1 to %d", s.Server, MaxFleetIndex)
	case !sentinelIDRE.MatchString(s.Sentinel):
		return fmt.Errorf("sentinel: %q is not a sentinel key id", s.Sentinel)
	case len(s.Nonce) < tee.NonceMinBytes || len(s.Nonce) > MaxStatementNonce:
		return fmt.Errorf("sentinel: a fleet server's statement carries the question's number, %d to %d bytes, not %d", tee.NonceMinBytes, MaxStatementNonce, len(s.Nonce))
	case s.At.IsZero():
		return errors.New("sentinel: a fleet server's statement says when it was made")
	}
	if err := s.Asker.form(); err != nil {
		return err
	}
	if s.Asker.Server == s.Server {
		return fmt.Errorf("sentinel: a statement of fleet server %d to itself", s.Server)
	}
	if w := s.Whole; w != nil {
		if err := checkWordGeneration(w.Generation, w.KeyID); err != nil {
			return err
		}
		if !hexDigestRE.MatchString(w.BundleSHA256) || w.SealedAt.IsZero() {
			return fmt.Errorf("sentinel: a fleet server's statement names generation %d whole, with the digest of its bundle and when it was sealed", w.Generation)
		}
	}
	if s.Machine != nil {
		if err := s.Machine.Validate(); err != nil {
			return fmt.Errorf("sentinel: a fleet server's statement: %w", err)
		}
	}
	if err := checkAssembling(s.Assembling); err != nil {
		return err
	}
	if err := checkGaveUp(s.GaveUp); err != nil {
		return err
	}
	switch s.Role {
	case RolePrimary:
		if s.Turn == nil || len(s.Words) == 0 {
			return errors.New("sentinel: a fleet server that says it is the primary says of which turn, and carries the custodians' words it went on with")
		}
	case RoleStandingBy, RoleHalted:
		if len(s.Words) != 0 {
			return fmt.Errorf("sentinel: a fleet server %s carries %d custodians' words: words are a primary's", s.Role, len(s.Words))
		}
	default:
		return fmt.Errorf("sentinel: a fleet server says it is %q; it is the primary, standing by or halted", s.Role)
	}
	if len(s.Words) > keyshare.MaxShares {
		return fmt.Errorf("sentinel: a statement carries %d custodians' words; a policy names at most %d custodians", len(s.Words), keyshare.MaxShares)
	}
	for i, w := range s.Words {
		if len(w) == 0 || len(w) > escrow.MaxWordBytes {
			return fmt.Errorf("sentinel: word %d of the statement is %d bytes; a word is 1 to %d", i+1, len(w), escrow.MaxWordBytes)
		}
	}
	return s.Attestation.validate()
}

// checkAssembling holds what a statement says of the shares its server
// holds to its form: genome keys, each with a turn once, and the
// custodians of each by their places, each once, in rising order.
func checkAssembling(of []Assembling) error {
	if len(of) > MaxAssembling {
		return fmt.Errorf("sentinel: a fleet server's statement names %d keys and turns it holds shares of; at most %d", len(of), MaxAssembling)
	}
	type keyInTurn struct {
		keyID string
		turn  uint64
	}
	seen := map[keyInTurn]bool{}
	for _, a := range of {
		if _, genome := bundle.GenerationOf(a.KeyID); !genome {
			return fmt.Errorf("sentinel: a fleet server's statement names shares of %q, which is no genome key", a.KeyID)
		}
		if len(a.Custodians) == 0 {
			return fmt.Errorf("sentinel: a fleet server's statement names %s in turn %d and no custodian whose share of it the server holds", a.KeyID, a.Turn)
		}
		for i, c := range a.Custodians {
			if c < 1 || c > MaxFleetIndex || (i > 0 && c <= a.Custodians[i-1]) {
				return fmt.Errorf("sentinel: a fleet server's statement names the custodians whose shares of %s it holds by their places, each once, in rising order", a.KeyID)
			}
		}
		if seen[keyInTurn{a.KeyID, a.Turn}] {
			return fmt.Errorf("sentinel: a fleet server's statement names the shares of %s in turn %d twice", a.KeyID, a.Turn)
		}
		seen[keyInTurn{a.KeyID, a.Turn}] = true
	}
	return nil
}

// checkGaveUp holds what a statement says its server gave up to its form:
// a custodian by its place, and the decision by an ID, each share once.
func checkGaveUp(of []GaveUp) error {
	if len(of) > MaxGaveUp {
		return fmt.Errorf("sentinel: a fleet server's statement names %d shares it gave up; at most %d", len(of), MaxGaveUp)
	}
	seen := map[GaveUp]bool{}
	for _, g := range of {
		if g.Custodian < 1 || g.Custodian > MaxFleetIndex {
			return fmt.Errorf("sentinel: a fleet server's statement names a share it gave up as custodian %d's; a place is 1 to %d", g.Custodian, MaxFleetIndex)
		}
		if err := ids.CheckWire(g.DecisionID); err != nil {
			return fmt.Errorf("sentinel: a fleet server's statement names a share it gave up by the decision it was released under: %w", err)
		}
		if seen[g] {
			return fmt.Errorf("sentinel: a fleet server's statement names the share of custodian %d it gave up in turn %d twice", g.Custodian, g.Turn)
		}
		seen[g] = true
	}
	return nil
}

func (s Statement) unsigned() any              { s.Signature = nil; return s }
func (s Statement) unattested() any            { s.Signature, s.Alg, s.Attestation = nil, "", nil; return s }
func (s Statement) attestation() *Attestation  { return s.Attestation }
func (s Statement) signature() []byte          { return s.Signature }
func (s Statement) alg() crypto.SignatureSuite { return s.Alg }
func (s Statement) sentinel() string           { return s.Sentinel }

// AttestStatement attaches the report of the server's TEE over the
// statement, and SignStatement signs it, report and all, under the
// server's sentinel key: attest first, sign afterwards.
func AttestStatement(s Statement, producer tee.Producer, kind tee.Provider) (Statement, error) {
	s.Schema = StatementSchema
	att, err := attest(s, producer, kind)
	s.Attestation = att
	return s, err
}

func SignStatement(s Statement, key *crypto.SigningKey) (Statement, error) {
	switch {
	case key == nil:
		return Statement{}, errors.New("sentinel: a fleet server's statement is signed under its sentinel's key: none was given")
	case s.Attestation == nil:
		return Statement{}, errors.New("sentinel: a fleet server's statement is signed over the report of its TEE: it carries none")
	}
	s.Alg = crypto.RecordAlg(key.Suite())
	sig, err := signatureOver(s, key)
	s.Signature = sig
	return s, err
}

// EncodeStatement is the statement as it is sent and kept.
func EncodeStatement(s Statement) ([]byte, error) { return encode(s) }

// ReadStatement decodes a fleet server's statement as it was kept — on a
// custodian's record of what it did on it — and accepts it when it is well
// formed and signed under that sentinel key. The report it carries was
// verified when the statement was taken (ParseStatement); whoever reads it
// again from a record holds the signature, and no verifier of the chip.
func ReadStatement(raw []byte, key crypto.SuitePublicKey, threshold int) (Statement, error) {
	if n := StatementBytesFor(threshold); len(raw) > n {
		return Statement{}, fmt.Errorf("sentinel: a statement of %d bytes; at most %d", len(raw), n)
	}
	var s Statement
	if err := decode(raw, &s); err != nil {
		return Statement{}, err
	}
	if err := verify(s, key); err != nil {
		return Statement{}, err
	}
	return s, nil
}

// EvidenceSHA256 names the report a statement carries: the hex SHA-256 of
// its evidence, as a record of what was done on the statement keeps it.
func (s Statement) EvidenceSHA256() string {
	if s.Attestation == nil {
		return ""
	}
	sum := sha256.Sum256(s.Attestation.Evidence)
	return hex.EncodeToString(sum[:])
}

// StatementCheck is what an asker holds a fleet server's statement to: its
// policy, the server it asked and that server's sentinel key as the policy
// names it, itself and the number it asked with, and the server's TEE as
// the policy pins it.
type StatementCheck struct {
	PolicySerial uint64
	PolicySHA256 string
	// Server is the server that was asked, and SentinelKey its sentinel's
	// key.
	Server      uint32
	SentinelKey crypto.SuitePublicKey
	// Asker and Nonce are the question's.
	Asker Asker
	Nonce []byte
	// Verifier verifies the report of the server's own TEE, as the policy
	// pins that server: its measurements, and its machine.
	Verifier tee.Verifier
	// Words gives, for a custodian's place in the policy, what its word is
	// held to — the policy, the custodian's keys and its TEE as the policy
	// pins it — and false for a place the policy has not. Threshold is how
	// many custodians give a key back. A statement that says its server is
	// the primary is taken only with the words of that many custodians,
	// each to the statement's sentinel in its turn (wentOn).
	Words     func(index uint32) (WordCheck, bool)
	Threshold int
	// From is the turn the policy takes the ring up in
	// (CustodyConfig.From): the words of a primary of that turn name no
	// generation restored, and those of every later turn name one.
	From uint64
}

// ParseStatement decodes a fleet server's statement and accepts it only
// when it is well formed, is under the asker's policy and of the server
// that was asked, answers this asker's question — its number —, is signed
// under that server's sentinel key, and carries the report of that
// server's TEE. It returns the statement and the measurement it was
// attested at.
func ParseStatement(raw []byte, c StatementCheck) (Statement, tee.Measurement, error) {
	if n := StatementBytesFor(c.Threshold); len(raw) > n {
		return Statement{}, nil, fmt.Errorf("sentinel: a statement of %d bytes; at most %d", len(raw), n)
	}
	var s Statement
	if err := decode(raw, &s); err != nil {
		return Statement{}, nil, err
	}
	// Whose it is and what it answers first; then its form and its
	// signature (verify), and its report.
	switch {
	case s.PolicySerial != c.PolicySerial || s.PolicySHA256 != c.PolicySHA256:
		return Statement{}, nil, fmt.Errorf("sentinel: the statement is under policy serial %d (%s); it was asked under serial %d (%s)",
			s.PolicySerial, shortDigest(s.PolicySHA256), c.PolicySerial, shortDigest(c.PolicySHA256))
	case s.Server != c.Server:
		return Statement{}, nil, fmt.Errorf("sentinel: the statement is fleet server %d's; fleet server %d was asked", s.Server, c.Server)
	case s.Asker != c.Asker:
		return Statement{}, nil, fmt.Errorf("sentinel: the statement is to %s; %s asked", s.Asker, c.Asker)
	case !bytes.Equal(s.Nonce, c.Nonce):
		return Statement{}, nil, errors.New("sentinel: the statement does not carry this question's number: it answers another question")
	}
	if err := verify(s, c.SentinelKey); err != nil {
		return Statement{}, nil, fmt.Errorf("sentinel: the statement of fleet server %d: %w", c.Server, err)
	}
	m, err := verifyAttestation(s, c.Verifier)
	if err != nil {
		return Statement{}, nil, fmt.Errorf("sentinel: the statement of fleet server %d: %w", c.Server, err)
	}
	if s.Role == RolePrimary {
		if err := c.wentOn(s); err != nil {
			return Statement{}, nil, fmt.Errorf("sentinel: fleet server %d says it is the primary of turn %d: %w", c.Server, *s.Turn, err)
		}
	}
	return s, m, nil
}

// wentOn holds the words a primary's statement carries: each of a
// custodian of the policy, held to that custodian's keys and TEE, to the
// statement's sentinel in its turn; each custodian once, and as many as
// give a key back; and each naming the same generation as the one its
// chain goes on from — in a turn the ring moved into under the policy, the
// generation that move restored; in the turn the policy takes the ring up in,
// none.
func (c StatementCheck) wentOn(s Statement) error {
	switch {
	case c.Words == nil || c.Threshold < 1:
		return errors.New("whoever asked holds a custodian's word to nothing, and takes no server for the primary")
	case *s.Turn < c.From:
		return fmt.Errorf("the policy takes the ring up in turn %d", c.From)
	}
	held := map[uint32]bool{}
	var from *RestoredGeneration
	for i, raw := range s.Words {
		var whose struct {
			Index uint32 `json:"index"`
		}
		if err := json.Unmarshal(raw, &whose); err != nil {
			return fmt.Errorf("word %d is no custodian's word: %w", i+1, err)
		}
		check, ok := c.Words(whose.Index)
		if !ok {
			return fmt.Errorf("word %d is of a custodian in place %d, which the policy has not", i+1, whose.Index)
		}
		check.Turn, check.Sentinel, check.Restored = s.Turn, s.Sentinel, nil
		w, _, err := ParseWord(raw, check)
		if err != nil {
			return fmt.Errorf("word %d: %w", i+1, err)
		}
		switch {
		case held[w.Index]:
			return fmt.Errorf("custodian %d's word is carried twice", w.Index)
		case (*s.Turn > c.From) != (w.Restored != nil):
			return fmt.Errorf("custodian %d's word names %s as the generation restored; under a policy that takes the ring up in turn %d a word of a later turn names the generation the move restored, and one of that turn none", w.Index, restoredOf(w.Restored), c.From)
		case i > 0 && !sameRestored(from, w.Restored):
			return fmt.Errorf("custodian %d's word names %s as the generation restored, another custodian's %s", w.Index, restoredOf(w.Restored), restoredOf(from))
		}
		held[w.Index], from = true, w.Restored
	}
	if len(held) < c.Threshold {
		return fmt.Errorf("it carries the words of %d custodians; it takes %d to give a key back", len(held), c.Threshold)
	}
	return nil
}

// sameRestored says whether two words name the same generation restored,
// or both none.
func sameRestored(a, b *RestoredGeneration) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}
