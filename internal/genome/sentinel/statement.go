// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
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
	// Alg is the signature suite the question was signed under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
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

// StatementQueryCheck is what a fleet server holds a question to: the
// policy it stands under, itself, and those the policy names.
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
	switch {
	case q.PolicySerial != c.PolicySerial || q.PolicySHA256 != c.PolicySHA256:
		return StatementQuery{}, fmt.Errorf("sentinel: the question is under policy serial %d (%s); this server stands under serial %d (%s)",
			q.PolicySerial, shortDigest(q.PolicySHA256), c.PolicySerial, shortDigest(c.PolicySHA256))
	case q.Server != c.Server:
		return StatementQuery{}, fmt.Errorf("sentinel: the question is to fleet server %d; this is fleet server %d", q.Server, c.Server)
	}
	var (
		key crypto.SuitePublicKey
		ok  bool
	)
	if q.Asker.Server != 0 {
		if c.FleetServer != nil {
			key, ok = c.FleetServer(q.Asker.Server)
		}
	} else if c.Custodian != nil {
		var index uint32
		if key, index, ok = c.Custodian(q.Asker.Custodian); ok && q.Asker.Index != index {
			return StatementQuery{}, fmt.Errorf("sentinel: the question is custodian %d's (%q); the policy gives that key the place %d", q.Asker.Index, q.Asker.Custodian, index)
		}
	}
	switch {
	case !ok:
		return StatementQuery{}, fmt.Errorf("sentinel: %s is not one this server's policy names: it is not answered", q.Asker)
	case q.SigningKey != SigningKeyDigest(key):
		return StatementQuery{}, fmt.Errorf("sentinel: the question names the signing key %s; the policy's %s signs under %s", shortDigest(q.SigningKey), q.Asker, shortDigest(SigningKeyDigest(key)))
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
	// own records: the turn a genome key was last assembled on it in.
	// Absent when it knows none.
	Turn *uint64 `json:"turn,omitempty"`
	// StopSerial is the serial of the operator's stop list the server's
	// sentinel holds. Absent when it holds none.
	StopSerial *uint64 `json:"stop_serial,omitempty"`
	// Whole is the newest generation the server holds whole. Absent when
	// it holds none.
	Whole *HeldWhole `json:"whole,omitempty"`
	// Machine is what the server's machine has, as its system says it.
	// Absent where the system does not say.
	Machine     *machine.Resources `json:"machine,omitempty"`
	Attestation *Attestation       `json:"attestation,omitempty"`
	// Alg is the signature suite the statement was signed under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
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
	return s.Attestation.validate()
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
}

// ParseStatement decodes a fleet server's statement and accepts it only
// when it is well formed, is under the asker's policy and of the server
// that was asked, answers this asker's question — its number —, is signed
// under that server's sentinel key, and carries the report of that
// server's TEE. It returns the statement and the measurement it was
// attested at.
func ParseStatement(raw []byte, c StatementCheck) (Statement, tee.Measurement, error) {
	if len(raw) > MaxStatementBytes {
		return Statement{}, nil, fmt.Errorf("sentinel: a statement of %d bytes; at most %d", len(raw), MaxStatementBytes)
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
	return s, m, nil
}
