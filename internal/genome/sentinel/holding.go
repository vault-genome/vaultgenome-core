// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A custodian destroys the key a share was dealt to only when the standby
// holds a later generation whole (ADR 0042, decision 9): until then that
// generation may be the last the standby could restore, and the key that
// opens the custodian's share of it is still required. What the standby
// holds is the standby's to say. The custodian asks it, under its own
// signature and with a number of its own; the standby's chip quotes over
// the answer.

// HoldingQuerySchema names a custodian's question to the standby, and
// HoldingSchema the standby's answer: the newest generation it holds
// whole.
const (
	HoldingQuerySchema = "vault-genome/standby-holding-query/v1"
	HoldingSchema      = "vault-genome/standby-holding/v1"
)

// Bounds of a question and an answer. The number of a question is fresh
// randomness of at least a nonce's length (tee.NonceMinBytes); an answer
// carries a chip's report, as a custodian's word does.
const (
	MaxHoldingNonce = 64
	MaxHoldingBytes = 64 << 10
)

// HoldingQuery is a custodian's question to the standby of its policy:
// which is the newest generation you hold whole? It is signed under the
// custodian's signing key, which the operator's policy names, so that the
// standby's chip answers the policy's custodians and no one else, and
// counts each one's questions by itself.
type HoldingQuery struct {
	Schema string `json:"schema"`
	// PolicySerial and PolicySHA256 are the operator's policy the
	// custodian carries out, and Sentinel the sentinel whose generations
	// it asks about.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	Sentinel     string `json:"sentinel"`
	// Custodian is the custodian's signing key ID and Index its place, as
	// the policy names them; SigningKey is the hex SHA-256 of the public
	// key the question is signed under.
	Custodian  string `json:"custodian"`
	SigningKey string `json:"signing_key"`
	Index      uint32 `json:"index"`
	// Nonce is the custodian's number for this question: the answer
	// carries it under the chip's report, so an answer to an earlier
	// question is not an answer to this one.
	Nonce []byte    `json:"nonce"`
	At    time.Time `json:"at"`
	// Alg is the signature suite the question was signed under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

func (q HoldingQuery) unsigned() any { q.Signature = nil; return q }

func (q HoldingQuery) form() error {
	switch {
	case q.Schema != HoldingQuerySchema:
		return fmt.Errorf("sentinel: schema %q, want %q", q.Schema, HoldingQuerySchema)
	case q.PolicySerial == 0 || !hexDigestRE.MatchString(q.PolicySHA256):
		return errors.New("sentinel: a question to the standby names the policy it is under, by serial and digest")
	case !sentinelIDRE.MatchString(q.Sentinel):
		return fmt.Errorf("sentinel: %q is not a sentinel key id", q.Sentinel)
	case q.Custodian == "" || len(q.Custodian) > maxWordCustodian || !hexDigestRE.MatchString(q.SigningKey):
		return errors.New("sentinel: a question to the standby names its custodian and the key it is signed under")
	case q.Index < 1 || q.Index > keyshare.MaxShares:
		return fmt.Errorf("sentinel: a question of custodian index %d; an index is 1 to %d", q.Index, keyshare.MaxShares)
	case len(q.Nonce) < tee.NonceMinBytes || len(q.Nonce) > MaxHoldingNonce:
		return fmt.Errorf("sentinel: a question's number is %d to %d bytes, not %d", tee.NonceMinBytes, MaxHoldingNonce, len(q.Nonce))
	case q.At.IsZero():
		return errors.New("sentinel: a question to the standby says when it was asked")
	}
	return nil
}

// SignHoldingQuery signs the question under the custodian's signing key,
// which signs through sign; the question must name that key (SigningKey).
func SignHoldingQuery(q HoldingQuery, pub crypto.SuitePublicKey, sign func(msg []byte) ([]byte, error)) (HoldingQuery, error) {
	if sign == nil {
		return HoldingQuery{}, errors.New("sentinel: a question to the standby is signed under its custodian's key")
	}
	q.Schema = HoldingQuerySchema
	q.Alg = crypto.RecordAlg(pub.Suite)
	if err := q.form(); err != nil {
		return HoldingQuery{}, err
	}
	if q.SigningKey != SigningKeyDigest(pub) {
		return HoldingQuery{}, fmt.Errorf("sentinel: the question names the signing key %s, the key is %s", q.SigningKey, SigningKeyDigest(pub))
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	if err != nil {
		return HoldingQuery{}, err
	}
	if q.Signature, err = sign(msg); err != nil {
		return HoldingQuery{}, fmt.Errorf("sentinel: sign the question to the standby: %w", err)
	}
	return q, nil
}

// EncodeHoldingQuery is the question as it is sent.
func EncodeHoldingQuery(q HoldingQuery) ([]byte, error) { return encode(q) }

// HoldingQueryCheck is what the standby holds a question to: the policy
// it stands under, the sentinel that policy names, and the custodians as
// that policy names them.
type HoldingQueryCheck struct {
	PolicySerial uint64
	PolicySHA256 string
	Sentinel     string
	// Custodian gives, for a custodian's signing key ID, its signing key
	// and its place in the policy; false for a key that is no custodian's.
	Custodian func(kid string) (crypto.SuitePublicKey, uint32, bool)
}

// ParseHoldingQuery decodes a question and accepts it only when it is
// well formed, is under the standby's policy and about its sentinel's
// generations, and verifies under the signing key of the custodian the
// policy names.
func ParseHoldingQuery(raw []byte, c HoldingQueryCheck) (HoldingQuery, error) {
	if len(raw) > MaxHoldingBytes {
		return HoldingQuery{}, fmt.Errorf("sentinel: a question of %d bytes; at most %d", len(raw), MaxHoldingBytes)
	}
	var q HoldingQuery
	if err := decode(raw, &q); err != nil {
		return HoldingQuery{}, err
	}
	if err := q.form(); err != nil {
		return HoldingQuery{}, err
	}
	switch {
	case q.PolicySerial != c.PolicySerial || q.PolicySHA256 != c.PolicySHA256:
		return HoldingQuery{}, fmt.Errorf("sentinel: the question is under policy serial %d (%s); this standby stands under serial %d (%s)",
			q.PolicySerial, shortDigest(q.PolicySHA256), c.PolicySerial, shortDigest(c.PolicySHA256))
	case q.Sentinel != c.Sentinel:
		return HoldingQuery{}, fmt.Errorf("sentinel: the question is about the generations of %s; this standby's policy names %s", q.Sentinel, c.Sentinel)
	}
	key, index, ok := c.Custodian(q.Custodian)
	switch {
	case !ok:
		return HoldingQuery{}, fmt.Errorf("sentinel: %q is not a custodian's signing key in this standby's policy", q.Custodian)
	case q.Index != index:
		return HoldingQuery{}, fmt.Errorf("sentinel: the question is custodian %d's (%s); the policy gives that key the place %d", q.Index, q.Custodian, index)
	case q.SigningKey != SigningKeyDigest(key):
		return HoldingQuery{}, fmt.Errorf("sentinel: the question names the signing key %s; the policy's custodian %d signs under %s", shortDigest(q.SigningKey), index, shortDigest(SigningKeyDigest(key)))
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	if err != nil {
		return HoldingQuery{}, err
	}
	if err := key.VerifyRecord(q.Alg, msg, q.Signature); err != nil {
		return HoldingQuery{}, fmt.Errorf("sentinel: the question's signature does not verify under custodian %d's key: %w", index, err)
	}
	return q, nil
}

// Holding is the standby's answer: the newest generation it holds whole
// — the seal record under the policy's sentinel key, the shares that
// record commits to, and the bundle with the digest the record names —
// or that it holds none. It carries the question's custodian and number
// and the report of the standby's TEE over all of it. The report says
// that a machine at the measurement the policy pins for the standby made
// the answer to this question; which machine it is, the certificate of
// the endpoint it was asked at says.
type Holding struct {
	Schema       string `json:"schema"`
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	Sentinel     string `json:"sentinel"`
	// Custodian and Nonce are the question's.
	Custodian string    `json:"custodian"`
	Nonce     []byte    `json:"nonce"`
	At        time.Time `json:"at"`
	// Whole is the newest generation the standby holds whole; absent when
	// it holds none.
	Whole       *WholeGeneration `json:"whole,omitempty"`
	Attestation *Attestation     `json:"attestation,omitempty"`
}

// WholeGeneration names a generation a standby holds whole.
type WholeGeneration struct {
	Generation uint64 `json:"generation"`
	KeyID      string `json:"key_id"`
	// BundleSHA256 is the digest of the bundle as the standby read it: the
	// one the generation's seal record names.
	BundleSHA256 string `json:"bundle_sha256"`
}

func (h Holding) validate() error {
	switch {
	case h.Schema != HoldingSchema:
		return fmt.Errorf("sentinel: schema %q, want %q", h.Schema, HoldingSchema)
	case h.PolicySerial == 0 || !hexDigestRE.MatchString(h.PolicySHA256):
		return errors.New("sentinel: a standby's answer names the policy it is under, by serial and digest")
	case !sentinelIDRE.MatchString(h.Sentinel):
		return fmt.Errorf("sentinel: %q is not a sentinel key id", h.Sentinel)
	case h.Custodian == "" || len(h.Custodian) > maxWordCustodian:
		return errors.New("sentinel: a standby's answer names the custodian that asked")
	case len(h.Nonce) < tee.NonceMinBytes || len(h.Nonce) > MaxHoldingNonce:
		return fmt.Errorf("sentinel: a standby's answer carries the question's number, %d to %d bytes, not %d", tee.NonceMinBytes, MaxHoldingNonce, len(h.Nonce))
	case h.At.IsZero():
		return errors.New("sentinel: a standby's answer says when it was given")
	}
	if w := h.Whole; w != nil {
		if err := checkWordGeneration(w.Generation, w.KeyID); err != nil {
			return err
		}
		if !hexDigestRE.MatchString(w.BundleSHA256) {
			return fmt.Errorf("sentinel: a standby's answer names no bundle digest for generation %d", w.Generation)
		}
	}
	return h.Attestation.validate()
}

func (h Holding) unattested() any           { h.Attestation = nil; return h }
func (h Holding) attestation() *Attestation { return h.Attestation }

// AttestHolding attaches the report of the standby's TEE over the answer.
func AttestHolding(h Holding, producer tee.Producer, kind tee.Provider) (Holding, error) {
	h.Schema = HoldingSchema
	att, err := attest(h, producer, kind)
	h.Attestation = att
	return h, err
}

// EncodeHolding is the answer as it is sent and kept.
func EncodeHolding(h Holding) ([]byte, error) { return encode(h) }

// EvidenceSHA256 names the report an answer carries: the hex SHA-256 of
// its evidence, as a custodian's record of what it did on the answer
// keeps it.
func (h Holding) EvidenceSHA256() string {
	if h.Attestation == nil {
		return ""
	}
	sum := sha256.Sum256(h.Attestation.Evidence)
	return hex.EncodeToString(sum[:])
}

// HoldingCheck is what a custodian holds the standby's answer to: its
// policy, the sentinel, itself and the number it asked with, and the
// standby's TEE as the policy pins it.
type HoldingCheck struct {
	PolicySerial uint64
	PolicySHA256 string
	Sentinel     string
	// Custodian and Nonce are the question's.
	Custodian string
	Nonce     []byte
	// Verifier verifies the report of the standby's TEE, and Measurements
	// (hex) are those the policy pins for the standby.
	Verifier     tee.Verifier
	Measurements []string
}

// ParseHolding decodes the standby's answer and accepts it only when it
// is well formed, is under the custodian's policy and about its
// sentinel's generations, answers this custodian's question — its number
// — and carries the report of a TEE at a measurement the policy pins for
// the standby. It returns the answer and the measurement it was attested
// at.
func ParseHolding(raw []byte, c HoldingCheck) (Holding, tee.Measurement, error) {
	if len(raw) > MaxHoldingBytes {
		return Holding{}, nil, fmt.Errorf("sentinel: an answer of %d bytes; at most %d", len(raw), MaxHoldingBytes)
	}
	var h Holding
	if err := decode(raw, &h); err != nil {
		return Holding{}, nil, err
	}
	if err := h.validate(); err != nil {
		return Holding{}, nil, err
	}
	switch {
	case h.PolicySerial != c.PolicySerial || h.PolicySHA256 != c.PolicySHA256:
		return Holding{}, nil, fmt.Errorf("sentinel: the standby's answer is under policy serial %d (%s); this custodian carries out serial %d (%s)",
			h.PolicySerial, shortDigest(h.PolicySHA256), c.PolicySerial, shortDigest(c.PolicySHA256))
	case h.Sentinel != c.Sentinel:
		return Holding{}, nil, fmt.Errorf("sentinel: the standby's answer is about the generations of %s; this custodian's policy names %s", h.Sentinel, c.Sentinel)
	case h.Custodian != c.Custodian:
		return Holding{}, nil, fmt.Errorf("sentinel: the standby's answer is to %s; %s asked", h.Custodian, c.Custodian)
	case !bytes.Equal(h.Nonce, c.Nonce):
		return Holding{}, nil, errors.New("sentinel: the standby's answer does not carry this question's number: it answers another question")
	}
	m, err := verifyAttestation(h, c.Verifier)
	if err != nil {
		return Holding{}, nil, fmt.Errorf("sentinel: the standby's answer: %w", err)
	}
	if !slices.Contains(c.Measurements, hex.EncodeToString(m)) {
		return Holding{}, nil, fmt.Errorf("sentinel: the standby's answer is attested at measurement %x, which the policy does not pin for the standby", m)
	}
	return h, m, nil
}
