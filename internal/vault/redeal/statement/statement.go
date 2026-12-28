// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package statement holds what the machines of a policy say to each other
// when a custodian is replaced (ADR 0042, decision 8): the question one
// asks another, with a number of its own, and the answers to it — that
// the machine asked is there, that it holds a custodian lost, and the key
// it offers for the asker's sub-shares.
//
// An answer is held to three things, as a custodian's word to a sentinel
// is (decision 4). Its signature, under the signing key the operator's
// policy names for the machine that answers: which machine. The report of
// that machine's TEE over its content, at a measurement the policy pins
// for it: which program. And the asker's number, which the answer names
// with the asker: now, and to this question — an answer given before, or
// to someone else, is no answer to this one. A statement names the key it
// is signed under, so that the statement of another machine of the same
// image, signed again under a stolen key, is not this machine's.
//
// The rules of the replacement are internal/vault/redeal's, and are held
// there to every order of acts. This package gives them nothing they have
// to trust: a statement that parses here is the machine's the policy
// names, on its chip, for this number.
package statement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Bounds of a statement.
const (
	// NumberSize is the length of an asker's number.
	NumberSize = 32
	// MaxMachineID bounds a machine's signing key ID.
	MaxMachineID = 128
	// MaxBytes bounds a statement's encoding: a report of a TEE is a few
	// kilobytes, and nothing else in a statement is large.
	MaxBytes = 64 << 10
)

var hexDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsDigest reports whether s is a digest as Digest writes one.
func IsDigest(s string) bool { return hexDigestRE.MatchString(s) }

// KeyDigest names a signing public key as a statement names its own: the
// hex SHA-256 of the key's bytes.
func KeyDigest(pub crypto.SuitePublicKey) string {
	sum := sha256.Sum256(pub.Bytes)
	return hex.EncodeToString(sum[:])
}

// Head is what every statement says of itself: the policy it is under,
// the machine that says it — the signing key ID the policy names for it,
// and the digest of the key it is signed under — the place that machine
// holds among the custodians, or takes, and when.
type Head struct {
	Schema       string    `json:"schema"`
	PolicySerial uint64    `json:"policy_serial"`
	PolicySHA256 string    `json:"policy_sha256"`
	From         string    `json:"from"`
	SigningKey   string    `json:"signing_key"`
	Place        uint32    `json:"place"`
	At           time.Time `json:"at"`
}

func (h Head) form(schema string) error {
	switch {
	case h.Schema != schema:
		return fmt.Errorf("statement: schema %q, want %q", h.Schema, schema)
	case h.PolicySerial == 0 || !hexDigestRE.MatchString(h.PolicySHA256):
		return errors.New("statement: a statement names the policy it is under, by serial and digest")
	case h.From == "" || len(h.From) > MaxMachineID || !hexDigestRE.MatchString(h.SigningKey):
		return errors.New("statement: a statement names the machine that says it and the key it is signed under")
	case h.Place < 1 || h.Place > keyshare.MaxShares:
		return fmt.Errorf("statement: a statement of place %d; a place is 1 to %d", h.Place, keyshare.MaxShares)
	case h.At.IsZero():
		return errors.New("statement: a statement says when it was made")
	}
	return nil
}

// Report is the report of a machine's TEE over a statement: it binds the
// statement's canonical form without the report and without the
// signature.
type Report struct {
	// Kind is the TEE provider that produced Evidence.
	Kind     string `json:"kind"`
	Evidence []byte `json:"evidence"`
}

// Seal is what makes a statement its machine's: the report of its TEE,
// and the signature over the statement with that report.
type Seal struct {
	Attestation *Report `json:"attestation,omitempty"`
	// Alg is the signature suite the statement was signed under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// ErrUnattested says that a statement carries no report of a TEE.
var ErrUnattested = errors.New("statement: the statement carries no report of its machine's TEE")

// said is a statement, as the functions below see it.
type said interface {
	head() *Head
	seal() *Seal
	// form holds the statement to its own form, the head included.
	form() error
}

// canonical is the statement's canonical form without its signature —
// what is signed — or, with bare, without the report and the suite too:
// what the report binds.
func canonical(s said, bare bool) ([]byte, error) {
	kept := *s.seal()
	defer func() { *s.seal() = kept }()
	if bare {
		*s.seal() = Seal{}
	} else {
		s.seal().Signature = nil
	}
	return crypto.CanonicalJSON(s)
}

// attest attaches the report of the machine's TEE over the statement.
// The statement is signed afterwards, so that the signature covers the
// report.
func attest(s said, producer tee.Producer, kind tee.Provider) error {
	if producer == nil {
		return errors.New("statement: a statement is made on its machine's TEE")
	}
	if err := s.form(); err != nil {
		return err
	}
	msg, err := canonical(s, true)
	if err != nil {
		return err
	}
	ev, err := producer.Quote(tee.Nonce(msg))
	if err != nil {
		return fmt.Errorf("statement: the report of the TEE: %w", err)
	}
	s.seal().Attestation = &Report{Kind: string(kind), Evidence: ev}
	return nil
}

// sign signs the statement under the machine's signing key, which the
// statement must name.
func sign(s said, pub crypto.SuitePublicKey, signer func(msg []byte) ([]byte, error)) error {
	if signer == nil {
		return errors.New("statement: a statement is signed under its machine's key")
	}
	if err := s.form(); err != nil {
		return err
	}
	if s.head().SigningKey != KeyDigest(pub) {
		return fmt.Errorf("statement: the statement names the signing key %s, the key is %s", short(s.head().SigningKey), short(KeyDigest(pub)))
	}
	s.seal().Alg = crypto.RecordAlg(pub.Suite)
	msg, err := canonical(s, false)
	if err != nil {
		return err
	}
	sig, err := signer(msg)
	if err != nil {
		return fmt.Errorf("statement: sign: %w", err)
	}
	s.seal().Signature = sig
	return nil
}

// Check is what a statement is held to by whoever reads it: the policy,
// and the machine that policy names in a place.
type Check struct {
	PolicySerial uint64
	PolicySHA256 string
	// From, Place and Key are the machine's signing key ID, its place and
	// its signing key, as the policy names them.
	From  string
	Place uint32
	Key   crypto.SuitePublicKey
	// Verifier verifies the report of the machine's TEE, and Measurements
	// (hex) are those the policy pins for it.
	Verifier     tee.Verifier
	Measurements []string
	// Later says that the statement is read long after it was made — in a
	// lineage, as a record, or by the operator's next policy —: it is held
	// to the policy, its machine and that machine's signature, which covers
	// the report of its TEE, and to what that report claims — the
	// measurement it names, over this statement, is one of Measurements
	// (tee.Claimer) —; but the report is not checked again against its chip
	// maker's certificates. It was checked by the machines that took the
	// statement when it was made, against the certificates as they were
	// then, some of which live for hours (ADR 0042, "What a later reader
	// cannot check").
	Later bool
}

// A statement goes over the wire, and is kept, in one form: its canonical
// form (crypto.CanonicalJSON), which its signature and the report of its
// TEE are over. Bytes that decode to a statement and are not that form are
// no statement. Whoever carries a statement can put a space into it, and
// one that verified in two forms would be two statements to whoever keeps
// and compares them: an honest dealer's one dealing would be its second
// (Twice), under its own signature.
//
// ErrForm says that bytes decode to a statement and are not in that form.
var ErrForm = errors.New("statement: not in the form a statement is written in")

func decode(raw []byte, v any) error { return decodeWithin(raw, v, MaxBytes) }

// MaxList is the most things a list in a statement of any kind holds: the
// custodians of a set, and the sharings an opening may name as held. The
// form of each kind says how long each of its lists is; what came with a
// longer one is not decoded (safejson): a statement of the greatest length
// made of lists of nothing had its reader work through some hundred times
// its length — to decode it, and again for the canonical form its
// signature is over —, for whoever sent it and under nobody's signature.
const MaxList = max(keyshare.MaxShares, MaxGenerations*MaxHeld)

// decodeWithin is decode for a statement that may be longer than most: a
// dealing carries an envelope for every member and every generation.
func decodeWithin(raw []byte, v any, limit int) error {
	if len(raw) > limit {
		return fmt.Errorf("statement: %d bytes; a statement is at most %d", len(raw), limit)
	}
	if err := safejson.Lists(raw, MaxList); err != nil {
		return fmt.Errorf("statement: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("statement: decode: %w", err)
	}
	form, err := crypto.CanonicalJSON(v)
	if err != nil {
		return fmt.Errorf("statement: %w", err)
	}
	if !bytes.Equal(raw, form) {
		return ErrForm
	}
	return nil
}

func encode(v any) ([]byte, error) { return crypto.CanonicalJSON(v) }

// unsigned is a statement's bytes without its signature — what its maker
// signed —, when raw is a JSON object with a "signature" member; raw
// itself otherwise. Of a statement in its one form that is its canonical
// form without the signature, byte for byte.
func unsigned(raw []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return raw
	}
	for dec.More() {
		from := int(dec.InputOffset())
		t, err := dec.Token()
		name, ok := t.(string)
		if err != nil || !ok {
			return raw
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return raw
		}
		if name != "signature" {
			continue
		}
		to := int(dec.InputOffset())
		// The member goes with the comma before it; the first member, with
		// the comma after it.
		if from < len(raw) && raw[from] != ',' && to < len(raw) && raw[to] == ',' {
			to++
		}
		return slices.Concat(raw[:from], raw[to:])
	}
	return raw
}

// held holds a decoded statement to its form, to the policy, to the
// machine the policy names — its place, its signing key — and to that
// machine's TEE at a measurement the policy pins. An error that wraps
// tee.ErrUnreachable says that the report could not be checked, not that
// it does not check.
func held(s said, c Check) error {
	if err := s.form(); err != nil {
		return err
	}
	return made(s, c)
}

// made holds a decoded statement to its maker and to nothing of what it
// says: the policy, the machine the policy names, that machine's
// signature, and its TEE's report at a measurement the policy pins — for a
// later reader, the measurement the report claims (Check.Later). A
// statement that passes is that machine's, whatever its form.
func made(s said, c Check) error {
	h := s.head()
	switch {
	case h.PolicySerial != c.PolicySerial || h.PolicySHA256 != c.PolicySHA256:
		return fmt.Errorf("statement: the statement is under policy serial %d (%s); the reader's is serial %d (%s)",
			h.PolicySerial, short(h.PolicySHA256), c.PolicySerial, short(c.PolicySHA256))
	case h.From != c.From || h.Place != c.Place:
		return fmt.Errorf("statement: the statement is of %s in place %d; the policy's machine there is %s in place %d", h.From, h.Place, c.From, c.Place)
	}
	if err := signed(s, c.From, c.Key); err != nil {
		return err
	}
	att := s.seal().Attestation
	if att == nil {
		return ErrUnattested
	}
	if c.Verifier == nil {
		return errors.New("statement: no verifier for the report of the machine's TEE")
	}
	bare, err := canonical(s, true)
	if err != nil {
		return err
	}
	var m tee.Measurement
	if c.Later {
		claimer := tee.ClaimerOf(c.Verifier)
		if claimer == nil {
			return fmt.Errorf("statement: what the %s report of %s claims is read by no verifier here, and a later reader holds the report to that: %w", att.Kind, c.From, tee.ErrUnreachable)
		}
		if m, err = claimer.Claimed(att.Evidence, tee.Nonce(bare)); err != nil {
			return fmt.Errorf("statement: the %s report of %s claims nothing of this statement: %w", att.Kind, c.From, err)
		}
	} else if m, err = c.Verifier.Verify(att.Evidence, tee.Nonce(bare)); err != nil {
		return fmt.Errorf("statement: the %s report of %s does not verify: %w", att.Kind, c.From, err)
	}
	if !slices.Contains(c.Measurements, hex.EncodeToString(m)) {
		return fmt.Errorf("statement: the statement of %s is attested at measurement %x, which the policy does not pin for it", c.From, m)
	}
	return nil
}

// signed holds a decoded statement to the signing key the policy names
// for its machine: the statement names that key, and its signature
// verifies under it. Whoever checks it, and whenever, comes to the same.
func signed(s said, from string, key crypto.SuitePublicKey) error {
	if h := s.head(); h.SigningKey != KeyDigest(key) {
		return fmt.Errorf("statement: the statement names the signing key %s; the policy's %s signs under %s", short(h.SigningKey), from, short(KeyDigest(key)))
	}
	msg, err := canonical(s, false)
	if err != nil {
		return err
	}
	if err := key.VerifyRecord(s.seal().Alg, msg, s.seal().Signature); err != nil {
		return fmt.Errorf("statement: the signature does not verify under the key of %s: %w", from, err)
	}
	return nil
}

func short(d string) string {
	if len(d) > 12 {
		return d[:12] + "…"
	}
	return d
}

func checkNumber(n []byte) error {
	if len(n) != NumberSize {
		return fmt.Errorf("statement: a number of %d bytes; an asker's number is %d", len(n), NumberSize)
	}
	return nil
}

func checkMachine(what, id string) error {
	if id == "" || len(id) > MaxMachineID {
		return fmt.Errorf("statement: %s is named by a signing key ID of 1 to %d bytes", what, MaxMachineID)
	}
	return nil
}
