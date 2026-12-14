// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// CopyQuerySchema names a question to a fleet server for a file of a copy
// of an outbox it holds (ADR 0044, decision 7).
const CopyQuerySchema = "vault-genome/fleet-copy-query/v1"

// MaxCopyQueryBytes bounds such a question as it is sent: several times
// the longest, which is one under the longest signature there is (ADR
// 0031).
const MaxCopyQueryBytes = 16 << 10

// CopyQuery is a question to one server of a fleet for one file of a
// chain it holds a copy of: the chain by the sentinel that sealed it and
// the turn of the policy's ring it sealed it in, the file by its name in
// the outbox, and the byte the answer is to begin at. It is signed under
// the key the operator's policy names for who asks — a custodian's
// signing key, a fleet server's sentinel key —, so that a server gives
// what it holds to those the policy names and no one else. A custodian
// asks for records and shares, and for no bundle. The answer is the
// file's bytes, which authenticate themselves: a record by the sentinel's
// signature and its chip's report, the rest by the digest a record names.
type CopyQuery struct {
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
	// Sentinel and Turn name the chain: what the sentinel of that key ID
	// sealed in that turn.
	Sentinel string `json:"sentinel"`
	Turn     uint64 `json:"turn"`
	// Name is the file (IsCopyFile). From is the byte the answer begins
	// at: a bundle that came in part is gone on with; every other file is
	// asked for whole.
	Name string    `json:"name"`
	From int64     `json:"from,omitempty"`
	At   time.Time `json:"at"`
	// Alg is the signature suite the question was signed under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

func (q CopyQuery) unsigned() any { q.Signature = nil; return q }

func (q CopyQuery) form() error {
	switch {
	case q.Schema != CopyQuerySchema:
		return fmt.Errorf("sentinel: schema %q, want %q", q.Schema, CopyQuerySchema)
	case q.PolicySerial == 0 || !hexDigestRE.MatchString(q.PolicySHA256):
		return errors.New("sentinel: a question to a fleet server names the policy it is under, by serial and digest")
	case q.Server < 1 || q.Server > MaxFleetIndex:
		return fmt.Errorf("sentinel: a question to fleet server %d; an index is 1 to %d", q.Server, MaxFleetIndex)
	case !hexDigestRE.MatchString(q.SigningKey):
		return errors.New("sentinel: a question to a fleet server names the key it is signed under")
	case !sentinelIDRE.MatchString(q.Sentinel):
		return fmt.Errorf("sentinel: a question for a file of a chain names the chain's sentinel; %q is not a sentinel key id", q.Sentinel)
	case !IsCopyFile(q.Name):
		return fmt.Errorf("sentinel: %q is not a file of an outbox that one holder gives another", q.Name)
	case q.From < 0 || (q.From != 0 && !bundleFileRE.MatchString(q.Name)):
		return errors.New("sentinel: a bundle is asked for from the byte its taking stopped at; every other file is asked for whole")
	case q.At.IsZero():
		return errors.New("sentinel: a question to a fleet server says when it was asked")
	}
	if err := q.Asker.form(); err != nil {
		return err
	}
	switch {
	case q.Asker.Server == q.Server:
		return fmt.Errorf("sentinel: fleet server %d is asked by itself", q.Server)
	case q.Asker.Server == 0 && bundleFileRE.MatchString(q.Name):
		return errors.New("sentinel: a custodian takes records and shares, and no bundle")
	}
	return nil
}

// SignCopyQuery signs the question under the asker's key, which signs
// through sign; the question must name that key (SigningKey).
func SignCopyQuery(q CopyQuery, pub crypto.SuitePublicKey, sign func(msg []byte) ([]byte, error)) (CopyQuery, error) {
	if sign == nil {
		return CopyQuery{}, errors.New("sentinel: a question to a fleet server is signed under its asker's key")
	}
	q.Schema = CopyQuerySchema
	q.Alg = crypto.RecordAlg(pub.Suite)
	if err := q.form(); err != nil {
		return CopyQuery{}, err
	}
	if q.SigningKey != SigningKeyDigest(pub) {
		return CopyQuery{}, fmt.Errorf("sentinel: the question names the signing key %s, the key is %s", q.SigningKey, SigningKeyDigest(pub))
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	if err != nil {
		return CopyQuery{}, err
	}
	if q.Signature, err = sign(msg); err != nil {
		return CopyQuery{}, fmt.Errorf("sentinel: sign the question to a fleet server: %w", err)
	}
	return q, nil
}

// EncodeCopyQuery is the question as it is sent.
func EncodeCopyQuery(q CopyQuery) ([]byte, error) { return encode(q) }

// ParseCopyQuery decodes a question for a file and accepts it only when
// it is well formed, is under the server's policy and to this server, and
// verifies under the key the policy names for who asks (StatementQueryCheck).
// Which chains the server holds, and whether it holds the file, are the
// server's to say after.
func ParseCopyQuery(raw []byte, c StatementQueryCheck) (CopyQuery, error) {
	if len(raw) > MaxCopyQueryBytes {
		return CopyQuery{}, fmt.Errorf("sentinel: a question of %d bytes; at most %d", len(raw), MaxCopyQueryBytes)
	}
	var q CopyQuery
	if err := decode(raw, &q); err != nil {
		return CopyQuery{}, err
	}
	if err := q.form(); err != nil {
		return CopyQuery{}, err
	}
	key, err := c.asked(q.PolicySerial, q.PolicySHA256, q.Server, q.Asker, q.SigningKey)
	if err != nil {
		return CopyQuery{}, err
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	if err != nil {
		return CopyQuery{}, err
	}
	if err := key.VerifyRecord(q.Alg, msg, q.Signature); err != nil {
		return CopyQuery{}, fmt.Errorf("sentinel: the question's signature does not verify under the key of %s: %w", q.Asker, err)
	}
	return q, nil
}
