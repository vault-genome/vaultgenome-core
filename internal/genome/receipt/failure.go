// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package receipt

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// FailureSchema names a destination's word that its restore of a key
// failed (ADR 0042, decision 6).
const FailureSchema = "vault-genome/restore-failure/v1"

// failureChallengeLabel leads what a destination's TEE quotes over for a
// failure: another label than a receipt's, so that neither is taken for
// the other.
const failureChallengeLabel = "vault-genome restore-failure v1"

// MaxFailureReason bounds the reason a failure gives.
const MaxFailureReason = 2048

// Failure is a destination's word, under its TEE, that the restore of a
// key it was given failed — the bundle did not open, or a gate the policy
// requires could not be run — and that no receipt will come for it. A
// source believes a restore failed on this word, and on nothing else the
// destination answers: an answer nobody signed is no word on the restore.
type Failure struct {
	Schema                 string    `json:"schema"`
	KeyID                  string    `json:"key_id"`
	DestinationKind        string    `json:"destination_kind"`
	DestinationMeasurement string    `json:"destination_measurement"`
	Reason                 string    `json:"reason"`
	FailedAt               time.Time `json:"failed_at"`
}

// Validate checks f's fields.
func (f Failure) Validate() error {
	var errs []error
	if f.Schema != FailureSchema {
		errs = append(errs, fmt.Errorf("schema %q; a failure is %q", f.Schema, FailureSchema))
	}
	if f.KeyID == "" || f.DestinationKind == "" {
		errs = append(errs, errors.New("key_id and destination_kind required"))
	}
	if !measurementRE.MatchString(f.DestinationMeasurement) {
		errs = append(errs, fmt.Errorf("destination_measurement %q: lower-case hex of 32, 48 or 64 bytes", f.DestinationMeasurement))
	}
	if f.Reason == "" || len(f.Reason) > MaxFailureReason || strings.ContainsAny(f.Reason, "\r\n") {
		errs = append(errs, fmt.Errorf("reason: one line, 1 to %d bytes", MaxFailureReason))
	}
	if f.FailedAt.IsZero() {
		errs = append(errs, errors.New("failed_at required"))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("receipt: failure: %w", err)
	}
	return nil
}

// FailureReason fits a reason to what a failure may carry: one line, of
// at most MaxFailureReason bytes, cut between two characters.
func FailureReason(s string) string { return fitReason(s, MaxFailureReason) }

// Marshal validates f and encodes it: the bytes the destination's TEE
// quotes over.
func (f Failure) Marshal() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(f)
}

// ParseFailure decodes and validates failure bytes, refusing unknown
// fields and anything after the one document.
func ParseFailure(b []byte) (Failure, error) {
	var f Failure
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Failure{}, fmt.Errorf("receipt: failure: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Failure{}, errors.New("receipt: failure: data after the document")
	}
	return f, f.Validate()
}

// FailureChallenge is what the destination's TEE quotes over for these
// failure bytes: SHA-512(label ‖ u32 BE len ‖ failure).
func FailureChallenge(failureBytes []byte) []byte {
	h := sha512.New()
	h.Write([]byte(failureChallengeLabel))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(failureBytes)))
	h.Write(n[:])
	h.Write(failureBytes)
	return h.Sum(nil)
}

// SignedFailure is a failure with the Evidence that vouches for it.
type SignedFailure struct {
	Failure  []byte `json:"failure"`  // Failure.Marshal output
	Evidence []byte `json:"evidence"` // TEE Evidence over FailureChallenge(Failure)
}

// SignFailure marshals f and has the destination's TEE quote over it.
func SignFailure(f Failure, p tee.Producer) (SignedFailure, error) {
	b, err := f.Marshal()
	if err != nil {
		return SignedFailure{}, err
	}
	ev, err := p.Quote(tee.Nonce(FailureChallenge(b)))
	if err != nil {
		return SignedFailure{}, fmt.Errorf("receipt: failure: quote: %w", err)
	}
	return SignedFailure{Failure: b, Evidence: ev}, nil
}

// VerifyFailure checks s with v, the verifier for the destination's TEE
// family, and returns the failure and the measurement its Evidence
// attests to — which must be the measurement the failure names. Whether
// that is the destination the key was released to, and the key the
// caller asked of, is the caller's to check.
func VerifyFailure(s SignedFailure, v tee.Verifier) (Failure, tee.Measurement, error) {
	m, err := v.Verify(tee.Evidence(s.Evidence), tee.Nonce(FailureChallenge(s.Failure)))
	if err != nil {
		return Failure{}, nil, fmt.Errorf("receipt: failure: evidence does not verify: %w", err)
	}
	f, err := ParseFailure(s.Failure)
	if err != nil {
		return Failure{}, nil, err
	}
	if got := hex.EncodeToString(m); got != f.DestinationMeasurement {
		return Failure{}, nil, fmt.Errorf("receipt: failure: names measurement %s, but its Evidence attests %s", f.DestinationMeasurement, got)
	}
	return f, m, nil
}
