// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// Measurement is the digest by which a TEE names what was launched in it. On
// hardware it is 48 bytes of SHA-384: the launch MEASUREMENT of SEV-SNP, PCR0
// of a Nitro enclave, a digest over MRTD and the RTMRs of a TDX Trust Domain.
// The simulated TEE's is 32 bytes of SHA-256. It is carried whole and
// compared with Equal (ADR 0007).
type Measurement []byte

// IsZero reports whether the measurement is unset (empty) or all zero.
func (m Measurement) IsZero() bool {
	if len(m) == 0 {
		return true
	}
	for _, b := range m {
		if b != 0 {
			return false
		}
	}
	return true
}

// Equal reports whether two measurements are byte-identical. Use this instead
// of == (a Measurement is a slice and is not comparable with ==).
func (m Measurement) Equal(other Measurement) bool {
	return bytes.Equal(m, other)
}

// Evidence is an opaque, TEE-signed blob that a verifier inspects to
// decide whether the producer is a genuine TEE running the expected
// workload. The internal structure depends on the TEE flavor; callers
// outside this package treat it as bytes only.
type Evidence []byte

// Nonce is a challenger's fresh random value. The TEE signs it with the rest
// of its Evidence, so that Evidence made for one challenge does not answer
// another.
//
// It has NonceMinBytes at least. Quote and Verify refuse a shorter one with a
// Structural error, in every family (ADR 0001, R-10).
type Nonce []byte

// NonceMinBytes is the least length of a challenger's nonce: 16 bytes, 128
// bits. A short random nonce comes again sooner, and Evidence made for the
// first challenge would then answer the second.
const NonceMinBytes = 16

// Producer makes the attestation Evidence of the host it runs on.
type Producer interface {
	// Quote returns Evidence that authenticates the current workload under
	// the given Nonce.
	Quote(nonce Nonce) (Evidence, error)
	// Measurement returns the measurement this Producer attests to: the
	// value its verifiers are configured to expect.
	Measurement() Measurement
}

// Verifier checks another host's Evidence for its challenger.
type Verifier interface {
	// Verify checks Evidence against Nonce and returns the Measurement it
	// attests to. Evidence that does not hold is refused with an Integrity
	// error.
	Verify(evidence Evidence, nonce Nonce) (Measurement, error)
}

// Sealer encrypts what a host keeps. A sealed secret opens on the machine that
// sealed it, or, where the family's key belongs to an image and not to a
// machine, on any host of that image (SealsToOneMachine). aad is authenticated
// with the secret: Unseal takes the bytes Seal was given.
type Sealer interface {
	Seal(plaintext, aad []byte) (sealed []byte, err error)
	Unseal(sealed, aad []byte) (plaintext []byte, err error)
}

// ---- helpers ---------------------------------------------------------------

// MeasurementFromBytes makes a Measurement of a digest of 32 bytes (SHA-256),
// 48 (SHA-384) or 64 (SHA-512), and refuses any other length.
func MeasurementFromBytes(b []byte) (Measurement, error) {
	switch len(b) {
	case 32, 48, 64:
		return append(Measurement(nil), b...), nil
	default:
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("tee: measurement must be 32, 48, or 64 bytes; got %d", len(b)),
			nil,
		)
	}
}

// MeasurementOf returns the SHA-256 of a workload's descriptor: the
// measurement of a simulated TEE.
func MeasurementOf(canonicalDescriptor []byte) Measurement {
	h := crypto.SHA256(canonicalDescriptor)
	return append(Measurement(nil), h[:]...)
}
